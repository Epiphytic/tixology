use serde::Deserialize;
use serde_json::{Value, json};
use tixology::execution_capabilities::{
    ExecutionRequirements, REQUIREMENTS_FIELD, WorkerCapabilities,
    eligibility::{Policy, Verdict},
};

use crate::{
    Failure, Operation,
    authority::{CLAIM, applicable_grant, is_nostr_principal},
    forest::StoredNode,
};

const MAX_SESSION_SECONDS: i64 = 3600;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Attest {
    worker: String,
    branch: String,
    policy_revision: u64,
    capabilities: WorkerCapabilities,
    ttl_seconds: i64,
}

fn denied() -> Failure {
    Failure::new(409, "trusted claim eligibility is required")
}

fn requirements(document: &Value) -> Result<Option<ExecutionRequirements>, Failure> {
    document
        .get(REQUIREMENTS_FIELD)
        .map(|value| ExecutionRequirements::deserialize(value).map_err(|_| denied()))
        .transpose()
}

impl Operation<'_> {
    fn require_claim_attestor(&self) -> Result<(), Failure> {
        if self.mechanism != Some("nostr") || !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        self.require_project_administrator()
    }

    pub(super) fn attest_claim_session(&self, session: &str) -> Result<Value, Failure> {
        self.require_claim_attestor()?;
        let input: Attest = self
            .parse()
            .map_err(|_| Failure::bad_request("invalid claim session attestation"))?;
        if !is_nostr_principal(session)
            || !is_nostr_principal(&input.worker)
            || session == input.worker
            || session == self.req.principal
            || input.worker == self.req.principal
            || !(1..=MAX_SESSION_SECONDS).contains(&input.ttl_seconds)
            || !input.branch.starts_with("/task/")
            || tixology::validate_path(&input.branch).is_err()
        {
            return Err(Failure::bad_request("invalid claim session binding"));
        }
        if self.key_revoked(session)? || self.key_revoked(&input.worker)? {
            return Err(Failure::forbidden());
        }
        let policy = self.eligibility_policy()?;
        if !policy.has_mandatory_fields() || input.policy_revision != policy.revision {
            return Err(Failure::new(
                409,
                "no matching mandatory eligibility policy",
            ));
        }
        policy
            .validate_capabilities(&input.capabilities)
            .map_err(Failure::bad_request)?;
        let expires_at = self
            .req
            .now
            .checked_add(input.ttl_seconds)
            .ok_or_else(Failure::internal)?;
        let rows = self.query(
            "INSERT INTO claim_eligibility_sessions
                (session,worker,issuer,branch,policy_revision,capabilities,expires_at,issued_event)
             SELECT ?1,?2,?3,?4,?5,?6,?7,?8
             WHERE NOT EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE owner = ?1)
             ON CONFLICT(session) DO NOTHING RETURNING session",
            &[
                json!(session),
                json!(input.worker),
                json!(self.req.principal),
                json!(input.branch),
                json!(input.policy_revision),
                json!(json!(input.capabilities).to_string()),
                json!(expires_at),
                json!(self.req.event_id),
            ],
        )?;
        if rows.is_empty() {
            return Err(Failure::new(409, "claim session key already used"));
        }
        Ok(
            json!({"session":session,"worker":input.worker,"branch":input.branch,
                  "policy_revision":input.policy_revision,"expires_at":expires_at,
                  "event_id":self.req.event_id}),
        )
    }

    pub(super) fn revoke_claim_session(&self, session: &str) -> Result<Value, Failure> {
        self.require_claim_attestor()?;
        self.parse_empty()?;
        if !is_nostr_principal(session) {
            return Err(Failure::bad_request("invalid claim session key"));
        }
        let rows = self.query(
            "UPDATE claim_eligibility_sessions SET revoked_event = ?2
             WHERE session = ?1 AND revoked_event IS NULL RETURNING session",
            &[json!(session), json!(self.req.event_id)],
        )?;
        if rows.is_empty() {
            return Err(crate::forest::not_found());
        }
        Ok(json!({"session":session,"event_id":self.req.event_id,"revoked":true}))
    }

    /// A proof supplements the normal grant checks made by each lease operation.
    pub(super) fn claim_eligibility_deadline(
        &self,
        path: &str,
        document: &str,
        session: &str,
    ) -> Result<Option<i64>, Failure> {
        if !document.contains("\"execution_requirements\"") {
            return Ok(None);
        }
        let document: Value = serde_json::from_str(document).map_err(|_| denied())?;
        let Some(requirements) = requirements(&document)? else {
            return Ok(None);
        };
        if requirements.is_empty() {
            return Ok(None);
        }
        let policy = self.eligibility_policy()?;
        if !policy.protects(&requirements) {
            return Ok(None);
        }
        if !is_nostr_principal(session) || self.key_revoked(session)? {
            return Err(denied());
        }
        let attestation = self
            .query(
                "SELECT worker,issuer,capabilities,expires_at FROM claim_eligibility_sessions
             WHERE session = ?1 AND policy_revision = ?2 AND expires_at > ?3
               AND revoked_event IS NULL AND substr(?4,1,length(branch)) = branch",
                &[
                    json!(session),
                    json!(policy.revision),
                    json!(self.req.now),
                    json!(path),
                ],
            )?
            .pop()
            .ok_or_else(denied)?;
        for field in ["worker", "issuer"] {
            let principal = attestation[field].as_str().ok_or_else(denied)?;
            if self.key_revoked(principal)? {
                return Err(denied());
            }
        }
        let issuer = attestation["issuer"].as_str().ok_or_else(denied)?;
        let issuer_request = crate::Request {
            method: "GET".into(),
            route: String::new(),
            body: Vec::new(),
            principal: issuer.to_owned(),
            event_id: String::new(),
            valid_until: self.req.now,
            now: self.req.now,
            operator: self.req.operator.clone(),
        };
        let issuer_deadline =
            Operation::new(self.db, &issuer_request, self.project, self.now_micros)
                .project_administrator_deadline()
                .map_err(|_| denied())?;
        let worker = attestation["worker"].as_str().ok_or_else(denied)?;
        let mut deadline = attestation["expires_at"]
            .as_i64()
            .ok_or_else(denied)?
            .min(issuer_deadline.unwrap_or(i64::MAX));
        for principal in [session, worker] {
            let grant = applicable_grant(self.db, self.req.now, principal, "task", path, CLAIM)?
                .ok_or_else(denied)?;
            self.cap_permission_deadline(&grant, &mut deadline)?;
        }
        let capabilities =
            serde_json::from_str(attestation["capabilities"].as_str().ok_or_else(denied)?)
                .map_err(|_| denied())?;
        if Policy::evaluate(
            Some(&policy),
            policy.revision,
            &requirements,
            Some(&capabilities),
        ) != Verdict::Eligible
        {
            return Err(denied());
        }
        Ok(Some(deadline))
    }

    pub(super) fn retained_claim_eligibility(
        &self,
        path: &str,
        document: &str,
        session: &str,
        generation: &Value,
    ) -> Result<Option<i64>, Failure> {
        let deadline = self.claim_eligibility_deadline(path, document, session)?;
        if deadline.is_some() && self.query(
            "SELECT 1 AS bound FROM claim_eligibility_acquisitions WHERE generation = ?1 AND session = ?2",
            &[generation.clone(), json!(session)],
        )?.is_empty() {
            return Err(denied());
        }
        Ok(deadline)
    }

    pub(super) fn caller_retained_claim_eligibility(
        &self,
        node: &StoredNode,
        generation: &Value,
    ) -> Result<Option<i64>, Failure> {
        let deadline = self.retained_claim_eligibility(
            &node.path,
            &node.document,
            &self.req.principal,
            generation,
        )?;
        if deadline.is_some() && self.mechanism != Some("nostr") {
            return Err(denied());
        }
        Ok(deadline)
    }

    pub(super) fn caller_claim_eligibility(
        &self,
        path: &str,
        document: &str,
    ) -> Result<Option<i64>, Failure> {
        let deadline = self.claim_eligibility_deadline(path, document, &self.req.principal)?;
        if deadline.is_some() && self.mechanism != Some("nostr") {
            return Err(denied());
        }
        Ok(deadline)
    }

    pub(super) fn own_claim_eligibility(&self, node: &StoredNode) -> Result<Option<i64>, Failure> {
        self.caller_claim_eligibility(&node.path, &node.document)
    }

    pub(super) fn claim_session_worker(&self, session: &str) -> Result<String, Failure> {
        self.query(
            "SELECT worker FROM claim_eligibility_sessions WHERE session=?",
            &[json!(session)],
        )?
        .pop()
        .and_then(|row| row["worker"].as_str().map(str::to_owned))
        .ok_or_else(denied)
    }

    pub(super) fn require_unprotected_workflow(&self, id: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 AS protected FROM claim_eligibility_protected_tasks WHERE task_id = ?1",
                &[json!(id)],
            )?
            .is_empty()
        {
            return Err(Failure::new(
                409,
                "workflow does not support protected claim eligibility",
            ));
        }
        Ok(())
    }

    pub(super) fn preserve_claim_requirements(
        &self,
        id: &str,
        before: &Value,
        after: &Value,
    ) -> Result<(), Failure> {
        if before.get(REQUIREMENTS_FIELD) == after.get(REQUIREMENTS_FIELD) {
            return Ok(());
        }
        let policy = self.eligibility_policy()?;
        let isolation_key = tixology::execution_capabilities::environment::ISOLATION_KEY;
        if !policy.has_mandatory_fields()
            && before
                .get(REQUIREMENTS_FIELD)
                .and_then(|value| value.get(isolation_key))
                .is_none()
        {
            return Ok(());
        }
        let previous = requirements(before)?.unwrap_or_default();
        let proposed = requirements(after)?.unwrap_or_default();
        if !policy.preserves_mandatory(&previous, &proposed) {
            return Err(Failure::new(
                409,
                "task edit would weaken mandatory eligibility",
            ));
        }
        if policy.protects(&proposed) && !self.query(
            "SELECT 1 AS unsupported WHERE
                 EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = ?1)
                 OR EXISTS (SELECT 1 FROM task_detached_review WHERE task_id = ?1
                            AND state IN ('awaiting_review','reviewing','held','accepted'))
                 OR EXISTS (SELECT 1 FROM task_claim_review_acquisitions WHERE task_id = ?1 AND expires_at > ?2)",
            &[json!(id), json!(self.req.now)],
        )?.is_empty() {
            return Err(Failure::new(409, "workflow does not support protected claim eligibility"));
        }
        Ok(())
    }
}
