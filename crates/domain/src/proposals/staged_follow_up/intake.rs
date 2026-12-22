use super::{CHANGE_DOMAIN, Change, decode, digest_json, proposal_not_found};
use crate::{
    Failure, Operation,
    authority::{APPROVE, Grant, WRITE},
    forest::StoredNode,
    validate_id,
    workflow_artifacts::valid_sha256,
    workflow_registry::{SUGGESTION_WORKING_DIGEST, StagedProfile},
};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
struct LineageEntry {
    id: String,
    #[serde(deserialize_with = "required_parent")]
    parent_id: Option<String>,
    issuer: String,
    recipient: String,
}

fn required_parent<'de, D: Deserializer<'de>>(source: D) -> Result<Option<String>, D::Error> {
    Option::<String>::deserialize(source)
}

#[derive(Debug, Eq, PartialEq)]
struct Lineage(Vec<LineageEntry>);

impl Lineage {
    fn parse(value: Value) -> Result<Self, Failure> {
        let entries: Vec<LineageEntry> =
            serde_json::from_value(value).map_err(|_| Failure::internal())?;
        if entries.is_empty() || entries.len() > 32 {
            return Err(Failure::internal());
        }
        let mut identifiers = BTreeSet::new();
        let following = entries.iter().skip(1).map(Some).chain([None]);
        for (entry, parent) in entries.iter().zip(following) {
            if !identifiers.insert(entry.id.as_str())
                || entry.parent_id.as_deref() != parent.map(|entry| entry.id.as_str())
            {
                return Err(Failure::internal());
            }
        }
        Ok(Self(entries))
    }

    fn includes(&self, principal: &str) -> bool {
        self.0.iter().any(|entry| {
            entry.recipient == principal || (entry.parent_id.is_some() && entry.issuer == principal)
        })
    }

    fn shares_delegated_authority(&self, other: &Self) -> bool {
        self.has_delegate_in(other) || other.has_delegate_in(self)
    }

    fn has_delegate_in(&self, other: &Self) -> bool {
        let (root, delegates) = self.0.split_last().expect("validated nonempty lineage");
        delegates.iter().any(|entry| {
            other.includes(&entry.recipient)
                || ((entry.parent_id.as_deref() != Some(root.id.as_str())
                    || entry.issuer != root.recipient)
                    && other.includes(&entry.issuer))
        })
    }
}

struct IntakeAuthorities<'a> {
    proposer: &'a str,
    reviewer: &'a str,
    issuer: &'a str,
    proposal_review: &'a Lineage,
    intake_review: &'a Lineage,
}

impl IntakeAuthorities<'_> {
    fn independent_review(&self) -> bool {
        self.proposal_review.0[0].recipient == self.reviewer
            && self.intake_review.0[0].recipient == self.reviewer
            && self.proposer != self.reviewer
            && self.proposer != self.issuer
            && self.reviewer != self.issuer
            && [self.proposal_review, self.intake_review]
                .into_iter()
                .all(|lineage| !lineage.includes(self.proposer) && !lineage.includes(self.issuer))
    }

    fn independent_enrollment(&self, issuer: &str, builder: &str, parent: &Lineage) -> bool {
        self.independent_review()
            && issuer == self.issuer
            && issuer != builder
            && self.reviewer != builder
            && self.proposer != builder
            && [self.reviewer, self.proposer, builder]
                .into_iter()
                .all(|principal| !parent.includes(principal))
            && [self.proposal_review, self.intake_review]
                .into_iter()
                .all(|review| {
                    !review.includes(builder) && !review.shares_delegated_authority(parent)
                })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredApproval {
    proposal_id: String,
    proposal_digest: String,
    review_event_id: String,
    result_task_id: String,
    result_work_revision: i64,
    result_version: i64,
    parent_id: String,
    proposer: String,
    reviewer: String,
    enrollment_issuer: String,
    grant_id: String,
    authority_lineage: String,
    reviewed_at: i64,
    outcome: String,
    credential_mechanism: String,
}

impl StoredApproval {
    fn matches(
        &self,
        proposal_id: &str,
        change: &Change,
        event: &str,
        task: &str,
        revision: i64,
    ) -> bool {
        let Change::FollowUp { parent_id, id, .. } = change else {
            return false;
        };
        self.proposal_id == proposal_id
            && self.proposal_digest == digest_json(CHANGE_DOMAIN, &json!(change))
            && self.review_event_id == event
            && self.parent_id == *parent_id
            && self.result_task_id == task
            && id == task
            && self.result_work_revision == revision
            && self.result_version == revision
    }
}

// This is an internal binding with resolved request identifiers, not a wire
// format. The designated issuer always comes from the approval witness.
struct IntakeBinding<'a> {
    proposal_id: &'a str,
    proposal_digest: &'a str,
    review_event_id: &'a str,
    revision: i64,
    workflow_grant_id: &'a str,
}

struct VerifiedApproval {
    approval: StoredApproval,
    proposal_review: Lineage,
    intake_review: Lineage,
}

impl VerifiedApproval {
    fn authorities(&self) -> IntakeAuthorities<'_> {
        IntakeAuthorities {
            proposer: &self.approval.proposer,
            reviewer: &self.approval.reviewer,
            issuer: &self.approval.enrollment_issuer,
            proposal_review: &self.proposal_review,
            intake_review: &self.intake_review,
        }
    }
}

fn stale_approval() -> Failure {
    Failure::new(409, "staged suggestion approval or result is stale")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SelectionInput {
    workflow_digest: String,
    proposal_id: String,
    proposal_digest: String,
    review_event_id: String,
    workflow_grant_id: String,
    expected_revision: i64,
    idempotency_key: String,
}

const PUBLIC_SELECTION: &str =
    "task_id, proposal_id, digest AS workflow_digest, work_revision, reviewer, proposal_review_grant_id,
     review_event_id, enrollment_issuer, workflow_grant_id, event_id, request_id AS idempotency_key,
     recorded_at, credential_mechanism";

fn selection_response(mut row: Value) -> Result<Value, Failure> {
    let fields = row.as_object_mut().ok_or_else(Failure::internal)?;
    fields.remove("request_digest");
    fields.insert(
        "state".into(),
        json!(StagedProfile::SuggestionWorking.initial_state()),
    );
    Ok(row)
}

fn selection_digest(body: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(b"tixology-staged-suggestion-selection-request-v1\0");
    hash.update(body);
    format!("{:x}", hash.finalize())
}

impl Operation<'_> {
    pub(crate) fn select_staged_suggestion(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: SelectionInput = self.parse()?;
        validate_id(&input.proposal_id)?;
        validate_id(&input.workflow_grant_id)?;
        validate_id(&input.idempotency_key)?;
        if input.workflow_digest != SUGGESTION_WORKING_DIGEST
            || input.expected_revision <= 0
            || !valid_sha256(&input.proposal_digest)
            || input.review_event_id.is_empty()
        {
            return Err(Failure::bad_request("invalid staged suggestion selection"));
        }
        if self.qualified_staged_profile(&input.workflow_digest)?
            != Some(StagedProfile::SuggestionWorking)
            || self
                .query(
                    "SELECT 1 FROM workflow_working_profile_intakes WHERE digest = ?1",
                    &[json!(input.workflow_digest)],
                )?
                .is_empty()
        {
            return Err(Failure::new(
                409,
                "staged suggestion selection requires an exact qualified profile",
            ));
        }
        let node = self.load_node(id)?;
        let verified = self.verify_staged_suggestion_approval(
            &node,
            &IntakeBinding {
                proposal_id: &input.proposal_id,
                proposal_digest: &input.proposal_digest,
                review_event_id: &input.review_event_id,
                revision: input.expected_revision,
                workflow_grant_id: &input.workflow_grant_id,
            },
        )?;
        let fingerprint = selection_digest(&self.req.body);
        if let Some(prior) = self.query(
            &format!("SELECT {PUBLIC_SELECTION}, request_digest FROM workflow_staged_suggestion_selections
                      WHERE reviewer = ?1 AND request_id = ?2"),
            &[json!(self.req.principal), json!(input.idempotency_key)],
        )?.pop() {
            if prior["task_id"] != id || prior["request_digest"] != fingerprint {
                return Err(Failure::new(409, "staged suggestion selection key was used for different input"));
            }
            return selection_response(prior);
        }
        self.require_qualified_managed_workflow(&input.workflow_digest)?;
        self.require_unselected_suggestion(&node, input.expected_revision)?;
        if node.version != input.expected_revision {
            return Err(stale_approval());
        }
        let approval = &verified.approval;
        let workflow_lineage = json!(verified.intake_review.0).to_string();
        let row = self.query(
            &format!("INSERT INTO workflow_staged_suggestion_selections
               (task_id,proposal_id,digest,work_revision,reviewer,proposal_review_grant_id,review_event_id,
                enrollment_issuer,workflow_grant_id,workflow_lineage,event_id,request_id,request_digest,
                recorded_at,credential_mechanism)
               VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15)
               RETURNING {PUBLIC_SELECTION}"),
            &[
                json!(id), json!(approval.proposal_id), json!(input.workflow_digest),
                json!(approval.result_work_revision), json!(approval.reviewer), json!(approval.grant_id),
                json!(approval.review_event_id), json!(approval.enrollment_issuer),
                json!(input.workflow_grant_id), json!(workflow_lineage), json!(self.req.event_id),
                json!(input.idempotency_key), json!(fingerprint), json!(self.now_micros), json!(self.mechanism),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        self.require_unprotected_workflow(id)?;
        self.query(
            "INSERT INTO task_workflow_pins (task_id,digest,state,enrollment_issuer) VALUES (?1,?2,?3,?4)",
            &[json!(id), json!(input.workflow_digest), json!(StagedProfile::SuggestionWorking.initial_state()),
              json!(approval.enrollment_issuer)],
        )?;
        selection_response(row)
    }

    pub(crate) fn check_selected_suggestion_enrollment(
        &self,
        id: &str,
        grant: &Grant,
    ) -> Result<(), Failure> {
        let row = self.query(
            "SELECT approval.proposer, approval.reviewer, approval.enrollment_issuer,
                    approval.authority_lineage AS proposal_lineage,
                    receipt.authority_lineage AS intake_lineage
             FROM workflow_staged_suggestion_selections selection
             JOIN workflow_staged_follow_up_approvals approval USING (proposal_id)
             JOIN workflow_working_profile_intakes intake ON intake.digest = selection.digest
             JOIN workflow_transition_receipts receipt ON receipt.task_id = selection.task_id
               AND receipt.digest = selection.digest AND receipt.transition = intake.intake_transition
             WHERE selection.task_id = ?1",
            &[json!(id)],
        )?.pop().ok_or_else(stale_approval)?;
        let text = |field| row[field].as_str().ok_or_else(Failure::internal);
        let proposal_review = Lineage::parse(decode(text("proposal_lineage")?)?)?;
        let intake_review = Lineage::parse(decode(text("intake_lineage")?)?)?;
        let authority = IntakeAuthorities {
            proposer: text("proposer")?,
            reviewer: text("reviewer")?,
            issuer: text("enrollment_issuer")?,
            proposal_review: &proposal_review,
            intake_review: &intake_review,
        };
        let lineage =
            Lineage::parse(self.claim_lineage(&grant.id)?).map_err(|_| Failure::forbidden())?;
        let (_, parent) = lineage.0.split_first().ok_or_else(Failure::forbidden)?;
        if parent.is_empty() {
            return Err(Failure::forbidden());
        }
        let parent = Lineage::parse(json!(parent)).map_err(|_| Failure::forbidden())?;
        if !authority.independent_enrollment(&grant.issuer, &grant.recipient, &parent) {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(crate) fn selected_suggestion_blocker(
        &self,
        node: &StoredNode,
        revision: i64,
    ) -> Result<Option<&'static str>, Failure> {
        if self
            .work_state(&node.id)?
            .is_some_and(|work| work.pending_revision.is_some())
        {
            return Ok(Some("revision_pending"));
        }
        if !self.workflow_phase_ready(&node.id)? {
            return Ok(Some("prerequisite_blocked"));
        }
        match self.selected_suggestion_authority(node, None, revision) {
            Ok(_) => Ok(None),
            Err(failure) if matches!(failure.status, 403 | 404) => Ok(Some("permission_denied")),
            Err(failure) if failure.status == 409 => Ok(Some("proposal_evidence_required")),
            Err(failure) => Err(failure),
        }
    }

    pub(crate) fn selected_suggestion_authority(
        &self,
        node: &StoredNode,
        proposal_id: Option<&str>,
        revision: i64,
    ) -> Result<(String, Value, Value), Failure> {
        let row = self.query(
            "SELECT selection.proposal_id, selection.review_event_id, selection.workflow_grant_id,
                    selection.workflow_lineage, selection.event_id, approval.proposal_digest
             FROM workflow_staged_suggestion_selections selection
             JOIN workflow_staged_follow_up_approvals approval USING (proposal_id)
             JOIN task_workflow_pins pin ON pin.task_id = selection.task_id AND pin.digest = selection.digest
             WHERE selection.task_id = ?1 AND selection.work_revision = ?2",
            &[json!(node.id), json!(revision)],
        )?.pop().ok_or_else(stale_approval)?;
        let text = |field| row[field].as_str().ok_or_else(Failure::internal);
        let bound_proposal = text("proposal_id")?;
        if proposal_id.is_some_and(|value| value != bound_proposal) {
            return Err(stale_approval());
        }
        let grant = text("workflow_grant_id")?;
        let verified = self.verify_staged_suggestion_approval(
            node,
            &IntakeBinding {
                proposal_id: bound_proposal,
                proposal_digest: text("proposal_digest")?,
                review_event_id: text("review_event_id")?,
                revision,
                workflow_grant_id: grant,
            },
        )?;
        let lineage: Value = decode(text("workflow_lineage")?)?;
        if verified.intake_review != Lineage::parse(lineage.clone())? {
            return Err(Failure::forbidden());
        }
        let proof = json!({
            "kind": "tixReview",
            "proposal": {
                "id": verified.approval.proposal_id, "digest": verified.approval.proposal_digest,
                "reviewed_at": verified.approval.reviewed_at, "proposer": verified.approval.proposer,
                "reviewer": verified.approval.reviewer, "revision": revision,
                "review_event_id": verified.approval.review_event_id,
            },
            "selection_event_id": row["event_id"],
        });
        Ok((grant.to_owned(), lineage, proof))
    }
}

const UNSELECTED_SUGGESTION: &str =
    "SELECT 1 AS eligible FROM nodes n LEFT JOIN task_work_state w ON w.task_id = n.id
             WHERE n.id = ?1 AND n.task_open = 1 AND n.accepted_at IS NULL AND n.accepted_by IS NULL
               AND n.accepted_implicitly = 0 AND COALESCE(w.effective_revision, n.version) = ?2
               AND w.pending_revision IS NULL
               AND NOT EXISTS (SELECT 1 FROM task_workflow_pins WHERE task_id = n.id)
               AND NOT EXISTS (SELECT 1 FROM task_claim_acquisitions WHERE task_id = n.id)
               AND NOT EXISTS (SELECT 1 FROM task_leases WHERE task_id = n.id)
               AND NOT EXISTS (SELECT 1 FROM workflow_working_role_leases WHERE task_id = n.id)
               AND NOT EXISTS (
                    SELECT 1 FROM workflow_phase_members member
                    JOIN workflow_blocked_phase_edges edge ON edge.consumer_id = member.phase_id
                    WHERE member.task_id = n.id
               )
               AND NOT EXISTS (
                    SELECT 1 FROM edges e LEFT JOIN task_state dependency ON dependency.task_id = e.to_id
                    WHERE e.from_id = n.id AND e.kind = 'depends_on' AND dependency.completed_at IS NULL
                      AND NOT EXISTS (SELECT 1 FROM task_retained_review_satisfied disposition WHERE disposition.task_id=e.to_id)
               )";

impl Operation<'_> {
    fn verify_staged_suggestion_approval(
        &self,
        node: &StoredNode,
        binding: &IntakeBinding<'_>,
    ) -> Result<VerifiedApproval, Failure> {
        self.require_preview_signed_body()?;
        let proposal = self.load_proposal(binding.proposal_id)?;
        let scopes = proposal.scopes()?;
        if !self.proposal_allowed(&scopes, &self.req.principal, APPROVE | WRITE)? {
            return Err(proposal_not_found());
        }
        let row = self.query(
            "SELECT proposal_id, proposal_digest, review_event_id, result_task_id,
                    result_work_revision, result_version, parent_id, proposer, reviewer,
                    enrollment_issuer, grant_id, authority_lineage, reviewed_at, outcome, credential_mechanism
             FROM workflow_staged_follow_up_approvals WHERE proposal_id = ?1",
            &[json!(binding.proposal_id)],
        )?.pop().ok_or_else(stale_approval)?;
        let approval: StoredApproval =
            serde_json::from_value(row).map_err(|_| Failure::internal())?;
        if approval.reviewer != self.req.principal {
            return Err(Failure::forbidden());
        }
        let change: Change = decode(&proposal.change)?;
        if !approval.matches(
            proposal.id.as_str(),
            &change,
            binding.review_event_id,
            &node.id,
            binding.revision,
        ) || approval.proposal_digest != binding.proposal_digest
            || approval.outcome != "approved"
            || proposal.outcome != approval.outcome
            || proposal.proposer != approval.proposer
            || proposal.reviewer.as_deref() != Some(approval.reviewer.as_str())
            || proposal.reviewed_at != Some(approval.reviewed_at)
            || !matches!(
                approval.credential_mechanism.as_str(),
                "nostr" | "jwt_dpop" | "oidc_dpop"
            )
            || proposal
                .resulting_revisions
                .as_deref()
                .map(decode::<Value>)
                .transpose()?
                != Some(json!([{"id": node.id, "version": approval.result_version}]))
        {
            return Err(stale_approval());
        }
        let persisted_lineage: Value = decode(&approval.authority_lineage)?;
        let live_lineage = self.staged_follow_up_authority(
            &proposal,
            &scopes,
            &node.path,
            &approval.grant_id,
            &approval.enrollment_issuer,
        )?;
        let proposal_review = Lineage::parse(live_lineage).map_err(|_| Failure::forbidden())?;
        if proposal_review != Lineage::parse(persisted_lineage)?
            || self.key_revoked(&approval.enrollment_issuer)?
        {
            return Err(Failure::forbidden());
        }
        let grant = self.scoped_workflow_approval_grant(binding.workflow_grant_id, &node.path)?;
        let intake_review =
            Lineage::parse(self.claim_lineage(&grant.id)?).map_err(|_| Failure::forbidden())?;
        let verified = VerifiedApproval {
            approval,
            proposal_review,
            intake_review,
        };
        if !verified.authorities().independent_review() {
            return Err(Failure::forbidden());
        }
        Ok(verified)
    }

    fn require_unselected_suggestion(
        &self,
        node: &StoredNode,
        revision: i64,
    ) -> Result<(), Failure> {
        if self
            .query(UNSELECTED_SUGGESTION, &[json!(node.id), json!(revision)])?
            .is_empty()
        {
            return Err(stale_approval());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn chain(id: &str, recipient: &str, delegate: &str) -> Lineage {
        Lineage::parse(json!([
            json!({"id": id, "recipient": recipient, "issuer": delegate, "parent_id": "delegate"}),
            json!({"id": "delegate", "recipient": delegate, "issuer": "root", "parent_id": "root"}),
            json!({"id": "root", "recipient": "root", "issuer": "root", "parent_id": null}),
        ]))
        .unwrap()
    }

    #[derive(Deserialize)]
    struct HostedWitness {
        database: std::path::PathBuf,
        case: String,
        parent: String,
        task: String,
        proposal_id: String,
        proposal_digest: String,
        review_event_id: String,
        workflow_grant: String,
        review_grant: String,
        review_ancestor: String,
        reviewer: String,
        issuer: String,
        operator: String,
        now_micros: i64,
    }

    struct TestDb(rusqlite::Connection, std::cell::Cell<bool>);

    impl crate::Db for TestDb {
        fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
            use rusqlite::types::ValueRef;
            let args = args.iter().map(|arg| match arg {
                Value::Null => rusqlite::types::Value::Null,
                Value::Number(n) => rusqlite::types::Value::Integer(n.as_i64().unwrap()),
                Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                _ => panic!("unexpected fixture parameter {arg}"),
            });
            let mut statement = self.0.prepare(sql).map_err(|error| error.to_string())?;
            let columns: Vec<_> = statement
                .column_names()
                .into_iter()
                .map(str::to_owned)
                .collect();
            let rows = statement
                .query_map(rusqlite::params_from_iter(args), |row| {
                    let mut output = serde_json::Map::new();
                    for (index, name) in columns.iter().enumerate() {
                        let value = match row.get_ref(index)? {
                            ValueRef::Null => Value::Null,
                            ValueRef::Integer(value) => json!(value),
                            ValueRef::Text(value) => json!(std::str::from_utf8(value).unwrap()),
                            other => panic!("unexpected fixture column {other:?}"),
                        };
                        output.insert(name.clone(), value);
                    }
                    Ok(Value::Object(output))
                })
                .map_err(|error| error.to_string())?;
            let mut rows: Vec<_> = rows
                .collect::<Result<_, _>>()
                .map_err(|error| error.to_string())?;
            if self.1.get()
                && sql.contains("WITH RECURSIVE lineage(id, parent_id, issuer, recipient, depth)")
            {
                rows.pop();
            }
            Ok(rows)
        }
    }

    #[test]
    #[ignore = "requires signed SQLite and workerd fixtures; run qa/workflow_signed_suggestion_witness.py"]
    fn signed_persisted_witnesses() {
        let manifest = std::env::var_os("TIX_SIGNED_SUGGESTION_WITNESSES").unwrap();
        let fixtures: Vec<HostedWitness> =
            serde_json::from_slice(&std::fs::read(manifest).unwrap()).unwrap();
        assert_eq!(fixtures.len(), 4);
        for fixture in fixtures {
            let database = TestDb(
                rusqlite::Connection::open(&fixture.database).unwrap(),
                std::cell::Cell::new(false),
            );
            let req = crate::Request {
                method: "POST".into(),
                route: "/test-only/suggestion-witness".into(),
                body: b"{}".to_vec(),
                principal: fixture.reviewer.clone(),
                event_id: "internal-test-probe".into(),
                valid_until: fixture.now_micros / 1_000_000 + 60,
                now: fixture.now_micros / 1_000_000 + 1,
                operator: fixture.operator.clone(),
            };
            let mut operation = Operation::new(&database, &req, "", fixture.now_micros + 1_000_000);
            operation.mechanism = Some("nostr");
            let node = operation.load_node(&fixture.task).unwrap();
            let binding = |grant| IntakeBinding {
                proposal_id: &fixture.proposal_id,
                proposal_digest: &fixture.proposal_digest,
                review_event_id: &fixture.review_event_id,
                revision: 1,
                workflow_grant_id: grant,
            };
            for grant in [&fixture.review_grant, &fixture.workflow_grant] {
                let approval = operation
                    .verify_staged_suggestion_approval(&node, &binding(grant))
                    .unwrap_or_else(|error| panic!("{} {grant}: {error:?}", fixture.case));
                assert_eq!(approval.approval.enrollment_issuer, fixture.issuer);
                assert_eq!(approval.proposal_review.0[0].id, fixture.review_grant);
                assert_eq!(approval.intake_review.0[0].id, *grant);
            }
            operation.require_unselected_suggestion(&node, 1).unwrap();
            let check = || {
                operation
                    .verify_staged_suggestion_approval(&node, &binding(&fixture.workflow_grant))
            };
            let failure_status = |expected| match check() {
                Ok(_) => panic!("{}: expected {expected}", fixture.case),
                Err(error) => assert_eq!(error.status, expected, "{}: {error:?}", fixture.case),
            };
            let store = &database.0;
            for grant in [
                &fixture.review_grant,
                &fixture.review_ancestor,
                &fixture.workflow_grant,
            ] {
                store.execute_batch("SAVEPOINT fixture").unwrap();
                store
                    .execute(
                        "UPDATE grants SET revoked_at = ?1 WHERE id = ?2",
                        (req.now, grant),
                    )
                    .unwrap();
                failure_status(403);
                store
                    .execute_batch("ROLLBACK TO fixture; RELEASE fixture")
                    .unwrap();
            }
            store.execute_batch("SAVEPOINT fixture").unwrap();
            store
                .execute(
                    "UPDATE grants SET expires_at = ?1 WHERE id = ?2",
                    (req.now, &fixture.review_ancestor),
                )
                .unwrap();
            failure_status(403);
            store
                .execute_batch("ROLLBACK TO fixture; RELEASE fixture")
                .unwrap();

            store
                .execute_batch(
                    "SAVEPOINT fixture;
                DROP TRIGGER workflow_staged_follow_up_approval_no_update;",
                )
                .unwrap();
            store.execute("UPDATE workflow_staged_follow_up_approvals SET authority_lineage = '[]' WHERE proposal_id = ?1",
                [&fixture.proposal_id]).unwrap();
            failure_status(500);
            store
                .execute_batch("ROLLBACK TO fixture; RELEASE fixture")
                .unwrap();
            store
                .execute_batch(
                    "SAVEPOINT fixture; DROP TRIGGER workflow_staged_follow_up_approval_no_update;",
                )
                .unwrap();
            store.execute(
                "UPDATE workflow_staged_follow_up_approvals
                 SET authority_lineage = json_set(authority_lineage, '$[0].recipient', 'historical-other')
                 WHERE proposal_id = ?1", [&fixture.proposal_id],
            ).unwrap();
            failure_status(403);
            store
                .execute_batch("ROLLBACK TO fixture; RELEASE fixture")
                .unwrap();
            database.1.set(true);
            failure_status(403);
            database.1.set(false);

            // Exercise the same selection predicate against each real migrated
            // project database, retaining the legacy writes for unselected work.
            for denial in [
                "UPDATE nodes SET task_open = 0 WHERE id = ?1",
                "UPDATE nodes SET accepted_at = 1, accepted_by = 'fixture' WHERE id = ?1",
                "UPDATE nodes SET version = 2 WHERE id = ?1",
                "INSERT INTO task_claim_acquisitions (generation, task_id, owner, acquired_at, forced)
                 VALUES ('fixture', ?1, 'fixture', 1, 0)",
                "INSERT INTO task_leases (task_id, owner, token, expires_at)
                 VALUES (?1, 'fixture', 'fixture', 1)",
                "INSERT INTO edges (from_id, to_id, kind)
                 SELECT ?1, parent_id, 'depends_on' FROM workflow_staged_follow_up_approvals
                 WHERE result_task_id = ?1",
            ] {
                store.execute_batch("SAVEPOINT fixture").unwrap();
                store.execute(denial, [&fixture.task]).unwrap_or_else(|error| {
                    panic!("{} {denial}: {error}", fixture.case)
                });
                let denied = operation.require_unselected_suggestion(&node, 1).unwrap_err();
                assert_eq!(denied.status, 409, "{} {denial}: {denied:?}", fixture.case);
                store.execute_batch("ROLLBACK TO fixture; RELEASE fixture").unwrap();
                operation.require_unselected_suggestion(&node, 1).unwrap();
            }
            store
                .execute_batch(
                    "SAVEPOINT fixture;
                 INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
                 VALUES ('legacy-fixture', 'test-workflow', '1.0.0', 'test');",
                )
                .unwrap();
            store.execute(
                "INSERT INTO task_workflow_pins (task_id, digest, state) VALUES (?1, 'legacy-fixture', 'suggestion-review')",
                [&fixture.task],
            ).unwrap();
            assert_eq!(
                operation
                    .require_unselected_suggestion(&node, 1)
                    .unwrap_err()
                    .status,
                409
            );
            store
                .execute_batch("ROLLBACK TO fixture; RELEASE fixture")
                .unwrap();
            if fixture.parent == "managed" {
                store.execute_batch(
                    "SAVEPOINT fixture;
                     INSERT INTO workflow_phases (id, path) VALUES ('fixture-blocker', '/task/phase-fixture/');
                     INSERT INTO workflow_phase_prerequisites (consumer_id, producer_id)
                     VALUES ('managed-phase', 'fixture-blocker');",
                ).unwrap();
                assert_eq!(
                    operation
                        .require_unselected_suggestion(&node, 1)
                        .unwrap_err()
                        .status,
                    409
                );
                store
                    .execute_batch("ROLLBACK TO fixture; RELEASE fixture")
                    .unwrap();
            }
            operation.require_unselected_suggestion(&node, 1).unwrap();
            eprintln!(
                "{}: verified real signed approval and both lineages",
                fixture.case
            );
        }
    }

    #[test]
    fn sql_requires_open_unaccepted_unpinned_and_never_claimed_child() {
        let store = rusqlite::Connection::open_in_memory().unwrap();
        store.execute_batch(
            "CREATE TABLE nodes (id TEXT, task_open INTEGER, accepted_at INTEGER,
                accepted_by TEXT, accepted_implicitly INTEGER, version INTEGER);
             CREATE TABLE task_work_state (task_id TEXT, effective_revision INTEGER, pending_revision INTEGER);
             CREATE TABLE task_workflow_pins (task_id TEXT);
             CREATE TABLE task_claim_acquisitions (task_id TEXT);
             CREATE TABLE task_leases (task_id TEXT);
             CREATE TABLE workflow_working_role_leases (task_id TEXT);
             CREATE TABLE workflow_phase_members (phase_id TEXT, task_id TEXT);
             CREATE TABLE workflow_blocked_phase_edges (consumer_id TEXT);
             CREATE TABLE edges (from_id TEXT, to_id TEXT, kind TEXT);
             CREATE TABLE task_state (task_id TEXT, completed_at INTEGER);
             INSERT INTO nodes VALUES ('child', 1, NULL, NULL, 0, 1);",
        ).unwrap();
        let eligible = || {
            store.query_row(UNSELECTED_SUGGESTION, ("child", 1), |row| {
                row.get::<_, i64>(0)
            })
        };
        assert_eq!(eligible().unwrap(), 1);
        for statement in [
            "UPDATE nodes SET task_open = 0",
            "UPDATE nodes SET accepted_at = 1",
            "UPDATE nodes SET accepted_by = 'ordinary-acceptor'",
            "UPDATE nodes SET accepted_implicitly = 1",
            "UPDATE nodes SET version = 2",
            "INSERT INTO task_work_state VALUES ('child', 2, NULL)",
            "INSERT INTO task_work_state VALUES ('child', 1, 2)",
            "INSERT INTO task_workflow_pins VALUES ('child')",
            "INSERT INTO task_claim_acquisitions VALUES ('child')",
            "INSERT INTO task_leases VALUES ('child')",
            "INSERT INTO workflow_working_role_leases VALUES ('child')",
            "INSERT INTO workflow_phase_members VALUES ('phase', 'child');
             INSERT INTO workflow_blocked_phase_edges VALUES ('phase')",
            "INSERT INTO edges VALUES ('child', 'dependency', 'depends_on')",
        ] {
            store.execute_batch("SAVEPOINT denial").unwrap();
            store.execute_batch(statement).unwrap();
            assert!(
                matches!(eligible(), Err(rusqlite::Error::QueryReturnedNoRows)),
                "{statement}"
            );
            store
                .execute_batch("ROLLBACK TO denial; RELEASE denial")
                .unwrap();
        }
    }

    #[test]
    fn binds_review_event_and_typed_proposal_change_as_well_as_task_revision() {
        let change: Change = serde_json::from_value(json!({
            "kind": "follow_up", "parent_id": "parent", "expected_version": 1,
            "id": "child", "title": "Café",
        }))
        .unwrap();
        let stored: StoredApproval = serde_json::from_value(json!({
            "proposal_id": "proposal", "proposal_digest": digest_json(CHANGE_DOMAIN, &json!(change)),
            "review_event_id": "event", "result_task_id": "child", "result_work_revision": 1,
            "result_version": 1, "parent_id": "parent", "proposer": "proposer", "reviewer": "reviewer",
            "enrollment_issuer": "issuer", "grant_id": "proposal-review", "authority_lineage": "[]",
            "reviewed_at": 1, "outcome": "approved", "credential_mechanism": "nostr",
        })).unwrap();
        assert!(stored.matches("proposal", &change, "event", "child", 1));
        assert!(!stored.matches("proposal", &change, "different-event", "child", 1));
        let altered: Change = serde_json::from_value(json!({
            "kind": "follow_up", "parent_id": "parent", "expected_version": 1,
            "id": "child", "title": "Different title",
        }))
        .unwrap();
        assert!(!stored.matches("proposal", &altered, "event", "child", 1));
        assert!(!stored.matches("different-proposal", &change, "event", "child", 1));
        assert!(!stored.matches("proposal", &change, "event", "different-task", 1));
        assert!(!stored.matches("proposal", &change, "event", "child", 2));
    }
    #[test]
    fn rejects_missing_root_parent_and_wrong_signed_leaf() {
        let root = json!({"id": "root", "recipient": "root", "issuer": "root"});
        assert!(Lineage::parse(json!([root])).is_err());
        let review = chain("proposal-review", "wrong-actor", "proposal-delegate");
        let current = chain("workflow-review", "reviewer", "workflow-delegate");
        let authorities = IntakeAuthorities {
            proposer: "proposer",
            reviewer: "reviewer",
            issuer: "issuer",
            proposal_review: &review,
            intake_review: &current,
        };
        assert!(!authorities.independent_review());
    }

    #[test]
    fn rejects_proposer_and_issuer_in_either_review_lineage() {
        let clean = chain("proposal-review", "reviewer", "proposal-delegate");
        for forbidden in ["proposer", "issuer"] {
            let related = chain("workflow-review", "reviewer", forbidden);
            let authorities = IntakeAuthorities {
                proposer: "proposer",
                reviewer: "reviewer",
                issuer: "issuer",
                proposal_review: &clean,
                intake_review: &related,
            };
            assert!(!authorities.independent_review(), "{forbidden}");
        }
    }

    #[test]
    fn permits_only_common_terminal_root() {
        let root_chain = |root: &str, delegate: &str| {
            Lineage::parse(json!([
                {"id": "leaf", "recipient": "reviewer", "issuer": delegate, "parent_id": "delegate"},
                {"id": "delegate", "recipient": delegate, "issuer": root, "parent_id": "root"},
                {"id": "root", "recipient": root, "issuer": root, "parent_id": null},
            ])).unwrap()
        };
        let original = root_chain("trust-a", "delegate-a");
        let same_root = chain("enrollment", "issuer", "delegate-b");
        let shared_root = root_chain("root", "delegate-a");
        assert!(!shared_root.shares_delegated_authority(&same_root));
        let parent = chain("enrollment", "issuer", "trust-a");
        assert!(original.shares_delegated_authority(&parent));
        assert!(parent.shares_delegated_authority(&original));
    }

    #[test]
    fn enrollment_checks_both_lineages_and_proposer() {
        let old = chain("proposal-review", "reviewer", "old-delegate");
        let current = chain("workflow-review", "reviewer", "current-delegate");
        let authorities = IntakeAuthorities {
            proposer: "proposer",
            reviewer: "reviewer",
            issuer: "issuer",
            proposal_review: &old,
            intake_review: &current,
        };
        let independent = chain("issuance", "issuer", "issuance-delegate");
        assert!(authorities.independent_review());
        assert!(authorities.independent_enrollment("issuer", "builder", &independent));
        for builder in [
            "proposer",
            "old-delegate",
            "current-delegate",
            "reviewer",
            "issuer",
        ] {
            assert!(
                !authorities.independent_enrollment("issuer", builder, &independent),
                "{builder}"
            );
        }
        for delegate in [
            "proposer",
            "old-delegate",
            "current-delegate",
            "reviewer",
            "builder",
        ] {
            let related = chain("issuance", "issuer", delegate);
            assert!(
                !authorities.independent_enrollment("issuer", "builder", &related),
                "{delegate}"
            );
        }
        assert!(!authorities.independent_enrollment("alternate-issuer", "builder", &independent));
    }
}
