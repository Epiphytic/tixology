mod intake;

use super::{Approval, Change, Proposal, Scopes, child_of, decode, proposal_not_found};
use crate::{
    Failure, Operation,
    authority::{APPROVE, SUGGEST, WRITE, validate_principal},
    validate_id,
    workflow_artifacts::valid_sha256,
    workflow_enrollment::lineage_includes,
    workflow_events::digest_json,
};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const CHANGE_DOMAIN: &[u8] = b"tixology-staged-follow-up-change-v1\0";
const REQUEST_DOMAIN: &[u8] = b"tixology-staged-follow-up-approval-request-v1\0";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    proposal_digest: String,
    review_grant_id: String,
    enrollment_issuer: String,
    idempotency_key: String,
}

fn request_digest(body: &[u8]) -> String {
    let mut hash = Sha256::new();
    hash.update(REQUEST_DOMAIN);
    hash.update(body);
    format!("{:x}", hash.finalize())
}

fn key_conflict() -> Failure {
    Failure::new(
        409,
        "staged follow-up approval key was used for different input",
    )
}

fn receipt(row: Value) -> Result<Value, Failure> {
    let lineage: Value = decode(
        row["authority_lineage"]
            .as_str()
            .ok_or_else(Failure::internal)?,
    )?;
    Ok(json!({
        "schema_version": 1,
        "proposal_id": row["proposal_id"],
        "proposal_digest": row["proposal_digest"],
        "proposer": row["proposer"],
        "reviewer": row["reviewer"],
        "signed_event_id": row["review_event_id"],
        "idempotency_key": row["request_id"],
        "grant_id": row["grant_id"],
        "authority_lineage": lineage,
        "reviewed_at": row["reviewed_at"],
        "outcome": row["outcome"],
        "result": {
            "task_id": row["result_task_id"],
            "node_version": row["result_version"],
            "work_revision": row["result_work_revision"],
        },
        "parent_id": row["parent_id"],
        "enrollment_issuer": row["enrollment_issuer"],
        "credential_mechanism": row["credential_mechanism"],
    }))
}

impl Operation<'_> {
    pub(crate) fn approve_staged_follow_up(&self, id: &str) -> Result<Value, Failure> {
        self.require_preview_signed_body()?;
        let input: Input = self.parse()?;
        validate_id(&input.review_grant_id)?;
        validate_id(&input.idempotency_key)?;
        validate_principal(&input.enrollment_issuer)?;
        if !valid_sha256(&input.proposal_digest) {
            return Err(Failure::bad_request(
                "invalid staged follow-up proposal digest",
            ));
        }

        let proposal = self.load_proposal(id)?;
        let scopes = proposal.scopes()?;
        if !self.proposal_allowed(&scopes, &self.req.principal, APPROVE | WRITE)? {
            return Err(proposal_not_found());
        }
        let change: Change = decode(&proposal.change)?;
        let Change::FollowUp {
            parent_id,
            id: child_id,
            title,
            ..
        } = &change
        else {
            return Err(Failure::bad_request(
                "staged approval requires a follow-up proposal",
            ));
        };
        let parent = self.load_node(parent_id)?;
        let child = child_of(&parent, child_id, title)?;
        let lineage = self.staged_follow_up_authority(
            &proposal,
            &scopes,
            &child.path,
            &input.review_grant_id,
            &input.enrollment_issuer,
        )?;

        let fingerprint = request_digest(&self.req.body);
        if let Some(prior) = self
            .query(
                "SELECT * FROM workflow_staged_follow_up_approvals WHERE reviewer = ?1 AND request_id = ?2",
                &[json!(self.req.principal), json!(input.idempotency_key)],
            )?
            .pop()
        {
            if prior["proposal_id"] != id || prior["request_digest"] != fingerprint {
                return Err(key_conflict());
            }
            return receipt(prior);
        }
        if proposal.outcome != "pending" {
            return Err(Failure::new(409, "proposal already reviewed"));
        }
        if proposal
            .expires_at
            .is_some_and(|expires| expires <= self.req.now)
        {
            return Err(Failure::new(409, "staged follow-up proposal expired"));
        }
        if digest_json(CHANGE_DOMAIN, &json!(change)) != input.proposal_digest {
            return Err(Failure::new(
                409,
                "staged follow-up proposal digest is stale",
            ));
        }
        if self.key_revoked(&input.enrollment_issuer)?
            || !self.proposal_allowed(&scopes, &proposal.proposer, SUGGEST)?
            || self.reviewer_conferred_action(&proposal.proposer, &parent.path, SUGGEST)?
        {
            return Err(Failure::forbidden());
        }

        let Approval::Create(child, document, priority) = self.plan_approval(id, change)? else {
            return Err(Failure::internal());
        };
        let result = self.insert_unaccepted_follow_up(document, child, priority)?;
        let result_id = result["id"].as_str().ok_or_else(Failure::internal)?;
        let version = result["version"].as_i64().ok_or_else(Failure::internal)?;
        let revision = self.effective_work_revision(result_id)?.unwrap_or(version);
        let resulting = json!([{"id": result_id, "version": version}]).to_string();
        self.save_proposal_review(id, "approved", Some(resulting))?;
        let row = self.query(
            "INSERT INTO workflow_staged_follow_up_approvals
             (proposal_id, proposal_digest, proposer, reviewer, parent_id, result_task_id, result_version,
              result_work_revision, enrollment_issuer, grant_id, authority_lineage, review_event_id,
              request_id, request_digest, reviewed_at, outcome, credential_mechanism)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,'approved',?16)
             RETURNING *",
            &[
                json!(id), json!(input.proposal_digest), json!(proposal.proposer),
                json!(self.req.principal), json!(parent.id), json!(result_id), json!(version),
                json!(revision), json!(input.enrollment_issuer), json!(input.review_grant_id),
                json!(lineage.to_string()), json!(self.req.event_id), json!(input.idempotency_key),
                json!(fingerprint), json!(self.now_micros), json!(self.mechanism),
            ],
        )?.pop().ok_or_else(Failure::internal)?;
        self.mark_proposal_dirty(id)?;
        receipt(row)
    }

    fn staged_follow_up_authority(
        &self,
        proposal: &Proposal,
        scopes: &Scopes,
        child_path: &str,
        review_grant_id: &str,
        enrollment_issuer: &str,
    ) -> Result<Value, Failure> {
        // This is the single time-dependent authorization for both creation and
        // replay, in the same transaction as the sidecar. SQL checks structure.
        let grant = self
            .live_grant(review_grant_id)?
            .filter(|grant| {
                grant.recipient == self.req.principal
                    && grant.tree == "task"
                    && grant.actions & (APPROVE | WRITE) != 0
                    && child_path.starts_with(&grant.branch)
                    && scopes
                        .change
                        .iter()
                        .all(|path| path.starts_with(&grant.branch))
            })
            .ok_or_else(Failure::forbidden)?;
        let lineage = self.claim_lineage(&grant.id)?;
        let entries = lineage.as_array().ok_or_else(Failure::internal)?;
        if proposal.proposer == self.req.principal
            || enrollment_issuer == self.req.principal
            || enrollment_issuer == proposal.proposer
            || lineage_includes(entries, enrollment_issuer)
            || lineage_includes(entries, &proposal.proposer)
        {
            return Err(Failure::forbidden());
        }
        Ok(lineage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_binds_normalized_change_and_exact_signed_request_bytes() {
        let change: Change = serde_json::from_str(
            r#"{"kind":"follow_up","parent_id":"parent","expected_version":1,"id":"child","title":"Café"}"#,
        ).unwrap();
        assert_eq!(
            digest_json(CHANGE_DOMAIN, &json!(change)),
            "9052715f75a0809fc9cc00bcb90ea499302690fcea330d066e9355b74f9c9a0e",
        );
        let example = br#"{"proposal_digest":"c0ff","review_grant_id":"r"}"#;
        assert_eq!(
            request_digest(example),
            "1b0731f4a661afbb79dc6e0577ab75e1ee5c040d3b08cf5b7e51549b063346df",
        );
        assert_ne!(
            request_digest(example),
            request_digest(br#"{ "proposal_digest":"c0ff","review_grant_id":"r"}"#),
        );
    }
}
