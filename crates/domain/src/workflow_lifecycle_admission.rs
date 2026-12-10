use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    workflow_artifacts::valid_sha256,
    workflow_registry::{LIFECYCLE_CLAIM_DIGEST, LIFECYCLE_PHASE_DIGEST, LIFECYCLE_WORKING_DIGEST},
};

// These values configure a qualification build. They do not attest its provenance.
const HARNESS_REVISION: Option<&str> = option_env!("TIXOLOGY_LIFECYCLE_HARNESS_REVISION");
const HARNESS_SHA256: Option<&str> = option_env!("TIXOLOGY_LIFECYCLE_HARNESS_SHA256");
const ENGINE_REVISION: Option<&str> = option_env!("TIXOLOGY_LIFECYCLE_ENGINE_REVISION");
const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct StagedQualification {
    pub(super) harness_revision: String,
    pub(super) harness_sha256: String,
    pub(super) engine_revision: String,
    pub(super) engine_version: String,
}

impl StagedQualification {
    pub(super) fn matches_configured_build(&self) -> Result<bool, Failure> {
        let (Some(harness_revision), Some(harness_sha256), Some(engine_revision)) =
            (HARNESS_REVISION, HARNESS_SHA256, ENGINE_REVISION)
        else {
            return Err(invalid_binding());
        };
        if !valid_revision(harness_revision)
            || !valid_sha256(harness_sha256)
            || !valid_revision(engine_revision)
            || !valid_revision(&self.harness_revision)
            || !valid_sha256(&self.harness_sha256)
            || !valid_revision(&self.engine_revision)
            || self.engine_version.is_empty()
        {
            return Err(invalid_binding());
        }
        Ok(self.harness_revision == harness_revision
            && self.harness_sha256 == harness_sha256
            && self.engine_revision == engine_revision
            && self.engine_version == ENGINE_VERSION)
    }
}

fn valid_revision(revision: &str) -> bool {
    revision.len() == 40
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn invalid_binding() -> Failure {
    Failure::bad_request("invalid staged lifecycle qualification binding")
}

pub(super) fn exact_lifecycle_source(digest: &str, source: &str) -> bool {
    let (reviewed_source, source_sha256) = match digest {
        LIFECYCLE_PHASE_DIGEST => (
            include_str!("../../workflow/packages/predetermined-tree-lifecycle-preview.ttl"),
            "0f19db30b88a900fd8de808a762e6ef271a6287b996d0d54d338b3b14fd00db7",
        ),
        LIFECYCLE_CLAIM_DIGEST => (
            include_str!("../../workflow/packages/predetermined-tree-lifecycle-claim-preview.ttl"),
            "a5b4d15033d3b823bd7d4fbc347053d3cb7ca253543a753a619ad513afe28641",
        ),
        LIFECYCLE_WORKING_DIGEST => (
            include_str!(
                "../../workflow/packages/predetermined-tree-lifecycle-working-preview.ttl"
            ),
            "16e1240f186c25346a048a4c3c0fa0858da0ec67e1df060d96ca4898873195c2",
        ),
        "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4" => (
            include_str!("../../workflow/packages/suggestion-pool-lifecycle-preview.ttl"),
            "040d8076639e248fc37fd98c52edc7819a27a3bcb9731e6b9387ee15dd6ac992",
        ),
        _ => return false,
    };
    source == reviewed_source && format!("{:x}", Sha256::digest(source.as_bytes())) == source_sha256
}

impl Operation<'_> {
    /// Only the predetermined tree has a lifecycle intake adapter.
    pub(super) fn lifecycle_pin_digest(&self, digest: &str) -> Result<bool, Failure> {
        let qualified = matches!(digest, LIFECYCLE_PHASE_DIGEST | LIFECYCLE_CLAIM_DIGEST)
            || (digest == LIFECYCLE_WORKING_DIGEST
                && option_env!("TIXOLOGY_LIFECYCLE_WORKING_ROLES") == Some("1"));
        if !qualified {
            return Ok(false);
        }
        let staged = self
            .query(
                "SELECT s.harness_revision, s.harness_sha256, s.engine_revision, s.engine_version,
                    p.turtle
             FROM workflow_lifecycle_staged_admissions s
             JOIN workflow_packages p USING (digest)
             WHERE s.digest = ?1",
                &[json!(digest)],
            )?
            .pop();
        let Some(mut staged) = staged else {
            return Ok(false);
        };
        let turtle = staged
            .as_object_mut()
            .ok_or_else(Failure::internal)?
            .remove("turtle")
            .ok_or_else(Failure::internal)?;
        if !turtle
            .as_str()
            .is_some_and(|source| exact_lifecycle_source(digest, source))
        {
            return Err(Failure::internal());
        }
        let qualification: StagedQualification =
            serde_json::from_value(staged).map_err(|_| Failure::internal())?;
        Ok(qualification.matches_configured_build().unwrap_or(false))
    }
}
