use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Failure, workflow_artifacts::valid_sha256};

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
        "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13" => (
            include_str!("../../workflow/packages/predetermined-tree-lifecycle-preview.ttl"),
            "0f19db30b88a900fd8de808a762e6ef271a6287b996d0d54d338b3b14fd00db7",
        ),
        "7be7a1e562b7ff7bf5b86defe14da2f40a8dbf723a2f57d94f2e4d93915a33f4" => (
            include_str!("../../workflow/packages/suggestion-pool-lifecycle-preview.ttl"),
            "040d8076639e248fc37fd98c52edc7819a27a3bcb9731e6b9387ee15dd6ac992",
        ),
        _ => return false,
    };
    source == reviewed_source && format!("{:x}", Sha256::digest(source.as_bytes())) == source_sha256
}
