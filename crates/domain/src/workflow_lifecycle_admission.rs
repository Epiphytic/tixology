use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    Failure, Operation, workflow_artifacts::valid_sha256, workflow_registry::StagedProfile,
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

impl Operation<'_> {
    pub(super) fn held_successor_available(
        &self,
        profile: StagedProfile,
        digest: &str,
    ) -> Result<bool, Failure> {
        if !profile.supports_explicit_integration_hold() {
            return Ok(true);
        }
        if !profile.qualified_on_build() || self.query(
            "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'workflow_working_profile_capabilities'",
            &[],
        )?.is_empty() {
            return Ok(false);
        }
        Ok(!self.query(
            "SELECT 1 FROM workflow_working_profiles profile
             JOIN workflow_working_profile_intakes intake ON intake.digest = profile.digest
             JOIN workflow_working_profile_capabilities capability ON capability.digest = profile.digest
             WHERE profile.digest = ?1 AND profile.approval_gate = ?4 AND intake.initial_state = ?2
               AND intake.intake_transition = ?3 AND intake.ordinal = 1
               AND capability.capability = 'explicit-integration-hold'",
            &[json!(digest), json!(profile.initial_state()), json!(profile.intake_transition()), json!(profile.working_approval_gate())],
        )?.is_empty())
    }

    pub(super) fn qualified_staged_profile(
        &self,
        digest: &str,
    ) -> Result<Option<StagedProfile>, Failure> {
        let Some(profile) =
            StagedProfile::recognize(digest).filter(|profile| profile.qualified_on_build())
        else {
            return Ok(None);
        };
        if !self.held_successor_available(profile, digest)? {
            return Ok(None);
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
            return Ok(None);
        };
        let turtle = staged
            .as_object_mut()
            .ok_or_else(Failure::internal)?
            .remove("turtle")
            .ok_or_else(Failure::internal)?;
        if !turtle
            .as_str()
            .is_some_and(|source| profile.matches_source(source))
        {
            return Err(Failure::internal());
        }
        let qualification: StagedQualification =
            serde_json::from_value(staged).map_err(|_| Failure::internal())?;
        Ok(qualification
            .matches_configured_build()
            .unwrap_or(false)
            .then_some(profile))
    }
}
