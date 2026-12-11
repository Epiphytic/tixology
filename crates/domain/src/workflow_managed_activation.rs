use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_workflow::Package;

use crate::{Failure, Operation, workflow_artifacts::valid_sha256, workflow_registry::hex_digest};

const MAX_REPORT_BYTES: usize = 65_536;
const POLICY: Option<&str> = option_env!("TIXOLOGY_MANAGED_WORKFLOW_POLICY");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    harness_version: String,
    harness_sha256: String,
    engine_revision: String,
    projects: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    project: String,
    package_digest: String,
    harness_version: String,
    harness_sha256: String,
    engine_version: String,
    engine_revision: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GateCases {
    // Each pair records the expected successful and fail-closed traces.
    disabled: [String; 2],
    enabled: [String; 2],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    transition: String,
    sqlite: GateCases,
    workerd: GateCases,
}

fn policy() -> Result<Option<&'static Policy>, Failure> {
    static PARSED: OnceLock<Result<Option<Policy>, ()>> = OnceLock::new();
    PARSED
        .get_or_init(|| {
            POLICY
                .map(|raw| {
                    let policy: Policy = serde_json::from_str(raw).map_err(|_| ())?;
                    if policy.harness_version.is_empty()
                        || !valid_sha256(&policy.harness_sha256)
                        || !valid_sha256(&policy.engine_revision)
                        || policy
                            .projects
                            .values()
                            .flatten()
                            .any(|hash| !valid_sha256(hash))
                    {
                        return Err(());
                    }
                    Ok(policy)
                })
                .transpose()
        })
        .as_ref()
        .map(Option::as_ref)
        .map_err(|_| Failure::internal())
}

fn qualification_required() -> Failure {
    Failure::new(409, "a current managed workflow qualification is required")
}

fn report_hash(report: &str) -> String {
    format!("{:x}", Sha256::digest(report.as_bytes()))
}

impl Policy {
    fn report_is_allowed(&self, project: &str, hash: &str) -> bool {
        self.projects
            .get(project)
            .is_some_and(|reports| reports.contains(hash))
    }

    fn matches_runtime(&self, report: &Report, project: &str, digest: &str) -> bool {
        report.project == project
            && report.package_digest == digest
            && report.harness_version == self.harness_version
            && report.harness_sha256 == self.harness_sha256
            && report.engine_version == env!("CARGO_PKG_VERSION")
            && report.engine_revision == self.engine_revision
    }
}

impl Report {
    fn covers(&self, package: &Package) -> bool {
        let expected: BTreeSet<_> = package.transitions().map(|step| step.id()).collect();
        let mut evidence = BTreeSet::new();
        let mut actual = BTreeSet::new();
        self.cases.iter().all(|case| {
            actual.insert(case.transition.as_str())
                && [&case.sqlite, &case.workerd].into_iter().all(|host| {
                    host.disabled
                        .iter()
                        .chain(&host.enabled)
                        .all(|hash| valid_sha256(hash) && evidence.insert(hash))
                })
        }) && actual == expected
    }
}

impl Operation<'_> {
    pub(super) fn require_signed_workflow_administration(&self) -> Result<(), Failure> {
        if matches!(self.mechanism, Some("nostr" | "jwt_dpop" | "oidc_dpop")) {
            return Ok(());
        }
        Err(Failure::new(
            403,
            "managed workflow administration requires a signed request body",
        ))
    }

    pub(super) fn record_managed_workflow_enrollment(&self) -> Result<(), Failure> {
        if policy()
            .ok()
            .flatten()
            .is_some_and(|policy| policy.projects.contains_key(self.project))
        {
            self.query(
                "INSERT INTO workflow_managed_project (enrolled) VALUES (1) ON CONFLICT DO NOTHING",
                &[],
            )?;
        }
        Ok(())
    }

    pub(super) fn requires_managed_workflow_qualification(&self) -> Result<bool, Failure> {
        Ok(
            policy()?.is_some_and(|policy| policy.projects.contains_key(self.project))
                || !self
                    .query("SELECT 1 FROM workflow_managed_project", &[])?
                    .is_empty(),
        )
    }

    pub(super) fn verify_managed_workflow_report(
        &self,
        package: &Package,
        raw: &str,
    ) -> Result<String, Failure> {
        if raw.len() > MAX_REPORT_BYTES || raw.is_empty() {
            return Err(Failure::bad_request(
                "invalid managed workflow qualification report size",
            ));
        }
        let report: Report = serde_json::from_str(raw)
            .map_err(|_| Failure::bad_request("invalid managed workflow qualification report"))?;
        let digest = hex_digest(package.digest());
        let hash = report_hash(raw);
        if !policy()?.is_some_and(|policy| {
            policy.report_is_allowed(self.project, &hash)
                && policy.matches_runtime(&report, self.project, &digest)
        }) || !report.covers(package)
        {
            return Err(qualification_required());
        }
        Ok(hash)
    }

    pub(super) fn active_workflow_qualification(
        &self,
        workflow: &str,
        generation: i64,
    ) -> Result<Option<Value>, Failure> {
        self.query(
            "SELECT report_sha256, report FROM workflow_activation_qualifications
             WHERE workflow_id = ?1 AND generation = ?2",
            &[json!(workflow), json!(generation)],
        )
        .map(|mut rows| rows.pop())
    }

    pub(super) fn qualification_is_current(
        &self,
        row: &Value,
        digest: &str,
    ) -> Result<bool, Failure> {
        let raw = row["report"].as_str().ok_or_else(Failure::internal)?;
        let hash = row["report_sha256"]
            .as_str()
            .ok_or_else(Failure::internal)?;
        let Ok(report) = serde_json::from_str::<Report>(raw) else {
            return Ok(false);
        };
        Ok(policy()?.is_some_and(|policy| {
            policy.report_is_allowed(self.project, hash)
                && policy.matches_runtime(&report, self.project, digest)
                && report_hash(raw) == hash
        }))
    }

    pub(super) fn require_qualified_managed_workflow(&self, digest: &str) -> Result<(), Failure> {
        if !self.requires_managed_workflow_qualification()? {
            return Ok(());
        }
        let row = self
            .query(
                "SELECT qualification.report_sha256, qualification.report
             FROM workflow_activations activation
             JOIN workflow_activation_qualifications qualification USING (workflow_id, generation)
             WHERE activation.digest = ?1 AND activation.generation = (
                 SELECT MAX(generation) FROM workflow_activations
                  WHERE workflow_id = activation.workflow_id
             )",
                &[json!(digest)],
            )?
            .pop()
            .ok_or_else(qualification_required)?;
        if !self.qualification_is_current(&row, digest)? {
            return Err(qualification_required());
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "workflow-role-preview"))]
mod tests {
    use super::*;

    #[test]
    fn largest_working_package_report_fits_activation_request() {
        let source = include_str!(
            "../../workflow/tests/fixtures/predetermined-tree-lifecycle-working-hold-rework-preview.ttl"
        );
        let package = Package::parse_turtle(source).unwrap();
        let mut trace = 0;
        let mut pair = || {
            std::array::from_fn::<_, 2, _>(|_| {
                trace += 1;
                format!("{trace:064x}")
            })
        };
        let cases: Vec<_> = package
            .transitions()
            .map(|transition| {
                json!({
                    "transition": transition.id(),
                    "sqlite": {"disabled": pair(), "enabled": pair()},
                    "workerd": {"disabled": pair(), "enabled": pair()},
                })
            })
            .collect();
        assert_eq!(cases.len(), 52);
        let raw = json!({
            "project": "workflow-preview-retention",
            "package_digest": hex_digest(package.digest()),
            "harness_version": "0.13.1",
            "harness_sha256": "a".repeat(64),
            "engine_version": env!("CARGO_PKG_VERSION"),
            "engine_revision": "b".repeat(64),
            "cases": cases,
        })
        .to_string();
        let report: Report = serde_json::from_str(&raw).unwrap();
        assert!(report.covers(&package));
        assert!(raw.len() <= MAX_REPORT_BYTES);
        let body = json!({
            "workflow": package.id(),
            "digest": report.package_digest,
            "expected_generation": 1,
            "idempotency_key": "qualification",
            "qualification_report": raw,
        })
        .to_string();
        assert!(
            body.len() <= crate::MAX_BODY_BYTES,
            "body size {}",
            body.len()
        );
        println!(
            "{} transitions, {} evidence digests, {} request bytes",
            cases.len(),
            trace,
            body.len()
        );
    }
}
