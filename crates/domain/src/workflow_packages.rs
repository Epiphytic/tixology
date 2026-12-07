use std::{fmt::Write, sync::OnceLock};

use serde_json::{Value, json};
use tixology_workflow::{AdapterOperation, OFFICIAL_PACKAGE_SOURCES, Package};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{not_found, tree},
    workflow_events::{WorkflowAdapter, workflow_adapter},
};

// The legacy builder queue cannot select managed tasks. Workflow dispatch
// will authorize their distinct builder state using the pinned package.
macro_rules! legacy_workflow_gate {
    () => {
        "NOT EXISTS (SELECT 1 FROM task_workflow_pins pin WHERE pin.task_id = n.id)"
    };
}
pub(super) use legacy_workflow_gate;

pub(super) struct BuiltinPackage {
    digest: String,
    source: &'static str,
    pub(super) package: Package,
}

fn digest_hex(package: &Package) -> String {
    let mut digest = String::with_capacity(64);
    for byte in package.digest() {
        let _ = write!(digest, "{byte:02x}");
    }
    digest
}

fn builtins() -> Result<&'static [BuiltinPackage], Failure> {
    static BUILTINS: OnceLock<Result<Vec<BuiltinPackage>, tixology_workflow::ValidationError>> =
        OnceLock::new();
    BUILTINS
        .get_or_init(|| {
            OFFICIAL_PACKAGE_SOURCES
                .into_iter()
                .map(|source| {
                    let package = Package::parse_turtle(source)?;
                    let digest = digest_hex(&package);
                    Ok(BuiltinPackage {
                        digest,
                        source,
                        package,
                    })
                })
                .collect()
        })
        .as_ref()
        .map(Vec::as_slice)
        .map_err(|_| Failure::internal())
}

pub(super) fn known_workflow(iri: &str) -> Result<bool, Failure> {
    Ok(builtins()?.iter().any(|entry| entry.package.id() == iri))
}

pub(super) fn builtin(digest: &str) -> Result<&'static BuiltinPackage, Failure> {
    builtins()?
        .iter()
        .find(|entry| entry.digest == digest)
        .ok_or_else(|| Failure::bad_request("unknown workflow package digest"))
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

impl Operation<'_> {
    pub(super) fn read_workflow(&self, id: &str) -> Result<Value, Failure> {
        let node = self.load_node(id)?;
        if tree(&node.path) != "task" || !self.permitted("task", &node.path, READ)? {
            return Err(not_found());
        }
        let pin = self.workflow_pin(id)?;
        let mut result = json!({"id": id, "workflow": pin});
        if let Some(pin) = pin {
            let digest = pin["digest"].as_str().ok_or_else(Failure::internal)?;
            let state = pin["state"].as_str().ok_or_else(Failure::internal)?;
            let package = self.pinned_workflow_package(digest)?;
            let revision = self.effective_work_revision(id)?.unwrap_or(node.version);
            result["work_revision"] = json!(revision);
            let steps = package
                .steps_at(state)
                .map(|(role, event, transition)| {
                    let adapter = workflow_adapter(digest, transition.id());
                    let unavailable = match adapter {
                        Some(WorkflowAdapter::Enrollment) => {
                            self.enrollment_blocker(id, &node.path, &pin)?
                        }
                        Some(WorkflowAdapter::Artifact) => {
                            self.artifact_blocker(&node, digest, revision)?
                        }
                        Some(adapter) if adapter.is_artifact_review() => {
                            self.artifact_review_blocker(&node, digest, revision, adapter)?
                        }
                        Some(adapter) => self.intake_blocker(id, &node.path, adapter)?,
                        None => Some("missing_adapter"),
                    };
                    let mut step = json!({
                        "transition": transition.id(),
                        "role": role,
                        "event": event,
                        "operation": transition.operation().map(AdapterOperation::name),
                        "required_evidence": transition.evidence().iter()
                            .map(|item| item.name()).collect::<Vec<_>>(),
                        "unavailable": unavailable,
                    });
                    match adapter {
                        Some(WorkflowAdapter::OntologyReview) => {
                            step["review_stage"] = json!("ontology")
                        }
                        Some(WorkflowAdapter::TechnicalReview) => {
                            step["review_stage"] = json!("technical")
                        }
                        _ => {}
                    }
                    Ok(step)
                })
                .collect::<Result<Vec<_>, Failure>>()?;
            result["steps"] = json!(steps);
            result["receipts"] = json!(self.workflow_receipts(id)?);
            if let Some(artifact) = self.workflow_artifact_metadata(id)? {
                result["artifact"] = artifact;
                result["artifact_reviews"] = json!(self.workflow_artifact_reviews(id)?);
            }
        }
        Ok(result)
    }

    pub(super) fn pinned_workflow_package(&self, digest: &str) -> Result<Package, Failure> {
        let source = self
            .query(
                "SELECT turtle FROM workflow_packages WHERE digest = ?1",
                &[json!(digest)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let package =
            Package::parse_turtle(source["turtle"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        if digest_hex(&package) != digest {
            return Err(Failure::internal());
        }
        Ok(package)
    }

    pub(super) fn workflow_pin(&self, id: &str) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT package.workflow_id AS id, package.version, pin.digest, pin.state, pin.enrollment_issuer
                 FROM task_workflow_pins pin
                 JOIN workflow_packages package ON package.digest = pin.digest
                 WHERE pin.task_id = ?1",
                &[json!(id)],
            )?
            .pop())
    }

    pub(super) fn pin_new_workflow(
        &self,
        id: &str,
        digest: &str,
        issuer: Option<&str>,
    ) -> Result<(), Failure> {
        if let Some(current) = self.workflow_pin(id)? {
            if current["digest"] != digest {
                return Err(conflict("task already has a different pinned workflow"));
            }
            if let Some(issuer) = issuer
                && current["enrollment_issuer"] != issuer
            {
                if !current["enrollment_issuer"].is_null() {
                    return Err(conflict("task already has an enrollment issuer"));
                }
                let designated = self.query(
                    "UPDATE task_workflow_pins SET enrollment_issuer = ?2
                     WHERE task_id = ?1 AND enrollment_issuer IS NULL
                       AND EXISTS (SELECT 1 FROM nodes
                                   WHERE id = ?1 AND task_open = 1 AND accepted_by = ?3)
                     RETURNING task_id",
                    &[json!(id), json!(issuer), json!(self.req.principal)],
                )?;
                if designated.is_empty() {
                    return Err(Failure::forbidden());
                }
            }
            return Ok(());
        }
        let acceptance = self
            .query(
                "SELECT accepted_at, EXISTS (
                    SELECT 1 FROM task_claim_acquisitions WHERE task_id = ?1
                 ) AS prior_claim FROM nodes WHERE id = ?1 AND task_open = 1",
                &[json!(id)],
            )?
            .pop()
            .ok_or_else(|| conflict("task cannot be accepted"))?;
        if !acceptance["accepted_at"].is_null() {
            return Err(conflict("accepted task cannot be assigned a workflow"));
        }
        if acceptance["prior_claim"]
            .as_u64()
            .ok_or_else(Failure::internal)?
            != 0
        {
            return Err(conflict(
                "previously claimed task cannot be assigned a workflow",
            ));
        }
        let entry = builtin(digest)?;
        if let Some(current) = self.current_workflow_activation(entry.package.id())?
            && current["digest"] != digest
        {
            return Err(conflict("workflow digest is not active for this project"));
        }
        self.store_builtin_workflow(entry)?;
        self.query(
            "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) VALUES (?1, ?2, ?3, ?4)",
            &[
                json!(id),
                json!(entry.digest),
                json!(entry.package.initial()),
                json!(issuer),
            ],
        )?;
        Ok(())
    }

    pub(super) fn store_builtin_workflow(&self, entry: &BuiltinPackage) -> Result<(), Failure> {
        self.query(
            "INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
             VALUES (?1, ?2, ?3, ?4) ON CONFLICT(digest) DO NOTHING",
            &[
                json!(entry.digest),
                json!(entry.package.id()),
                json!(entry.package.version()),
                json!(entry.source),
            ],
        )?;
        Ok(())
    }
}
