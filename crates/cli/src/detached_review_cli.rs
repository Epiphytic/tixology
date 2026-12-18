use clap::{Args, Subcommand};
use serde_json::{Value, json};

use crate::{
    CliError, Credentials, Request, check_principal,
    execution_trace::hex_id,
    failure, input_error,
    scoped_operation::{Reply, get, once, print},
    unknown_outcome, validate_id,
};

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Read the current detached review or one exact operation receipt
    Inspect {
        id: String,
        /// Read the receipt from this operation using its original signer
        #[arg(long)]
        operation_id: Option<String>,
    },
    /// Complete an independently accepted detached handoff
    Closeout(Closeout),
}

#[derive(Args)]
pub(crate) struct Closeout {
    id: String,
    /// Exact accepted handoff operation ID from review inspect
    #[arg(long)]
    handoff_operation_id: String,
    /// Distinct operation ID retained for signed receipt readback
    #[arg(long)]
    operation_id: String,
    /// Exact accepted and effective work revision
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..=9_007_199_254_740_991))]
    revision: i64,
    /// Exact reviewed artifact commit
    #[arg(long, value_parser = commit)]
    artifact_head: String,
    /// Commit containing the reviewed work
    #[arg(long, value_parser = commit)]
    merge_commit: String,
    /// Evidence that the accepted work landed
    #[arg(long)]
    evidence: String,
}

fn commit(value: &str) -> Result<String, &'static str> {
    hex_id::<40>(value)
        .or_else(|_| hex_id::<64>(value))
        .map_err(|_| "expected a full 40- or 64-digit lowercase hexadecimal commit")
}

impl Command {
    pub(crate) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> Result<(), CliError> {
        let send = |request| once(request, origin, project, credentials);
        let value = match self {
            Self::Inspect { id, operation_id } => {
                validate_id(&id).map_err(input_error)?;
                let base = format!("/tasks/{id}/detached-review");
                let route = if let Some(operation) = operation_id {
                    validate_id(&operation).map_err(input_error)?;
                    format!("{base}/receipts/{operation}")
                } else {
                    base
                };
                let value = send(get(route))?.ok()?;
                if value["task_id"] != id {
                    return Err(failure(
                        "detached review response does not match the requested tix",
                    ));
                }
                value
            }
            Self::Closeout(args) => {
                let actor = credentials
                    .working_principal(project)
                    .map_err(input_error)?;
                args.close(&actor, send)?
            }
        };
        print(&value)
    }
}

impl Closeout {
    fn validate(&self) -> Result<(), CliError> {
        for id in [&self.id, &self.handoff_operation_id, &self.operation_id] {
            validate_id(id).map_err(input_error)?;
        }
        if self.handoff_operation_id == self.operation_id {
            return Err(input_error(
                "closeout needs an operation ID distinct from the handoff",
            ));
        }
        if self.evidence.trim().is_empty() || self.evidence.len() > 16_384 {
            return Err(input_error(
                "closeout evidence must contain 1 to 16384 bytes",
            ));
        }
        Ok(())
    }

    fn matches_artifact(&self, value: &Value) -> bool {
        value["task_id"] == self.id
            && value["handoff_operation_id"] == self.handoff_operation_id
            && value["revision"] == self.revision
            && value["artifact_head"] == self.artifact_head
    }

    fn verify_receipt(&self, receipt: &Value, current: &Value) -> bool {
        self.matches_artifact(receipt)
            && receipt["state"] == "completed"
            && receipt["merge_commit"] == self.merge_commit
            && receipt["closeout_evidence"] == self.evidence
            && ["owner", "reviewer", "generation", "review_generation"]
                .iter()
                .all(|field| receipt[*field] == current[*field])
    }

    fn close(
        &self,
        actor: &str,
        mut send: impl FnMut(Request) -> Result<Reply, CliError>,
    ) -> Result<Value, CliError> {
        self.validate()?;
        let base = format!("/tasks/{}/detached-review", self.id);
        let recover = || {
            unknown_outcome(format!(
                "inspect the exact closeout receipt with tix review inspect {} --operation-id {} using the same signer before retrying",
                self.id, self.operation_id
            ))
        };
        let current = send(get(&base))?.ok()?;
        if current["protocol"] != "detached-review-v1"
            || current["supported"] != true
            || !self.matches_artifact(&current)
            || ["generation", "review_generation"].iter().any(|field| {
                current[*field]
                    .as_str()
                    .is_none_or(|value| hex_id::<64>(value).is_err())
            })
            || !matches!(current["state"].as_str(), Some("accepted" | "completed"))
        {
            return Err(input_error(
                "expected the exact independently accepted detached handoff, revision, and artifact head; run tix review inspect",
            ));
        }
        let owner = current["owner"]
            .as_str()
            .filter(|value| check_principal(value).is_ok());
        let reviewer = current["reviewer"]
            .as_str()
            .filter(|value| check_principal(value).is_ok());
        if owner.is_none()
            || reviewer.is_none()
            || owner == reviewer
            || owner == Some(actor)
            || reviewer == Some(actor)
        {
            return Err(input_error(
                "closeout requires a signer independent of both the builder and the accepting reviewer",
            ));
        }
        let receipt_route = format!("{base}/receipts/{}", self.operation_id);
        if current["state"] == "completed" {
            let receipt = send(get(receipt_route))
                .and_then(Reply::ok)
                .map_err(|_| recover())?;
            return self
                .verify_receipt(&receipt, &current)
                .then_some(receipt)
                .ok_or_else(recover);
        }

        let effective = send(get(format!("/tasks/{}/revision/effective", self.id)))?.ok()?;
        if effective["revision"] != self.revision
            || effective["task"]["id"] != self.id
            || effective
                .get("completion")
                .is_none_or(|completion| !completion.is_null())
        {
            return Err(input_error(
                "the effective work revision changed or already completed; inspect the handoff again",
            ));
        }
        let request = Request::post(
            format!("{base}/closeout"),
            json!({
                "operation_id":self.operation_id, "handoff_operation_id":self.handoff_operation_id,
                "artifact_head":self.artifact_head, "merge_commit":self.merge_commit, "evidence":self.evidence,
            }),
        );
        let posted = match send(request) {
            Ok(reply) if (200..300).contains(&reply.status) => reply.body,
            Ok(reply)
                if (400..500).contains(&reply.status) && !matches!(reply.status, 408 | 429) =>
            {
                return Err(failure(format!(
                    "HTTP {}: closeout rejected; inspect the current detached review and verify scoped write authority",
                    reply.status
                )));
            }
            _ => None,
        };
        let receipt = send(get(receipt_route))
            .and_then(Reply::ok)
            .map_err(|_| recover())?;
        if !self.verify_receipt(&receipt, &current) || posted.is_some_and(|post| post != receipt) {
            return Err(recover());
        }
        Ok(receipt)
    }
}

#[cfg(test)]
mod tests;
