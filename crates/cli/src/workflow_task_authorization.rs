use clap::{Args, Subcommand, ValueEnum};
use serde::Serialize;

use crate::{Method, Request, Result, execution_trace::hex_id, json, validate_id};

pub(super) const DIGEST: &str = "726214fb63c1e52a4bbe0e010c8349dac6baf5e7e6437ab9f334dece72589e91";

#[derive(Args)]
pub(super) struct Authority {
    /// Exact task ID
    #[arg(long)]
    task: String,
    /// Exact task-scoped owner or authorizer grant ID
    #[arg(long)]
    grant: String,
}

impl Authority {
    fn validate(&self) -> Result<()> {
        validate_id(&self.task)?;
        validate_id(&self.grant)?;
        Ok(())
    }
}

#[derive(Args)]
pub(super) struct Mutation {
    #[command(flatten)]
    authority: Authority,
    /// Effective work revision being requested or decided
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    work_revision: u64,
    /// Reuse this key with identical input to recover a lost reply
    #[arg(long)]
    key: String,
}

impl Mutation {
    fn route(&self) -> Result<String> {
        self.authority.validate()?;
        validate_id(&self.key)?;
        Ok(format!(
            "/tasks/{}/workflow/authorization-requests",
            self.authority.task
        ))
    }
}

#[derive(Clone, Copy, ValueEnum, Serialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Decision {
    Approve,
    Reject,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Designate an existing task-scoped authorizer grant
    Designate(Authority),
    /// Request authorization for the exact current pre-intake revision
    Request {
        #[command(flatten)]
        mutation: Mutation,
        /// Current authorization request generation (0 for the first request)
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..i64::MAX as u64))]
        expected_generation: u64,
        /// Event ID of the request being replaced, if any
        #[arg(long, value_parser = hex_id::<64>)]
        previous_request_event: Option<String>,
        /// Event ID of the decision on the request being replaced, if any
        #[arg(long, value_parser = hex_id::<64>, requires = "previous_request_event")]
        previous_decision_event: Option<String>,
    },
    /// Approve or reject one exact authorization request
    Decide {
        #[command(flatten)]
        mutation: Mutation,
        /// Generation of the request being decided
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
        generation: u64,
        /// Event ID of the request being decided
        #[arg(long, value_parser = hex_id::<64>)]
        request_event: String,
        /// Record approval or rejection for this request
        #[arg(long, value_enum)]
        decision: Decision,
        /// Required explanation when rejecting
        #[arg(long, required_if_eq("decision", "reject"))]
        reason: Option<String>,
    },
}

impl Command {
    pub(super) fn request(self) -> Result<Request> {
        let (route, body) = match self {
            Self::Designate(authority) => {
                authority.validate()?;
                (
                    "/workflow/task-authorization-authority".into(),
                    json!({"task":authority.task,"grant":authority.grant}),
                )
            }
            Self::Request {
                mutation,
                expected_generation,
                previous_request_event,
                previous_decision_event,
            } => {
                let route = mutation.route()?;
                if (expected_generation == 0) != previous_request_event.is_none() {
                    return Err(
                        "a replacement requires its previous request event and current generation"
                            .into(),
                    );
                }
                (
                    route,
                    json!({
                        "workflow_digest":DIGEST,
                        "expected_revision":mutation.work_revision,
                        "owner_grant_id":mutation.authority.grant,
                        "expected_generation":expected_generation,
                        "idempotency_key":mutation.key,
                        "previous_request_event_id":previous_request_event,
                        "previous_decision_event_id":previous_decision_event,
                    }),
                )
            }
            Self::Decide {
                mutation,
                generation,
                request_event,
                decision,
                reason,
            } => {
                let route = format!("{}/{generation}/decision", mutation.route()?);
                let mut body = json!({
                    "workflow_digest":DIGEST,
                    "expected_revision":mutation.work_revision,
                    "authorization_grant_id":mutation.authority.grant,
                    "request_event_id":request_event,
                    "decision":decision,
                    "idempotency_key":mutation.key,
                });
                if let Some(reason) = reason {
                    if reason.len() > 1024
                        || matches!(decision, Decision::Reject) && reason.trim().is_empty()
                    {
                        return Err(
                            "a rejection requires a reason and reasons must fit within 1024 bytes"
                                .into(),
                        );
                    }
                    body["reason"] = json!(reason);
                }
                (route, body)
            }
        };
        Ok(Request::new(
            Method::POST,
            route,
            Some(serde_json::to_vec(&body)?),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Parser, error::ErrorKind};

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[test]
    fn rejection_requires_a_reason_before_signing() {
        let args = [
            "task-authorization",
            "decide",
            "--task",
            "ticket",
            "--grant",
            "authorizer",
            "--work-revision",
            "9",
            "--generation",
            "1",
            "--key",
            "reject",
            "--request-event",
            DIGEST,
            "--decision",
            "reject",
        ];
        let error = Cli::try_parse_from(args).err().unwrap();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        let command = Cli::try_parse_from(args.into_iter().chain(["--reason", "  "]))
            .unwrap()
            .command;
        assert!(
            command
                .request()
                .err()
                .unwrap()
                .to_string()
                .contains("requires a reason")
        );
    }

    #[test]
    fn decision_rejects_zero_revisions_or_generations_and_oversize_reasons() {
        for (revision, generation) in [("0", "1"), ("9", "0")] {
            let error = Cli::try_parse_from([
                "task-authorization",
                "decide",
                "--task",
                "ticket",
                "--grant",
                "authorizer",
                "--work-revision",
                revision,
                "--generation",
                generation,
                "--key",
                "approve",
                "--request-event",
                DIGEST,
                "--decision",
                "approve",
            ])
            .err()
            .unwrap();
            assert_eq!(error.kind(), ErrorKind::ValueValidation);
        }
        let reason = "x".repeat(1025);
        let command = Cli::try_parse_from([
            "task-authorization",
            "decide",
            "--task",
            "ticket",
            "--grant",
            "authorizer",
            "--work-revision",
            "9",
            "--generation",
            "1",
            "--key",
            "approve",
            "--request-event",
            DIGEST,
            "--decision",
            "approve",
            "--reason",
            &reason,
        ])
        .unwrap()
        .command;
        assert!(
            command
                .request()
                .err()
                .unwrap()
                .to_string()
                .contains("1024 bytes")
        );
    }

    #[test]
    fn first_request_cannot_reference_a_previous_request_or_decision() {
        let args = [
            "task-authorization",
            "request",
            "--task",
            "ticket",
            "--grant",
            "owner",
            "--work-revision",
            "9",
            "--expected-generation",
            "0",
            "--key",
            "open",
        ];
        let error = Cli::try_parse_from(
            args.into_iter()
                .chain(["--previous-decision-event", DIGEST]),
        )
        .err()
        .unwrap();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        let command =
            Cli::try_parse_from(args.into_iter().chain(["--previous-request-event", DIGEST]))
                .unwrap()
                .command;
        assert!(
            command
                .request()
                .err()
                .unwrap()
                .to_string()
                .contains("previous request event")
        );
    }

    #[test]
    fn replacing_a_request_requires_its_previous_event() {
        let command = Cli::try_parse_from([
            "task-authorization",
            "request",
            "--task",
            "ticket",
            "--grant",
            "owner",
            "--work-revision",
            "9",
            "--expected-generation",
            "1",
            "--key",
            "replace",
        ])
        .unwrap()
        .command;
        assert!(
            command
                .request()
                .err()
                .unwrap()
                .to_string()
                .contains("previous request event")
        );
    }
}
