use std::{
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};

use clap::{ArgAction, Args, Subcommand};
use serde::Deserialize;

use crate::{Method, Request, Result, json, validate_id};

pub(super) const DIGEST: &str = "d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582";
// Historical on-wire identity for CLI hold requests against an existing working pin.
pub(super) const WORKING_DIGEST: &str =
    "e6956f710f846024a1a2589a88be6bd6deda1c7f92a1be28163b4f3b5e24ab91";
const ONTOLOGY_UNCONFIRMED: &str =
    "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-unconfirmed";
const TECHNICAL_UNCONFIRMED: &str =
    "https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-unconfirmed";
const MAX_CHECKPOINT_JSON_BYTES: u64 = 6 * 32 * 1024 + 4096;

#[derive(Args)]
pub(super) struct Attempt {
    #[arg(long)]
    task: String,
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=1))]
    attempt: u32,
}

impl Attempt {
    fn route(&self) -> Result<String> {
        validate_id(&self.task)?;
        Ok(format!(
            "/tasks/{}/workflow/attempts/{}/holds",
            self.task, self.attempt
        ))
    }
}

#[derive(Args)]
pub(super) struct Hold {
    #[command(flatten)]
    attempt: Attempt,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    sequence: u64,
}

impl Hold {
    fn route(&self, action: &str) -> Result<String> {
        Ok(format!(
            "{}/{}/{action}",
            self.attempt.route()?,
            self.sequence
        ))
    }
}

#[derive(Args)]
pub(super) struct Mutation {
    #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
    work_revision: u64,
    #[arg(long)]
    key: String,
}

#[derive(Args)]
pub(super) struct Controller {
    #[command(flatten)]
    mutation: Mutation,
    #[arg(long)]
    hold_grant: String,
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Request a hold with an explicit builder lease snapshot
    Request {
        #[command(flatten)]
        attempt: Attempt,
        #[command(flatten)]
        controller: Controller,
        #[arg(long, value_parser = clap::value_parser!(u64).range(0..=i64::MAX as u64))]
        expected_generation: u64,
        #[arg(long, action = ArgAction::Set)]
        expected_active: bool,
        #[arg(long)]
        reason: String,
    },
    /// Acknowledge a hold with a checkpoint or an explicit no-progress report
    Ack {
        #[command(flatten)]
        hold: Hold,
        #[command(flatten)]
        mutation: Mutation,
        #[arg(long)]
        enrollment_grant: String,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
        lease_generation: u64,
        /// File containing the checkpoint's base, head, patch and sha256
        #[arg(
            long,
            required_unless_present = "no_progress",
            conflicts_with = "no_progress"
        )]
        checkpoint: Option<PathBuf>,
        #[arg(long)]
        no_progress: bool,
    },
    /// Resume a resolved hold under its original work revision
    Resume {
        #[command(flatten)]
        hold: Hold,
        #[command(flatten)]
        controller: Controller,
    },
    /// Resume an unconfirmed ontology review hold using the scoped workflow status fields
    ResumeOntology(ReviewResume),
    /// Resume an unconfirmed technical review hold using the scoped workflow status fields
    ResumeTechnical(ReviewResume),
    /// Read a stored checkpoint from the project
    Checkpoint {
        #[command(flatten)]
        hold: Hold,
    },
}

#[derive(Args)]
pub(super) struct ReviewResume {
    #[arg(long)]
    task: String,
    #[command(flatten)]
    controller: Controller,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    expected_sequence: u64,
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
    lease_generation: u64,
    #[arg(long, value_parser = crate::execution_trace::hex_id::<64>)]
    hold_event: String,
    #[arg(long, value_parser = crate::execution_trace::hex_id::<64>)]
    artifact_event: String,
}

impl ReviewResume {
    fn request(self, state: &str) -> Result<Request> {
        validate_id(&self.task)?;
        let controller = self.controller;
        let mut body = body(controller.mutation, "hold_grant_id", controller.hold_grant)?;
        body["workflow_digest"] = json!(WORKING_DIGEST);
        body["expected_state"] = json!(state);
        body["expected_sequence"] = json!(self.expected_sequence);
        body["lease_generation"] = json!(self.lease_generation);
        body["hold_event_id"] = json!(self.hold_event);
        body["artifact_event_id"] = json!(self.artifact_event);
        post(
            format!("/tasks/{}/workflow/working-role-resume", self.task),
            body,
        )
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    base: String,
    head: String,
    patch: String,
    sha256: String,
}

fn read_checkpoint(path: &Path) -> Result<Checkpoint> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_CHECKPOINT_JSON_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CHECKPOINT_JSON_BYTES {
        return Err("checkpoint JSON exceeds the supported size".into());
    }
    Ok(serde_json::from_slice(&bytes)?)
}

pub(super) fn nominate(task: String, grant: String) -> Result<Request> {
    validate_id(&task)?;
    validate_id(&grant)?;
    post(
        "/workflow/hold-authority".into(),
        json!({"task":task,"grant":grant}),
    )
}

fn post(route: String, body: serde_json::Value) -> Result<Request> {
    Ok(Request::new(
        Method::POST,
        route,
        Some(serde_json::to_vec(&body)?),
    ))
}

fn body(mutation: Mutation, grant_field: &str, grant: String) -> Result<serde_json::Value> {
    validate_id(&mutation.key)?;
    validate_id(&grant)?;
    Ok(json!({
        "workflow_digest":DIGEST,
        "expected_revision":mutation.work_revision,
        "idempotency_key":mutation.key,
        grant_field:grant,
    }))
}

impl Command {
    pub(super) fn request(self) -> Result<Request> {
        match self {
            Self::Request {
                attempt,
                controller,
                expected_generation,
                expected_active,
                reason,
            } => {
                let route = attempt.route()?;
                let mut body = body(controller.mutation, "hold_grant_id", controller.hold_grant)?;
                if reason.trim().is_empty() || reason.len() > 1024 {
                    return Err("hold reason must contain text and fit within 1024 bytes".into());
                }
                body["expected_generation"] = json!(expected_generation);
                body["expected_active"] = json!(expected_active);
                body["reason"] = json!(reason);
                post(route, body)
            }
            Self::Ack {
                hold,
                mutation,
                enrollment_grant,
                lease_generation,
                checkpoint,
                no_progress,
            } => {
                let route = hold.route("ack")?;
                let mut body = body(mutation, "enrollment_grant_id", enrollment_grant)?;
                body["lease_generation"] = json!(lease_generation);
                if let Some(path) = checkpoint {
                    body["checkpoint"] = serde_json::to_value(read_checkpoint(&path)?)?;
                } else {
                    body["no_progress"] = json!(no_progress);
                }
                post(route, body)
            }
            Self::Resume { hold, controller } => post(
                hold.route("resume")?,
                body(controller.mutation, "hold_grant_id", controller.hold_grant)?,
            ),
            Self::ResumeOntology(input) => input.request(ONTOLOGY_UNCONFIRMED),
            Self::ResumeTechnical(input) => input.request(TECHNICAL_UNCONFIRMED),
            Self::Checkpoint { hold } => {
                Ok(Request::new(Method::GET, hold.route("checkpoint")?, None))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Parser, error::ErrorKind};
    use std::io::Write;

    #[derive(Parser)]
    struct Cli {
        #[command(subcommand)]
        command: Command,
    }

    #[test]
    fn acknowledgement_requires_exactly_one_checkpoint_choice() {
        let args = [
            "hold",
            "ack",
            "--task",
            "ticket",
            "--attempt",
            "1",
            "--sequence",
            "2",
            "--work-revision",
            "9",
            "--enrollment-grant",
            "enroll",
            "--lease-generation",
            "3",
            "--key",
            "ack",
        ];
        for (additional, expected) in [
            (&[][..], ErrorKind::MissingRequiredArgument),
            (
                &["--checkpoint", "ignored.json", "--no-progress"][..],
                ErrorKind::ArgumentConflict,
            ),
        ] {
            let error = Cli::try_parse_from(args.into_iter().chain(additional.iter().copied()))
                .err()
                .unwrap();
            assert_eq!(error.kind(), expected);
        }
    }

    #[test]
    fn review_resume_uses_the_exact_stage_and_signed_witness() {
        let hold_event = "1".repeat(64);
        let artifact_event = "2".repeat(64);
        for (command, state) in [
            (
                "resume-ontology",
                "https://tixology.dev/workflows/reviewed-build#ontology-in-review-hold-unconfirmed",
            ),
            (
                "resume-technical",
                "https://tixology.dev/workflows/reviewed-build#technical-in-review-hold-unconfirmed",
            ),
        ] {
            let cli = Cli::try_parse_from([
                "hold",
                command,
                "--task",
                "ticket",
                "--work-revision",
                "9",
                "--key",
                "resume-exact",
                "--hold-grant",
                "scope",
                "--expected-sequence",
                "11",
                "--lease-generation",
                "3",
                "--hold-event",
                &hold_event,
                "--artifact-event",
                &artifact_event,
            ])
            .unwrap();
            let request = cli.command.request().unwrap();
            assert_eq!(request.method, Method::POST);
            assert_eq!(request.route, "/tasks/ticket/workflow/working-role-resume");
            assert_eq!(
                request.body.unwrap().as_slice(),
                serde_json::to_vec(&json!({
                    "workflow_digest": WORKING_DIGEST, "expected_revision": 9,
                    "expected_state": state, "expected_sequence": 11, "lease_generation": 3,
                    "hold_event_id": hold_event, "artifact_event_id": artifact_event,
                    "hold_grant_id": "scope", "idempotency_key": "resume-exact",
                }))
                .unwrap()
            );
        }
    }

    #[test]
    fn checkpoint_input_rejects_unknown_fields_and_bounds_the_file() {
        let mut source = tempfile::NamedTempFile::new().unwrap();
        write!(
            source,
            r#"{{"base":"a","head":"b","patch":"x","sha256":"c","unexpected":true}}"#
        )
        .unwrap();
        assert!(
            read_checkpoint(source.path())
                .err()
                .unwrap()
                .to_string()
                .contains("unknown field")
        );
        source
            .as_file()
            .set_len(MAX_CHECKPOINT_JSON_BYTES + 1)
            .unwrap();
        assert!(
            read_checkpoint(source.path())
                .err()
                .unwrap()
                .to_string()
                .contains("exceeds")
        );
    }
}
