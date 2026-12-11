use clap::{Args, Subcommand};

use crate::{
    Method, Request, Result,
    execution_trace::hex_id,
    json, validate_id,
    workflow_integration::{
        CHANGED_HEAD_PREVIEW_DIGEST, CLOSEOUT_PREVIEW_DIGEST, PHASE_CHILD_PREVIEW_DIGEST,
        SINGLE_PARENT_PREVIEW_DIGEST,
    },
};

pub(super) const DIGEST: &str = "f13a8068f254b4211d2f8f446e5122593b10bd12a4fc7479f85ffb9476ad0254";
pub(super) const SUPPORTED_DIGESTS: [&str; 5] = [
    DIGEST,
    SINGLE_PARENT_PREVIEW_DIGEST,
    CLOSEOUT_PREVIEW_DIGEST,
    CHANGED_HEAD_PREVIEW_DIGEST,
    PHASE_CHILD_PREVIEW_DIGEST,
];
const ARTIFACT_READY: &str = "https://tixology.dev/workflows/reviewed-build#artifact-ready";
const ARTIFACT_COMMITTED: &str = "https://tixology.dev/workflows/reviewed-build#artifact-committed";

#[derive(Args)]
pub(super) struct Scope {
    /// Exact task ID
    #[arg(long)]
    task: String,
    /// Attempt number from workflow status
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    attempt: i64,
    /// Builder enrollment grant for start, or phase approval grant for dispatch
    #[arg(long)]
    grant: String,
    /// Effective work revision from workflow status
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    work_revision: i64,
    /// Exact pinned workflow digest. Defaults to preview.7.
    #[arg(long, default_value = DIGEST, value_parser = SUPPORTED_DIGESTS)]
    workflow_digest: String,
    /// Reuse this key with identical arguments to recover a lost reply
    #[arg(long)]
    key: String,
}

impl Scope {
    fn route(&self, action: &str) -> Result<String> {
        validate_id(&self.task)?;
        validate_id(&self.grant)?;
        validate_id(&self.key)?;
        Ok(format!(
            "/tasks/{}/workflow/attempts/{}/{action}",
            self.task, self.attempt
        ))
    }
}

#[derive(Subcommand)]
pub(super) enum Command {
    /// Record a signed start for an existing builder lease
    Start {
        #[command(flatten)]
        scope: Scope,
        /// Exact generation of the active builder lease
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        lease_generation: i64,
        /// Event ID of the exact builder lease claim
        #[arg(long, value_parser = hex_id::<64>)]
        lease_event: String,
        /// Expected build start sequence for this attempt
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        expected_sequence: Option<i64>,
    },
    /// Dispatch an exact committed artifact to ontology review
    Dispatch {
        #[command(flatten)]
        scope: Scope,
        /// Event ID of the exact builder artifact commit
        #[arg(long, value_parser = hex_id::<64>)]
        artifact_event: String,
        /// SHA-256 digest of the committed patch
        #[arg(long, value_parser = hex_id::<64>)]
        artifact_sha256: String,
    },
}

impl Command {
    pub(super) fn request(self) -> Result<Request> {
        let (route, body) = match self {
            Self::Start {
                scope,
                lease_generation,
                lease_event,
                expected_sequence,
            } => {
                let route = scope.route("start")?;
                let mut body = json!({
                    "workflow_digest": scope.workflow_digest,
                    "expected_revision": scope.work_revision,
                    "expected_state": ARTIFACT_READY,
                    "enrollment_grant_id": scope.grant,
                    "lease_generation": lease_generation,
                    "lease_event_id": lease_event,
                    "idempotency_key": scope.key,
                });
                if let Some(sequence) = expected_sequence {
                    body["expected_sequence"] = json!(sequence);
                }
                (route, body)
            }
            Self::Dispatch {
                scope,
                artifact_event,
                artifact_sha256,
            } => (
                scope.route("dispatch")?,
                json!({
                    "workflow_digest": scope.workflow_digest,
                    "expected_revision": scope.work_revision,
                    "expected_state": ARTIFACT_COMMITTED,
                    "dispatch_grant_id": scope.grant,
                    "artifact_event_id": artifact_event,
                    "artifact_sha256": artifact_sha256,
                    "idempotency_key": scope.key,
                }),
            ),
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
    fn build_commands_reject_unsupported_workflow_digests_before_signing() {
        for extra in [
            ["start", "--lease-generation", "3", "--lease-event", DIGEST],
            [
                "dispatch",
                "--artifact-event",
                DIGEST,
                "--artifact-sha256",
                DIGEST,
            ],
        ] {
            let scope = [
                "--task",
                "ticket",
                "--attempt",
                "2",
                "--grant",
                "grant-id",
                "--work-revision",
                "9",
                "--key",
                "test-key",
                "--workflow-digest",
                crate::workflow_integration::INTEGRATION_PREVIEW_DIGEST,
            ];
            let args = ["build"].into_iter().chain(extra).chain(scope);
            let error = Cli::try_parse_from(args).err().unwrap();
            assert_eq!(error.kind(), ErrorKind::InvalidValue);
        }
    }

    #[test]
    fn build_commands_reject_invalid_scope_and_witnesses_before_signing() {
        let scope = [
            "--task",
            "ticket",
            "--attempt",
            "2",
            "--grant",
            "grant-id",
            "--work-revision",
            "9",
            "--key",
            "test-key",
        ];
        for (action, extra, invalid) in [
            (
                "start",
                ["--lease-generation", "3", "--lease-event", DIGEST],
                [
                    ("--lease-generation", "0"),
                    ("--lease-event", "other-claim"),
                ],
            ),
            (
                "dispatch",
                ["--artifact-event", DIGEST, "--artifact-sha256", DIGEST],
                [
                    ("--artifact-event", "other-artifact"),
                    ("--artifact-sha256", "not-a-sha"),
                ],
            ),
        ] {
            let args: Vec<_> = ["build", action]
                .into_iter()
                .chain(scope)
                .chain(extra)
                .collect();
            for (flag, value) in invalid
                .into_iter()
                .chain([("--attempt", "0"), ("--work-revision", "0")])
            {
                let mut args = args.clone();
                let index = args.iter().position(|arg| *arg == flag).unwrap();
                args[index + 1] = value;
                let error = Cli::try_parse_from(args).err().unwrap();
                assert_eq!(error.kind(), ErrorKind::ValueValidation, "{flag}");
            }
            let mut args = args;
            args[3] = "../out-of-scope";
            assert!(
                Cli::try_parse_from(args)
                    .unwrap()
                    .command
                    .request()
                    .is_err()
            );
        }
    }
}
