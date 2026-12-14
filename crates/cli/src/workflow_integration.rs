mod git;
mod github;
mod merge;
mod observation;

use super::*;
use clap::{Args as ClapArgs, Subcommand};
use github::{AuthorizedPull, Decimal, GitHub};
use serde::Deserialize;
use std::{
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Command as ChildCommand, ExitStatus, Stdio},
    sync::mpsc,
    thread,
    time::Instant,
};

pub(super) const INTEGRATION_PREVIEW_DIGEST: &str =
    "40930aaffd1e6581b77c3e8d1dc90795ff029de67830e57132f38de1e430f524";
pub(super) const SINGLE_PARENT_PREVIEW_DIGEST: &str =
    "c39a11fa3581ee1a93632ad50cbc672e35ff1894e6820a61b28db325765d4e32";
pub(super) const CLOSEOUT_PREVIEW_DIGEST: &str =
    "e52d857efca1ec1970469311ae0678f754ea8fbb72978b3340aed568792ac311";
pub(super) const CHANGED_HEAD_PREVIEW_DIGEST: &str =
    "70df4986d40e3e161f4c38266f8837c7b54da0dddc19bb39ed82835f4cb90a0c";
pub(super) const PHASE_CHILD_PREVIEW_DIGEST: &str =
    "cae5404122cbd5068d9b217a0d1261594109dfeb644721d2029f8211cf94e984";

pub(super) const MERGE_RECOVERY_DIGEST: &str =
    "5979638877927382d24c2da8e21839f8d2c88db291f42e36d4f29a571f4dd5ca";

const INTEGRATION_RECEIPT_MISSING: &str = "integration receipt does not exist";
const INVALIDATION_RECEIPT_MISSING: &str = "integration invalidation receipt does not exist";
pub(super) const CLOSEOUT_DIGESTS: [&str; 3] = [
    CLOSEOUT_PREVIEW_DIGEST,
    CHANGED_HEAD_PREVIEW_DIGEST,
    PHASE_CHILD_PREVIEW_DIGEST,
];

#[derive(Clone, Copy)]
enum IntegrationMethod {
    Classic,
    SingleParent(&'static str),
}

impl IntegrationMethod {
    fn for_digest(digest: &str) -> Option<Self> {
        match digest {
            INTEGRATION_PREVIEW_DIGEST => Some(Self::Classic),
            SINGLE_PARENT_PREVIEW_DIGEST => Some(Self::SingleParent(SINGLE_PARENT_PREVIEW_DIGEST)),
            CLOSEOUT_PREVIEW_DIGEST => Some(Self::SingleParent(CLOSEOUT_PREVIEW_DIGEST)),
            CHANGED_HEAD_PREVIEW_DIGEST => Some(Self::SingleParent(CHANGED_HEAD_PREVIEW_DIGEST)),
            PHASE_CHILD_PREVIEW_DIGEST => Some(Self::SingleParent(PHASE_CHILD_PREVIEW_DIGEST)),
            _ => None,
        }
    }

    fn digest(self) -> &'static str {
        match self {
            Self::Classic => INTEGRATION_PREVIEW_DIGEST,
            Self::SingleParent(digest) => digest,
        }
    }

    fn merge_method(self) -> &'static str {
        match self {
            Self::Classic => "merge",
            Self::SingleParent(_) => "squash",
        }
    }

    fn verification(self) -> &'static str {
        match self {
            Self::Classic => "githubMergeCommitAttestation",
            Self::SingleParent(_) => "githubSingleParentReviewedTreeAttestation",
        }
    }

    fn matches_replayed_proof(self, proof: &Value) -> bool {
        match self {
            Self::Classic => true,
            Self::SingleParent(_) => {
                proof["merge_parent_count"] == 1
                    && proof["verification"] == self.verification()
                    && proof.get("second_parent").is_none()
            }
        }
    }
}

pub(super) fn supports_record_digest(digest: &str) -> bool {
    IntegrationMethod::for_digest(digest).is_some()
}

pub(super) use observation::supports_observation;

#[derive(Subcommand)]
pub(super) enum IntegrationCommand {
    /// Authorize an observed open pull request for the exact reviewed attempt
    Authorize(Scope),
    /// Close an exact attempt using its applied integration receipt
    Closeout(CloseoutScope),
    /// Check or submit one head-conditional merge for the authorized attempt
    Merge(merge::Command),
    /// Inspect the authorized pull request without writing evidence
    Inspect(observation::Inspect),
    /// Invalidate an authorization after witnessing its exact changed open pull request head
    InvalidateHead(observation::Invalidation),
    /// Record an already merged pull request after verifying local Git commits
    ///
    /// The receipt records the signer's GitHub observations and local verification.
    Record {
        #[command(flatten)]
        scope: Scope,
        /// Event ID of the stored maintainer authorization
        #[arg(long, value_parser = execution_trace::hex_id::<64>)]
        authorization_event: String,
        /// Generation returned by the previously claimed integration lease
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        lease_generation: i64,
        /// Trusted local repository containing the exact integration objects
        #[arg(long, default_value = ".")]
        repo: PathBuf,
    },
}

#[derive(ClapArgs)]
pub(super) struct Scope {
    task: String,
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    attempt: i64,
    /// Exact designated maintainer or integrator grant
    #[arg(long)]
    grant: String,
    #[arg(long)]
    operation_key: String,
    /// Display number on the pinned GitHub repository
    #[arg(long, value_parser = Decimal::parse)]
    pr: Decimal,
}

#[derive(ClapArgs)]
pub(super) struct CloseoutScope {
    task: String,
    /// Exact workflow digest. If omitted, read the task's accepted workflow pin.
    #[arg(long, value_parser = CLOSEOUT_DIGESTS)]
    workflow_digest: Option<String>,
    /// Exact attempt of the applied integration
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    attempt: i64,
    /// Current designated integrator grant
    #[arg(long)]
    grant: String,
    /// Reuse this key with identical arguments to recover the original receipt
    #[arg(long)]
    operation_key: String,
    /// Current effective work revision
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    work_revision: i64,
    /// Event ID of the applied integration receipt
    #[arg(long, value_parser = execution_trace::hex_id::<64>)]
    integration_event: String,
    /// Merge commit from the applied integration receipt
    #[arg(long, value_parser = execution_trace::hex_id::<40>)]
    merge_commit: String,
}

impl CloseoutScope {
    fn run(
        self,
        query: impl Fn(Request) -> std::result::Result<Value, CliError>,
    ) -> std::result::Result<Value, CliError> {
        for value in [&self.task, &self.grant, &self.operation_key] {
            validate_id(value).map_err(input_error)?;
        }
        let route = format!("/tasks/{}/workflow", self.task);
        let pin;
        let digest = match self.workflow_digest.as_deref() {
            Some(digest) => digest,
            None => {
                pin = query(Request::new(Method::GET, route.clone(), None))?;
                pin["workflow"]["digest"]
                    .as_str()
                    .filter(|digest| CLOSEOUT_DIGESTS.contains(digest))
                    .ok_or_else(|| {
                        failure("task does not have a supported closeout workflow pin")
                    })?
            }
        };
        let body = json!({
            "workflow_digest": digest,
            "expected_revision": self.work_revision,
            "grant_id": self.grant,
            "integration_event_id": self.integration_event,
            "merge_commit": self.merge_commit,
            "idempotency_key": self.operation_key,
        });
        query(Request::new(
            Method::POST,
            format!("{route}/attempts/{}/closeout", self.attempt),
            Some(serde_json::to_vec(&body).map_err(failure)?),
        ))
    }
}

enum Action {
    Authorize,
    Record {
        authorization_event: String,
        lease_generation: i64,
        repo: PathBuf,
    },
}

impl Action {
    fn kind(&self) -> &'static str {
        match self {
            Self::Authorize => "maintainer",
            Self::Record { .. } => "integrator",
        }
    }

    fn check_replay(&self, scope: &Scope, receipt: &Value) -> std::result::Result<(), CliError> {
        let method = receipt["workflow_digest"]
            .as_str()
            .and_then(IntegrationMethod::for_digest);
        let matched = match self {
            Self::Authorize => receipt["pull_request"]["number"] == scope.pr.as_str(),
            Self::Record {
                authorization_event,
                lease_generation,
                ..
            } => {
                receipt["proof"]["pull_request_number"] == scope.pr.as_str()
                    && receipt["authorization_event_id"] == *authorization_event
                    && receipt["lease_generation"] == *lease_generation
                    && method.is_some_and(|method| method.matches_replayed_proof(&receipt["proof"]))
            }
        };
        if !matched
            || method.is_none()
            || receipt["attempt"] != scope.attempt
            || receipt["grant_id"] != scope.grant
            || receipt["idempotency_key"] != scope.operation_key
        {
            return Err(failure(
                "stored integration receipt does not match the explicit attempt and input",
            ));
        }
        Ok(())
    }
}

#[derive(ClapArgs)]
pub(super) struct AcceptTarget {
    /// GitHub repository as OWNER/REPO for preview.11
    #[arg(long)]
    github_repository: Option<String>,
    /// Immutable numeric GitHub repository ID
    #[arg(long, value_parser = Decimal::parse)]
    github_repository_id: Option<Decimal>,
    /// Full GitHub target branch reference, such as refs/heads/main
    #[arg(long)]
    target_ref: Option<String>,
    /// Explicitly bind the accepted task to this owning phase
    #[arg(long)]
    owning_phase: Option<String>,
}

impl AcceptTarget {
    pub(super) fn into_target(
        self,
        digest: &str,
        issuer: Option<&str>,
    ) -> Result<(Option<Target>, Option<String>)> {
        let Self {
            github_repository,
            github_repository_id,
            target_ref,
            owning_phase,
        } = self;
        if digest != PHASE_CHILD_PREVIEW_DIGEST {
            if github_repository.is_some()
                || github_repository_id.is_some()
                || target_ref.is_some()
                || owning_phase.is_some()
            {
                return Err("GitHub target and owning phase flags require the exact preview.11 workflow digest".into());
            }
            return Ok((None, None));
        }
        let (Some(repository), Some(repository_id), Some(target_ref)) =
            (github_repository, github_repository_id, target_ref)
        else {
            return Err("preview.11 acceptance requires --github-repository, --github-repository-id and --target-ref".into());
        };
        if issuer.is_none() {
            return Err("preview.11 acceptance requires --enrollment-issuer".into());
        }
        if let Some(phase) = &owning_phase {
            validate_id(phase)?;
        }
        let (owner, repository) = repository
            .split_once('/')
            .ok_or("expected GitHub repository as OWNER/REPO")?;
        let target = Target {
            provider: "github".into(),
            host: "github.com".into(),
            owner: owner.into(),
            repository: repository.into(),
            repository_id,
            target_ref,
        };
        target.validate_acceptance()?;
        Ok((Some(target), owning_phase))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(super) struct Target {
    provider: String,
    host: String,
    owner: String,
    repository: String,
    repository_id: Decimal,
    #[serde(rename = "ref")]
    target_ref: String,
}

impl Target {
    fn validate(&self) -> Result<()> {
        let safe_component = |text: &str| {
            !text.is_empty()
                && text.len() <= 100
                && !matches!(text, "." | "..")
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        };
        let valid_ref = self
            .target_ref
            .strip_prefix("refs/heads/")
            .is_some_and(|branch| {
                !branch.is_empty()
                    && branch.len() <= 255
                    && !branch.contains("..")
                    && !branch.contains("@{")
                    && !branch.ends_with('.')
                    && !branch
                        .bytes()
                        .any(|byte| byte <= 0x20 || byte == 0x7f || b"~^:?*[\\".contains(&byte))
                    && branch.split('/').all(|part| {
                        !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock")
                    })
            });
        if self.provider != "github"
            || self.host != "github.com"
            || !safe_component(&self.owner)
            || !safe_component(&self.repository)
            || !valid_ref
        {
            return Err("invalid immutable GitHub integration target".into());
        }
        self.repository_id.validate()
    }

    fn validate_acceptance(&self) -> Result<()> {
        self.validate()?;
        let valid_owner = self.owner.len() <= 39
            && !self.owner.starts_with('-')
            && !self.owner.ends_with('-')
            && self
                .owner
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
        let valid_repository = !self
            .repository
            .bytes()
            .any(|byte| byte.is_ascii_uppercase());
        let valid_ref = self.target_ref.len() <= 255
            && self
                .branch()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"/-_.".contains(&byte));
        if !valid_owner || !valid_repository || !valid_ref {
            return Err("invalid immutable GitHub integration target".into());
        }
        Ok(())
    }

    fn branch(&self) -> &str {
        self.target_ref
            .strip_prefix("refs/heads/")
            .expect("validated heads ref")
    }
}

#[derive(Deserialize)]
struct Context {
    workflow_digest: String,
    work_revision: i64,
    attempt: i64,
    integration_target: Target,
    artifact_event_id: String,
    base: String,
    head: String,
    sha256: String,
    ontology_event_id: String,
    technical_event_id: String,
    authorization: Option<Authorization>,
    invalidation: Option<observation::StagedWitness>,
    lease: Option<merge::Lease>,
}

#[derive(Deserialize)]
struct Authorization {
    event_id: String,
    recorded_at: i64,
    pull_request: AuthorizedPull,
}

impl Context {
    fn read(
        route: &str,
        kind: &str,
        grant: &str,
        query: &impl Fn(Request) -> std::result::Result<Value, CliError>,
    ) -> std::result::Result<Self, CliError> {
        let context_route = format!("{route}/integration-context/{kind}/{grant}");
        serde_json::from_value(query(Request::new(Method::GET, context_route, None))?)
            .map_err(|_| failure("invalid integration context response"))
    }

    fn validate_attempt(&self, attempt: i64) -> Result<IntegrationMethod> {
        let method = IntegrationMethod::for_digest(&self.workflow_digest)
            .ok_or("integration context does not match a supported preview digest")?;
        self.validate_scope(attempt)?;
        Ok(method)
    }

    fn validate_scope(&self, attempt: i64) -> Result<()> {
        if self.attempt != attempt
            || self.work_revision <= 0
            || self.base == self.head
            || self.ontology_event_id == self.technical_event_id
        {
            return Err("integration context does not match the exact pinned attempt".into());
        }
        for id in [
            &self.artifact_event_id,
            &self.sha256,
            &self.ontology_event_id,
            &self.technical_event_id,
        ] {
            if !crate::workflow_review::lower_hex(id, 64) {
                return Err("invalid integration context artifact or review ID".into());
            }
        }
        checked_oid(&self.base)?;
        checked_oid(&self.head)?;
        self.integration_target.validate()?;
        Ok(())
    }

    fn authorization(&self, event: &str, pr: &Decimal) -> Result<&Authorization> {
        let receipt = self
            .authorization
            .as_ref()
            .ok_or("integration requires a recorded maintainer authorization")?;
        let pull = &receipt.pull_request;
        pull.id.validate()?;
        if receipt.event_id != event
            || receipt.recorded_at <= 0
            || pull.number != *pr
            || pull.base_repository_id != self.integration_target.repository_id
            || pull.head_repository_id != self.integration_target.repository_id
            || pull.target_ref != self.integration_target.target_ref
            || pull.base != self.base
            || pull.head != self.head
            || pull.state != "open"
        {
            return Err("maintainer authorization does not match the explicit event, pull request and attempt".into());
        }
        Ok(receipt)
    }
}

#[derive(Serialize)]
struct SignedScope<'a> {
    workflow_digest: &'static str,
    expected_revision: i64,
    grant_id: &'a str,
    idempotency_key: &'a str,
}

#[derive(Serialize)]
struct AuthorizationBody<'a> {
    #[serde(flatten)]
    scope: SignedScope<'a>,
    artifact_event_id: &'a str,
    ontology_event_id: &'a str,
    technical_event_id: &'a str,
    pull_request: AuthorizedPull,
}

#[derive(Serialize)]
struct IntegrationBody<'a> {
    #[serde(flatten)]
    scope: SignedScope<'a>,
    authorization_event_id: &'a str,
    lease_generation: i64,
    proof: Proof<'a>,
}

#[derive(Serialize)]
struct Proof<'a> {
    pull_request_id: Decimal,
    pull_request_number: &'a Decimal,
    base_repository_id: &'a Decimal,
    head_repository_id: &'a Decimal,
    target_ref: &'a str,
    head: &'a str,
    merge_commit: String,
    first_parent: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    second_parent: Option<String>,
    merge_parent_count: u8,
    merge_tree: String,
    reviewed_head_tree: String,
    target_tip: String,
    target_contains_merge: bool,
    reported_merged_at: i64,
    verification: &'static str,
}

impl IntegrationCommand {
    pub(super) fn run(
        self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
        receipt_lookup: impl FnOnce(
            Request,
            &'static str,
        ) -> std::result::Result<Option<Value>, CliError>,
        query: impl Fn(Request) -> std::result::Result<Value, CliError>,
    ) -> std::result::Result<Value, CliError> {
        let (scope, action) = match self {
            Self::Authorize(scope) => (scope, Action::Authorize),
            Self::Closeout(scope) => return scope.run(query),
            Self::Inspect(scope) => return scope.inspect(query),
            Self::Merge(command) => {
                return command.run(origin, project, credentials, receipt_lookup, query);
            }
            Self::InvalidateHead(scope) => return scope.run(receipt_lookup, query),
            Self::Record {
                scope,
                authorization_event,
                lease_generation,
                repo,
            } => (
                scope,
                Action::Record {
                    authorization_event,
                    lease_generation,
                    repo,
                },
            ),
        };
        for value in [&scope.task, &scope.grant, &scope.operation_key] {
            validate_id(value).map_err(input_error)?;
        }
        let route = format!("/tasks/{}/workflow/attempts/{}", scope.task, scope.attempt);
        let kind = action.kind();
        let lookup = format!(
            "{route}/integration-receipts/{kind}/{}/{}",
            scope.grant, scope.operation_key
        );
        if let Some(receipt) = receipt_lookup(
            Request::new(Method::GET, lookup, None),
            INTEGRATION_RECEIPT_MISSING,
        )? {
            action.check_replay(&scope, &receipt)?;
            return Ok(receipt);
        }

        let context = Context::read(&route, kind, &scope.grant, &query)?;
        let method = context.validate_attempt(scope.attempt).map_err(failure)?;
        let target = &context.integration_target;
        let common = SignedScope {
            workflow_digest: method.digest(),
            expected_revision: context.work_revision,
            grant_id: &scope.grant,
            idempotency_key: &scope.operation_key,
        };

        match action {
            Action::Authorize => {
                let github = GitHub::from_environment().map_err(input_error)?;
                let (pull, _) = github.observe(target, &scope.pr, false).map_err(failure)?;
                let pull_request = pull
                    .open(target, &context.base, &context.head)
                    .map_err(failure)?;
                let body = AuthorizationBody {
                    scope: common,
                    artifact_event_id: &context.artifact_event_id,
                    ontology_event_id: &context.ontology_event_id,
                    technical_event_id: &context.technical_event_id,
                    pull_request,
                };
                query(Request::new(
                    Method::POST,
                    format!("{route}/integration-authorizations"),
                    Some(serde_json::to_vec(&body).map_err(failure)?),
                ))
            }
            Action::Record {
                authorization_event,
                lease_generation,
                repo,
            } => {
                let authorization = context
                    .authorization(&authorization_event, &scope.pr)
                    .map_err(failure)?;
                let github = GitHub::from_environment().map_err(input_error)?;
                let (pull, tip) = github.observe(target, &scope.pr, true).map_err(failure)?;
                let tip = tip.ok_or_else(|| failure("missing observed GitHub target tip"))?;
                let merged = pull
                    .merged(&authorization.pull_request, authorization.recorded_at)
                    .map_err(failure)?;
                let local = git::LocalGit::open(&repo).map_err(input_error)?;
                let merge = local
                    .verify_merge(
                        method,
                        &context.base,
                        &context.head,
                        &merged.merge_commit,
                        &tip,
                    )
                    .map_err(input_error)?;
                let body = IntegrationBody {
                    scope: common,
                    authorization_event_id: &authorization_event,
                    lease_generation,
                    proof: Proof {
                        pull_request_id: merged.id,
                        pull_request_number: &scope.pr,
                        base_repository_id: &target.repository_id,
                        head_repository_id: &target.repository_id,
                        target_ref: &target.target_ref,
                        head: &context.head,
                        merge_commit: merged.merge_commit,
                        first_parent: merge.first_parent,
                        merge_parent_count: 1 + u8::from(merge.second_parent.is_some()),
                        second_parent: merge.second_parent,
                        merge_tree: merge.merge_tree,
                        reviewed_head_tree: merge.reviewed_head_tree,
                        target_tip: tip,
                        target_contains_merge: true,
                        reported_merged_at: merged.reported_merged_at,
                        verification: method.verification(),
                    },
                };
                query(Request::new(
                    Method::POST,
                    format!("{route}/integrations"),
                    Some(serde_json::to_vec(&body).map_err(failure)?),
                ))
            }
        }
    }
}

pub(super) fn parse_receipt_lookup(
    status: http::StatusCode,
    body: &[u8],
    missing: &str,
) -> std::result::Result<Option<Value>, CliError> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct MissingReceipt {
        error: String,
    }

    match status {
        http::StatusCode::OK => serde_json::from_slice(body)
            .map(Some)
            .map_err(|_| failure("invalid integration receipt response")),
        http::StatusCode::NOT_FOUND
            if serde_json::from_slice::<MissingReceipt>(body)
                .is_ok_and(|response| response.error == missing) =>
        {
            Ok(None)
        }
        _ => Err(failure(format!(
            "integration receipt lookup failed (HTTP {status})"
        ))),
    }
}

pub(super) fn verify_review_base(repo: &Path, base: &str, head: &str) -> Result<()> {
    git::LocalGit::open(repo)?.verify_review_base(base, head)
}

fn checked_oid(value: &str) -> Result<()> {
    if crate::workflow_review::lower_hex(value, 40) {
        Ok(())
    } else {
        Err("integration requires exact lowercase Git SHA-1 object IDs".into())
    }
}

fn process_output(
    command: &mut ChildCommand,
    limit: usize,
    deadline: Instant,
) -> Result<(ExitStatus, Vec<u8>)> {
    if Instant::now() >= deadline {
        return Err("integration verifier deadline exceeded".into());
    }
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let result = (|| -> Result<_> {
        let stdout = child
            .stdout
            .take()
            .ok_or("missing integration verifier output pipe")?;
        let (sender, receiver) = mpsc::sync_channel(1);
        thread::Builder::new().spawn(move || {
            let mut bytes = Vec::new();
            let read = stdout.take(limit as u64 + 1).read_to_end(&mut bytes);
            let _ = sender.send(read.map(|_| bytes));
        })?;
        let bytes = receiver
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| "integration verifier deadline exceeded or output unavailable")??;
        if bytes.len() > limit {
            return Err("integration verifier output exceeds its byte limit".into());
        }
        loop {
            if let Some(status) = child.try_wait()? {
                return Ok((status, bytes));
            }
            if Instant::now() >= deadline {
                return Err("integration verifier deadline exceeded".into());
            }
            thread::sleep(Duration::from_millis(2));
        }
    })();
    if result.is_err() {
        if let Ok(group) = i32::try_from(child.id()) {
            // The process group was created above for this child and its helpers.
            unsafe { libc::kill(-group, libc::SIGKILL) };
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_an_exact_authenticated_not_found_is_a_receipt_miss() {
        let miss = br#"{"error":"integration receipt does not exist"}"#;
        assert!(
            parse_receipt_lookup(
                http::StatusCode::NOT_FOUND,
                miss,
                INTEGRATION_RECEIPT_MISSING
            )
            .unwrap()
            .is_none()
        );
        assert!(
            parse_receipt_lookup(
                http::StatusCode::FORBIDDEN,
                miss,
                INTEGRATION_RECEIPT_MISSING
            )
            .is_err()
        );
        for body in [
            br#"{"error":"not found"}"#.as_slice(),
            br#"{"error":"permission denied","error":"integration receipt does not exist"}"#,
            br#"{"error":"integration receipt does not exist","other":null}"#,
        ] {
            assert!(
                parse_receipt_lookup(
                    http::StatusCode::NOT_FOUND,
                    body,
                    INTEGRATION_RECEIPT_MISSING
                )
                .is_err()
            );
        }
    }

    #[test]
    fn verifier_subprocess_is_bounded_by_bytes_and_time() {
        let output = process_output(
            ChildCommand::new("sh").args(["-c", "printf 123456789"]),
            8,
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert!(output.to_string().contains("byte limit"));

        let timed = process_output(
            ChildCommand::new("sh").args(["-c", "sleep 10"]),
            8,
            Instant::now() + Duration::from_millis(20),
        )
        .unwrap_err();
        assert!(timed.to_string().contains("deadline"));
    }
}

#[cfg(test)]
mod conditional_merge_entry_tests {
    use clap::Parser;

    #[test]
    fn integration_exposes_a_read_only_merge_preflight() {
        let result = crate::Options::try_parse_from([
            "tix",
            "workflow",
            "integration",
            "merge",
            "fixture",
            "--attempt",
            "1",
            "--grant",
            "integration",
            "--operation-key",
            "merge-fixture",
            "--pr",
            "7",
            "--authorization-event",
            &"a".repeat(64),
            "--lease-generation",
            "1",
            "--check",
        ]);
        assert!(result.is_ok(), "{}", result.err().unwrap());
    }
}
