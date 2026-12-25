//! Explicit native custody for typed CI assignment and receipt signatures.
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use nostr::PublicKey;
use serde::{Deserialize, de::DeserializeOwned};
use tixology_agentd::ci_listener::{Assignment, Listener, SignedAssignment};
use tixology_identity::{
    evidence::checks::{self, Devcontainer, Request, Statement},
    managed_authority::{self, SignedRequest},
};

use crate::{CliError, input_error};

type Output<T> = Result<T, CliError>;
const MAX_INPUT: u64 = 1024 * 1024;
const MAX_LEASE_MS: u64 = 15 * 60 * 1000;

#[derive(Clone, Copy, clap::ValueEnum)]
pub(crate) enum Role {
    Issuer,
    Listener,
}

#[derive(clap::Subcommand)]
pub(crate) enum Action {
    #[command(flatten)]
    Project(crate::ci_commands::Action),
    /// Sign a typed CI assignment as its enrolled issuer or listener
    SignAssignment {
        #[arg(long)]
        role: Role,
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Sign a typed CI receipt for an authenticated assignment
    SignReceipt {
        #[arg(long)]
        enrollment: PathBuf,
    },
    /// Local CI driver, event admission, shadow gate, release, conversion, image, and bridge operations
    #[command(flatten)]
    Ops(tixology_cli::ci_ops_cmd::CiOpsCommand),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    id: String,
    listener: Listener,
    devcontainer: Option<Devcontainer>,
    #[serde(default)]
    independent_reviewer: bool,
    #[serde(default = "default_error_tail")]
    error_tail_limit: usize,
}

const fn default_error_tail() -> usize {
    10
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptInput {
    request: Request,
    assignment: SignedAssignment,
    statement: Statement,
    attempt: i32,
}

fn rejected() -> CliError {
    input_error("CI signing requires a valid enrolled assignment and matching native profile")
}

fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn principal(npub: &str) -> Output<String> {
    PublicKey::parse(npub)
        .map(|key| key.to_hex())
        .map_err(|_| rejected())
}

fn assignment_scope(
    assignment: &Assignment,
    id: &str,
    listener: &Listener,
    now: u64,
) -> Output<()> {
    listener.validate().map_err(|_| rejected())?;
    if !identifier(id)
        || assignment.listener != id
        || assignment.actor != listener.npub
        || assignment.audience != listener.audience
        || !listener.bindings.contains(&assignment.binding)
        || !identifier(&assignment.run)
        || assignment.generation == 0
        || assignment.sequence == 0
        || assignment.request_sha256.len() != 64
        || !assignment
            .request_sha256
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        || !(assignment.issued_at..assignment.expires_at).contains(&now)
        || assignment.expires_at.saturating_sub(assignment.issued_at) > MAX_LEASE_MS
    {
        return Err(rejected());
    }
    Ok(())
}

fn sign(
    assignment: &Assignment,
    id: &str,
    listener: &Listener,
    role: Role,
    secret: &str,
    now: u64,
) -> Output<SignedRequest> {
    assignment_scope(assignment, id, listener, now)?;
    let expected = principal(match role {
        Role::Issuer => &listener.issuer_npub,
        Role::Listener => &listener.npub,
    })?;
    if tixology_identity::public_key(secret).map_err(|_| rejected())? != expected {
        return Err(rejected());
    }
    let request = assignment
        .signing_request(&expected)
        .map_err(|_| rejected())?;
    managed_authority::sign_request(secret, request).map_err(|_| rejected())
}

fn sign_receipt(
    input: &ReceiptInput,
    config: &Enrollment,
    secret: &str,
    now: u64,
) -> Output<Vec<u8>> {
    let assignment = &input.assignment.assignment;
    let listener = &config.listener;
    assignment_scope(assignment, &config.id, listener, now)?;
    let listener_key = principal(&listener.npub)?;
    for (signature, signer) in [
        (&input.assignment.issuer, principal(&listener.issuer_npub)?),
        (&input.assignment.listener, listener_key.clone()),
    ] {
        if signature.request
            != assignment
                .signing_request(&signer)
                .map_err(|_| rejected())?
            || signature.verify().is_err()
        {
            return Err(rejected());
        }
    }
    let binding = &assignment.binding;
    let devcontainer = config.devcontainer.as_ref().ok_or_else(rejected)?;
    if input.request.project != binding.project
        || input.request.policy_sha256 != binding.policy_sha256
        || devcontainer.platform != binding.platform
        || input.request.digest().map_err(|_| rejected())? != assignment.request_sha256
        || tixology_identity::public_key(secret).map_err(|_| rejected())? != listener_key
        || input.statement.predicate.attempt != input.attempt
        || input.attempt <= 0
        || config.error_tail_limit > 20
    {
        return Err(rejected());
    }
    let expected = checks::Assignment {
        request: &input.request,
        check_id: &binding.check,
        request_sha256: &assignment.request_sha256,
        run_id: &assignment.run,
        attempt: input.attempt,
        listener_key: &listener_key,
        generation: i32::try_from(assignment.generation).map_err(|_| rejected())?,
        image: &binding.image,
        devcontainer,
        issued_at_ms: assignment.issued_at,
        expires_at_ms: assignment.expires_at,
        independent_reviewer: config.independent_reviewer,
        error_tail_limit: config.error_tail_limit,
    };
    let bytes =
        checks::sign_run(secret, &input.request, &input.statement).map_err(|_| rejected())?;
    checks::authenticate_run(&bytes, &expected, now).map_err(|_| rejected())?;
    Ok(bytes)
}

fn parse<T: DeserializeOwned>(reader: impl Read) -> Output<T> {
    let mut bytes = Vec::new();
    reader
        .take(MAX_INPUT + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| rejected())?;
    if bytes.len() as u64 > MAX_INPUT {
        return Err(rejected());
    }
    serde_json::from_slice(&bytes).map_err(|_| rejected())
}

pub(crate) fn private_operator_file(path: &Path) -> Output<fs::File> {
    let cwd = std::env::current_dir().map_err(|_| rejected())?;
    if !path.is_absolute()
        || path.canonicalize().map_err(|_| rejected())? != path
        || (cwd != Path::new("/") && path.starts_with(cwd))
    {
        return Err(rejected());
    }
    // SAFETY: geteuid reads the effective process UID.
    let uid = unsafe { libc::geteuid() };
    for ancestor in path.ancestors().skip(1) {
        let data = ancestor.symlink_metadata().map_err(|_| rejected())?;
        let sticky = data.uid() == 0 && data.mode() & 0o1000 != 0;
        if ancestor.join(".git").exists()
            || !data.is_dir()
            || ![0, uid].contains(&data.uid())
            || (data.mode() & 0o022 != 0 && !sticky)
        {
            return Err(rejected());
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| rejected())?;
    let data = file.metadata().map_err(|_| rejected())?;
    if !data.is_file() || data.uid() != uid || data.mode() & 0o077 != 0 || data.nlink() != 1 {
        return Err(rejected());
    }
    Ok(file)
}

fn now_ms() -> Output<u64> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| rejected())?
            .as_millis(),
    )
    .map_err(|_| rejected())
}

impl Action {
    pub(crate) fn run(&self, explicit_profile: Option<&str>) -> Output<()> {
        if crate::session::active()
            || std::env::var_os("TIX_CI_GUEST").is_some()
            || Path::new("/.dockerenv").exists()
            || Path::new("/run/.containerenv").exists()
        {
            return Err(rejected());
        }
        let profile = explicit_profile.ok_or_else(rejected)?;
        let enrollment = match self {
            Self::Project(_) | Self::Ops(_) => return Err(rejected()),
            Self::SignAssignment { enrollment, .. } | Self::SignReceipt { enrollment } => {
                enrollment
            }
        };
        let config: Enrollment = parse(private_operator_file(enrollment)?)?;
        let input = io::stdin().lock();
        let bytes = match self {
            Self::Project(_) | Self::Ops(_) => return Err(rejected()),
            Self::SignAssignment { role, .. } => {
                let assignment = parse(input)?;
                let key = crate::keystore::load(profile)?;
                serde_json::to_vec(&sign(
                    &assignment,
                    &config.id,
                    &config.listener,
                    *role,
                    &key,
                    now_ms()?,
                )?)
                .map_err(|_| rejected())?
            }
            Self::SignReceipt { .. } => {
                let receipt = parse(input)?;
                let key = crate::keystore::load(profile)?;
                sign_receipt(&receipt, &config, &key, now_ms()?)?
            }
        };
        let mut out = io::stdout().lock();
        out.write_all(&bytes)
            .and_then(|()| out.write_all(b"\n"))
            .map_err(crate::failure)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::{Keys, ToBech32};
    use serde_json::json;

    #[test]
    fn ci_receipt_requires_both_enrolled_signatures_and_exact_offer_attempt() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let vectors: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/checks/examples.json")).unwrap();
        let request: Request = serde_json::from_value(vectors["request"].clone()).unwrap();
        let statement: Statement = serde_json::from_slice(
            &STANDARD
                .decode(vectors["envelopes"][0]["payload"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        let issued = 1_767_225_600_000;
        let now = issued + 90_000;
        let issuer = format!("{:064x}", 2);
        let worker = format!("{:064x}", 1);
        let config: Enrollment = serde_json::from_value(json!({
            "id":"local","listener":{
                "npub":statement.predicate.listener,
                "issuer_npub":Keys::parse(&issuer).unwrap().public_key().to_bech32().unwrap(),
                "audience":"fixture","capacity":1,
                "bindings":[{"project":request.project,"policy_sha256":request.policy_sha256,
                    "check":statement.predicate.check.id(),"platform":statement.predicate.devcontainer.platform,
                    "image":statement.predicate.image}]
            },
            "devcontainer":statement.predicate.devcontainer
        })).unwrap();
        let assignment = Assignment {
            listener: "local".into(),
            actor: config.listener.npub.clone(),
            audience: "fixture".into(),
            generation: 1,
            sequence: 1,
            run: statement.predicate.run_id.clone(),
            binding: config.listener.bindings[0].clone(),
            request_sha256: request.digest().unwrap(),
            issued_at: issued,
            expires_at: issued + 120_000,
        };
        let mut input = ReceiptInput {
            request,
            statement,
            attempt: 1,
            assignment: SignedAssignment {
                issuer: sign(
                    &assignment,
                    "local",
                    &config.listener,
                    Role::Issuer,
                    &issuer,
                    now,
                )
                .unwrap(),
                listener: sign(
                    &assignment,
                    "local",
                    &config.listener,
                    Role::Listener,
                    &worker,
                    now,
                )
                .unwrap(),
                assignment,
            },
        };
        assert!(sign_receipt(&input, &config, &worker, now).is_ok());
        assert!(sign_receipt(&input, &config, &issuer, now).is_err());
        input.attempt = 2;
        assert!(sign_receipt(&input, &config, &worker, now).is_err());
        input.attempt = 1;
        input.assignment.assignment.sequence += 1;
        assert!(sign_receipt(&input, &config, &worker, now).is_err());
    }

    #[test]
    fn ci_assignment_signing_is_bound_to_enrolled_role_and_live_lease() {
        let issuer = Keys::parse(&"01".repeat(32))
            .unwrap()
            .public_key()
            .to_bech32()
            .unwrap();
        let worker = Keys::parse(&"02".repeat(32))
            .unwrap()
            .public_key()
            .to_bech32()
            .unwrap();
        let binding = json!({"project":"fixture","policy_sha256":"a".repeat(64),
            "check":"test","platform":"linux/amd64","image":format!("sha256:{}","b".repeat(64))});
        let listener: Listener = serde_json::from_value(json!({"npub":worker,"issuer_npub":issuer,
            "audience":"fixture","capacity":1,"bindings":[binding]}))
        .unwrap();
        let assignment: Assignment =
            serde_json::from_value(json!({"listener":"local","actor":worker,
            "audience":"fixture","generation":1,"sequence":1,"run":"run","binding":binding,
            "request_sha256":"c".repeat(64),"issued_at":1000,"expires_at":2000}))
            .unwrap();
        assert!(
            sign(
                &assignment,
                "local",
                &listener,
                Role::Issuer,
                &"01".repeat(32),
                1500
            )
            .unwrap()
            .verify()
            .is_ok()
        );
        assert!(
            sign(
                &assignment,
                "local",
                &listener,
                Role::Listener,
                &"01".repeat(32),
                1500
            )
            .is_err()
        );
        assert!(
            sign(
                &assignment,
                "local",
                &listener,
                Role::Issuer,
                &"01".repeat(32),
                2000
            )
            .is_err()
        );
    }
}
