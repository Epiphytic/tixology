use std::io::IsTerminal;

use clap::ArgGroup;
use zeroize::Zeroizing;

use super::*;

const GRANTS: &str = "/v1/deployment/grants";
const MAX_ADMIN_JSON: u64 = 512 * 1024;

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// List active grants visible to the selected signer
    List(Page),
    /// List pending requests the selected signer can review
    Pending(Page),
    /// Inspect a pending request and an optional grant proposal
    Inspect(Inspect),
    /// Approve the exact grant proposal shown in the review
    Approve(Decision),
    /// Deny the request covered by the selected parent grant
    Deny(Decision),
    /// Review or issue a scoped grant or deployment superuser role
    Grant(Grant),
    /// Review or revoke an active deployment grant
    Revoke(Revoke),
}

#[derive(Debug, Args)]
pub(crate) struct Page {
    /// Continue from the next_after cursor
    #[arg(long)]
    after: Option<String>,
}

#[derive(Debug, Args)]
#[group(required = true, multiple = false)]
struct ProofInput {
    /// Read a link, code, or request ID from a private text file
    #[arg(long)]
    proof_file: Option<PathBuf>,
    /// Read a link, code, or request ID from redirected standard input
    #[arg(long)]
    proof_stdin: bool,
}

#[derive(Debug, Args, Serialize)]
struct Proposal {
    /// ID of the delegable grant that authorizes this proposal
    #[arg(long = "parent")]
    parent_id: String,
    /// Canonical branch path
    #[arg(long)]
    scope: String,
    /// Permission to grant. Repeat for each permission
    #[arg(long = "permission", required = true)]
    permissions: Vec<String>,
    /// Expiration in Unix seconds
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    expires_at: i64,
    /// Permit further delegation
    #[arg(long)]
    delegable: bool,
}

#[derive(Debug, Args)]
pub(crate) struct Inspect {
    #[command(flatten)]
    proof: ProofInput,
    /// ID of the delegable grant that authorizes this proposal
    #[arg(long, requires_all = ["scope", "permissions", "expires_at"])]
    parent: Option<String>,
    /// Canonical branch path
    #[arg(long, requires = "parent")]
    scope: Option<String>,
    /// Permission to grant. Repeat for each permission
    #[arg(long = "permission", requires = "parent")]
    permissions: Vec<String>,
    /// Expiration in Unix seconds
    #[arg(long, requires = "parent", value_parser = clap::value_parser!(i64).range(1..))]
    expires_at: Option<i64>,
    /// Permit further delegation
    #[arg(long, requires = "parent")]
    delegable: bool,
}

#[derive(Debug, Args)]
pub(crate) struct Decision {
    #[command(flatten)]
    proof: ProofInput,
    #[command(flatten)]
    proposal: Proposal,
    /// Stable operation ID for this decision
    #[arg(long)]
    operation_id: Option<String>,
    /// Digest from inspect with the same proposal
    #[arg(long, requires = "operation_id")]
    confirm_digest: Option<String>,
}

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("grant_kind").required(true).args(["scope", "deployment_superuser"])))]
pub(crate) struct Grant {
    /// New grant ID
    #[arg(long)]
    id: String,
    /// ID of the delegable parent grant
    #[arg(long, required_unless_present = "deployment_superuser")]
    parent: Option<String>,
    /// Recipient's Nostr public key
    #[arg(long)]
    recipient: String,
    /// Canonical branch path
    #[arg(long, requires_all = ["permissions", "expires_at"])]
    scope: Option<String>,
    /// Permission to grant. Repeat for each permission
    #[arg(long = "permission", requires = "scope")]
    permissions: Vec<String>,
    /// Expiration in Unix seconds
    #[arg(long, requires = "scope", value_parser = clap::value_parser!(i64).range(1..))]
    expires_at: Option<i64>,
    /// Allow further delegation of this scoped grant
    #[arg(long, requires = "scope")]
    delegable: bool,
    /// Delegate the permanent, deployment-wide superuser role
    #[arg(long)]
    deployment_superuser: bool,
    #[command(flatten)]
    direct: Direct,
}

#[derive(Debug, Args)]
pub(crate) struct Revoke {
    /// ID of the deployment grant to revoke
    id: String,
    #[command(flatten)]
    direct: Direct,
}

#[derive(Debug, Args)]
struct Direct {
    /// Show the exact change and its confirmation digest
    #[arg(long, conflicts_with = "confirm_digest")]
    preview: bool,
    /// Digest from a preview of this same command
    #[arg(long)]
    confirm_digest: Option<String>,
}

impl ProofInput {
    fn read(&self, origin: &str) -> Result<Value, CliError> {
        let mut buffer = Zeroizing::new(String::new());
        if let Some(path) = &self.proof_file {
            let mut options = OpenOptions::new();
            options.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let file = options.open(path).map_err(failure)?;
            let metadata = file.metadata().map_err(failure)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.mode() & 0o077 != 0 || metadata.uid() != unsafe { libc::geteuid() } {
                    return Err(input_error("proof file must be owned by you and private"));
                }
            }
            if !metadata.is_file() {
                return Err(input_error("proof file must be a regular file"));
            }
            file.take(2049)
                .read_to_string(&mut buffer)
                .map_err(|_| input_error("could not read access proof"))?;
        } else {
            if io::stdin().is_terminal() {
                return Err(input_error("redirect private input or use --proof-file"));
            }
            io::stdin()
                .lock()
                .take(2049)
                .read_to_string(&mut buffer)
                .map_err(|_| input_error("could not read access proof"))?;
        }
        if buffer.len() > 2048 {
            return Err(input_error("access proof is too long"));
        }
        let proof = buffer
            .strip_suffix("\r\n")
            .or_else(|| buffer.strip_suffix('\n'))
            .unwrap_or(&buffer);
        parse_proof(proof, origin)
    }
}

fn parse_proof(value: &str, origin: &str) -> Result<Value, CliError> {
    let prefix = format!("{origin}/v1/deployment/request#access=");
    if let Some(token) = value.strip_prefix(&prefix)
        && lowercase_hex(token, 64)
    {
        return Ok(json!({"kind":"link","value":token}));
    }
    if lowercase_hex(value, 48) {
        return Ok(json!({"kind":"request_id","value":value}));
    }
    if value.len() == 24
        && value
            .split('-')
            .all(|part| part.len() == 4 && part.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Ok(json!({"kind":"code","value":value}));
    }
    Err(input_error("invalid access proof or untrusted link origin"))
}

impl Command {
    pub(super) fn run(&self, options: &Options, explicit: bool) -> Result<(), CliError> {
        if !explicit || options.site.is_some() {
            return Err(input_error(
                "access administration requires explicit --origin and --project",
            ));
        }
        let (origin, url) = crate::canonical_origin(options.origin.as_deref().ok_or_else(invalid)?)
            .map_err(input_error)?;
        let project = options.project.as_deref().ok_or_else(invalid)?;
        crate::validate_id(project).map_err(input_error)?;

        let proof = match self {
            Self::Inspect(args) => Some(args.proof.read(origin)?),
            Self::Approve(args) | Self::Deny(args) => {
                validate_proposal(&args.proposal)?;
                if let Some(id) = &args.operation_id {
                    crate::validate_id(id).map_err(input_error)?;
                }
                if args
                    .confirm_digest
                    .as_deref()
                    .is_some_and(|digest| !lowercase_hex(digest, 64))
                {
                    return Err(input_error("invalid access review digest"));
                }
                Some(args.proof.read(origin)?)
            }
            _ => None,
        };
        let inspect_proposal = match self {
            Self::Inspect(args) => match (&args.parent, &args.scope, args.expires_at) {
                (Some(parent_id), Some(scope), Some(expires_at)) => {
                    let proposal = Proposal {
                        parent_id: parent_id.clone(),
                        scope: scope.clone(),
                        permissions: args.permissions.clone(),
                        expires_at,
                        delegable: args.delegable,
                    };
                    validate_proposal(&proposal)?;
                    Some(proposal)
                }
                _ => None,
            },
            _ => None,
        };
        if let Self::Grant(args) = self {
            crate::validate_id(&args.id).map_err(input_error)?;
            if let Some(parent) = &args.parent {
                crate::validate_id(parent).map_err(input_error)?;
            }
            crate::nostr_public_key(&args.recipient).map_err(input_error)?;
            if let Some(scope) = &args.scope {
                tixology::validate_path(scope).map_err(input_error)?;
            }
        }
        if let Self::Revoke(args) = self {
            crate::validate_id(&args.id).map_err(input_error)?;
        }

        if crate::session::active() {
            return Err(input_error(
                "deployment administration requires a local Nostr signer outside the project signing session",
            ));
        }
        let signer = match options.identity_file.as_deref() {
            Some(path) if path != Path::new("-") => {
                let pointer = crate::agent::read_pointer(path)?;
                if options
                    .profile
                    .as_ref()
                    .is_some_and(|profile| profile != &pointer.profile)
                {
                    return Err(input_error("profile conflicts with selected identity file"));
                }
                crate::agent::pointer_credentials(&pointer)?
            }
            Some(_) => return Err(input_error("use an identity file path")),
            None => Credentials::from_env(options.profile.as_deref())?,
        };
        if !signer.is_nostr() {
            return Err(input_error(
                "access administration requires Nostr signing credentials",
            ));
        }
        let exchange = |route: &str, payload: Value| admin_exchange(&url, &signer, route, payload);
        match self {
            Self::List(page) | Self::Pending(page) => {
                let route = if matches!(self, Self::List(_)) {
                    format!("{GRANTS}/list")
                } else {
                    format!("{ROUTE}/pending")
                };
                print(&exchange(
                    &route,
                    json!({"project":project,"after":page.after}),
                )?)
            }
            Self::Inspect(_) => {
                let proof = proof.as_ref().ok_or_else(invalid)?;
                let review = preview(&exchange, origin, project, proof, inspect_proposal.as_ref())?;
                print(&review)
            }
            Self::Approve(args) | Self::Deny(args) => {
                let proof = proof.as_ref().ok_or_else(invalid)?;
                let decision = if matches!(self, Self::Deny(_)) {
                    "denied"
                } else {
                    "approved"
                };
                let digest = match &args.confirm_digest {
                    Some(digest) => digest.clone(),
                    None => {
                        let review =
                            preview(&exchange, origin, project, proof, Some(&args.proposal))?;
                        if decision == "denied" && review["can_deny"] != true {
                            return Err(input_error(
                                "the selected parent cannot deny this request",
                            ));
                        }
                        confirm(&review, decision, None)?.to_owned()
                    }
                };
                let operation_id = match &args.operation_id {
                    Some(id) => id.clone(),
                    None => {
                        let mut random = [0; 24];
                        getrandom::fill(&mut random)
                            .map_err(|_| failure("could not allocate decision ID"))?;
                        hex::encode(random)
                    }
                };
                if args.confirm_digest.is_none() {
                    let mut output = io::stderr().lock();
                    writeln!(output, "Decision operation ID {operation_id}").map_err(failure)?;
                    writeln!(output, "Review digest {digest}").map_err(failure)?;
                    output.flush().map_err(failure)?;
                }
                let result = exchange(
                    &format!("{ROUTE}/decisions"),
                    json!({
                        "proof":proof, "proposal":args.proposal, "review_digest":digest,
                        "decision":decision, "operation_id":operation_id, "project":project,
                    }),
                )?;
                print(&result)
            }
            Self::Grant(args) => {
                let change = if args.deployment_superuser {
                    json!({"action":"role", "input":{
                        "id":args.id, "parent_id":args.parent, "recipient":args.recipient,
                        "role":"deployment-superuser",
                    }})
                } else {
                    json!({"action":"grant", "input":{
                        "id":args.id, "parent_id":args.parent, "recipient":args.recipient,
                        "project":project, "branch":args.scope, "actions":args.permissions,
                        "expires_at":args.expires_at, "delegable":args.delegable,
                    }})
                };
                direct(&exchange, origin, project, change, &args.direct)
            }
            Self::Revoke(args) => direct(
                &exchange,
                origin,
                project,
                json!({"action":"revoke", "input":args.id}),
                &args.direct,
            ),
        }
    }
}

fn validate_proposal(proposal: &Proposal) -> Result<(), CliError> {
    crate::validate_id(&proposal.parent_id).map_err(input_error)?;
    tixology::validate_path(&proposal.scope).map_err(input_error)
}

fn admin_exchange(
    url: &url::Url,
    signer: &Credentials,
    route: &str,
    payload: Value,
) -> Result<Value, CliError> {
    let url = url.join(route).map_err(input_error)?;
    let request = Request::new(Method::POST, route, Some(payload.to_string().into_bytes()));
    let mut response = crate::http_exchange(
        &request,
        &url,
        signer,
        Some(Instant::now() + Duration::from_secs(15)),
        false,
    )
    .map_err(|_| crate::unknown_outcome("signed access administration transport failed"))?;
    let status = response.status();
    if let Some(interruption) = Transient::status(status, response.headers()) {
        return Err(interruption.error);
    }
    if !matches!(status.as_u16(), 200 | 201) {
        return Err(failure(format!(
            "signed access administration returned HTTP {}",
            status.as_u16()
        )));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    response
        .body_mut()
        .as_reader()
        .take(MAX_ADMIN_JSON + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| {
            crate::unknown_outcome("could not read signed access administration response")
        })?;
    if bytes.len() as u64 > MAX_ADMIN_JSON {
        return Err(crate::unknown_outcome(
            "signed access administration response exceeds the size limit",
        ));
    }
    serde_json::from_slice(&bytes).map_err(|_| {
        crate::unknown_outcome("signed access administration response is not valid JSON")
    })
}

fn preview(
    exchange: &impl Fn(&str, Value) -> Result<Value, CliError>,
    origin: &str,
    project: &str,
    proof: &Value,
    proposal: Option<&Proposal>,
) -> Result<Value, CliError> {
    let mut review = exchange(
        &format!("{ROUTE}/preview"),
        json!({"proof":proof, "proposal":proposal}),
    )?;
    let envelope = &review["request"];
    let document = &envelope["request"];
    let id = envelope["request_id"].as_str().ok_or_else(invalid)?;
    let digest = hex::encode(Sha256::digest(document.to_string().as_bytes()));
    let now = unix_time()?;
    if envelope["state"] != "pending"
        || !lowercase_hex(id, 48)
        || (proof["kind"] == "request_id" && proof["value"] != id)
        || envelope["request_sha256"] != digest
        || envelope.get("handoff").is_some()
        || envelope["expires_at"]
            .as_i64()
            .is_none_or(|expiry| expiry <= now)
        || document["project"] != project
        || document["origin"] != origin
        || document["principal"] != review["requester"]
        || review["requester"]
            .as_str()
            .is_none_or(|key| crate::nostr_public_key(key).is_err())
    {
        return Err(input_error(
            "access review does not match the selected target or pending request",
        ));
    }
    if let Some(proposal) = proposal {
        let grant = &review["proposed_grant"];
        if grant["parent_id"] != proposal.parent_id
            || grant["scope"] != proposal.scope
            || grant["permissions"].as_array().is_none_or(|permissions| {
                permissions.len() != proposal.permissions.len()
                    || proposal
                        .permissions
                        .iter()
                        .any(|permission| !permissions.contains(&json!(permission)))
            })
            || grant["expires_at"] != proposal.expires_at
            || grant["recipient"] != review["requester"]
            || grant["project"] != project
            || grant["delegable"] != proposal.delegable
        {
            return Err(invalid());
        }
    }
    review["origin"] = json!(origin);
    Ok(review)
}

fn direct(
    exchange: &impl Fn(&str, Value) -> Result<Value, CliError>,
    origin: &str,
    project: &str,
    change: Value,
    args: &Direct,
) -> Result<(), CliError> {
    let mut payload = json!({"project":project, "change":change});
    let mut review = exchange(&format!("{GRANTS}/preview"), payload.clone())?;
    if review["project"] != project || review["change"]["action"] != change["action"] {
        return Err(invalid());
    }
    let server = read_digest(&review)?.to_owned();
    review["origin"] = json!(origin);
    review["review_digest"] = json!(hex::encode(Sha256::digest(
        format!("{origin}\n{server}").as_bytes()
    )));
    if args.preview {
        return print(&review);
    }
    confirm(&review, "apply", args.confirm_digest.as_deref())?;
    payload["review_digest"] = json!(server);
    print(&exchange(&format!("{GRANTS}/commit"), payload)?)
}

fn read_digest(review: &Value) -> Result<&str, CliError> {
    review["review_digest"]
        .as_str()
        .filter(|digest| lowercase_hex(digest, 64))
        .ok_or_else(invalid)
}

fn confirm<'a>(
    review: &'a Value,
    action: &str,
    expected: Option<&str>,
) -> Result<&'a str, CliError> {
    let digest = read_digest(review)?;
    let mut output = io::stderr().lock();
    write_review(&mut output, review)?;
    if let Some(expected) = expected {
        if expected == digest {
            return Ok(digest);
        }
        return Err(input_error("access review changed; inspect it again"));
    }
    if !io::stdin().is_terminal() || !output.is_terminal() {
        return Err(input_error("use --confirm-digest with a reviewed preview"));
    }
    writeln!(output, "Type {action} to confirm.").map_err(failure)?;
    output.flush().map_err(failure)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(failure)?;
    if answer.trim_end_matches(['\r', '\n']) != action {
        return Err(input_error("access change was not confirmed"));
    }
    Ok(digest)
}

fn print(value: &Value) -> Result<(), CliError> {
    write_review(&mut io::stdout().lock(), value)
}

fn write_review(output: &mut impl Write, value: &Value) -> Result<(), CliError> {
    // Neutralize terminal controls and directional formatting in request text.
    let text = value.to_string();
    for character in text.chars() {
        if character.is_ascii() && !character.is_ascii_control() {
            write!(output, "{character}").map_err(failure)?;
        } else {
            for unit in character.encode_utf16(&mut [0; 2]) {
                write!(output, r"\u{unit:04x}").map_err(failure)?;
            }
        }
    }
    writeln!(output).map_err(failure)
}
