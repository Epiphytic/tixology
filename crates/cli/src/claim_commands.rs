use super::*;
use std::path::PathBuf;

pub(crate) mod pages;

#[cfg(test)]
mod page_options_tests {
    use super::*;

    #[test]
    fn comments_accept_explicit_tail_and_full_history_modes() {
        for args in [
            &["tix", "comments", "ticket", "--latest"][..],
            &["tix", "comments", "ticket", "--latest", "2"],
            &["tix", "comments", "ticket", "--all", "--after", "40"],
        ] {
            assert!(
                Options::try_parse_from(args.iter().copied()).is_ok(),
                "{args:?}"
            );
        }
        assert!(Options::try_parse_from(["tix", "comments", "ticket", "--latest", "0"]).is_err());
        assert!(
            Options::try_parse_from(["tix", "comments", "ticket", "--all", "--latest"]).is_err()
        );
    }
}

#[derive(Subcommand)]
pub(crate) enum ReferenceCommand {
    /// Attach a reference from a JSON object
    #[command(group(clap::ArgGroup::new("base").required(true).args(["expected_version", "revision"])))]
    Attach {
        id: String,
        /// Record version for an unclaimed record
        #[arg(long)]
        expected_version: Option<u64>,
        /// Work revision for a claimed ticket
        #[arg(long)]
        revision: Option<u64>,
        /// Read the lease token from this file for a claimed ticket
        #[arg(long, requires = "revision")]
        token_file: Option<PathBuf>,
        /// Reference JSON file or - for standard input
        file: PathBuf,
    },
    /// List the references on the current record revision
    List { id: String },
}

impl ReferenceCommand {
    pub(crate) fn request(self, origin: &str, project: &str) -> Result<Request> {
        let id = match &self {
            Self::Attach { id, .. } | Self::List { id } => id,
        };
        validate_id(id)?;
        let route = format!("/nodes/{id}/external-references");
        match self {
            Self::List { .. } => Ok(Request::new(Method::GET, route, None)),
            Self::Attach {
                id,
                expected_version,
                revision,
                token_file,
                file,
            } => {
                #[derive(Serialize)]
                #[serde(rename_all = "camelCase")]
                struct AttachBody<'a> {
                    #[serde(skip_serializing_if = "Option::is_none")]
                    expected_version: Option<u64>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    lease_token: Option<&'a str>,
                    reference: serde_json::Map<String, Value>,
                    #[serde(skip_serializing_if = "Option::is_none")]
                    revision: Option<u64>,
                }

                if file == Path::new("-") && token_file.as_deref() == Some(Path::new("-")) {
                    return Err(
                        "read either the reference or the lease token from standard input".into(),
                    );
                }
                let reference = serde_json::from_slice(&read_json(&file)?)?;
                let token = if revision.is_some() {
                    ticket_token(origin, project, &id, token_file.as_deref())?
                } else {
                    None
                };
                let body = serde_json::to_vec(&AttachBody {
                    expected_version,
                    lease_token: token.as_ref().map(|token| token.trim()),
                    reference,
                    revision,
                })?;
                if body.len() > MAX_BODY {
                    return Err("request body exceeds 64 KiB".into());
                }
                Ok(Request::new(Method::POST, route, Some(body)))
            }
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum TicketCommand {
    /// Submit a revision based on the ticket revision you read
    ///
    /// For a claimed ticket, the lease holder uses the originating enrolled checkout or
    /// passes --token-file with the current lease. A delegation-chain writer omits the lease
    /// token and runs outside any bound lease. On HTTP 409, reread the revision and compare
    /// the tix context .environment.principal with the tix status ID .claimant.
    Revise {
        id: String,
        #[arg(long)]
        revision: u64,
        /// JSON object containing the changed title or document, or - for stdin
        #[arg(long)]
        json: PathBuf,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Acknowledge the named pending revision with the current lease
    Ack {
        id: String,
        #[arg(long)]
        revision: u64,
        #[arg(long)]
        token_file: Option<PathBuf>,
    },
    /// Withdraw your pending revision
    Withdraw {
        id: String,
        #[arg(long)]
        revision: u64,
    },
    /// Read a specific ticket revision
    Revision {
        id: String,
        revision: u64,
        #[arg(long)]
        cursor: Option<String>,
    },
    /// Append an informational comment
    Comment { id: String, comment: String },
    /// Read comments and turn updates as JSON
    #[command(after_help = r#"JSON fields:
  .updates      Comments and recorded turn updates in increasing sequence order.
  .cursor       Numeric position reached by this response. Save it for the next read,
                even when .updates is empty. With --turns-only, it also advances past
                filtered ordinary comments.
  .next_cursor  Numeric position for the next page when more updates are already
                available, or null otherwise. Keep .cursor for a later poll.

Examples:
  tix comments ID --latest 5 | jq '.updates[]'
  tix comments ID --latest --turns-only
  tix comments ID --after 7
  tix comments ID --cursor 7

Replace 7 with the returned .next_cursor to continue paging or .cursor to poll for later updates. --cursor aliases --after here. The opaque cursor from tix list is for that command."#)]
    #[command(name = "comments")]
    CommentsPaged(pages::Comments),
    #[command(skip)]
    Comments { id: String, after: u64 },
}

impl TicketCommand {
    pub(crate) fn request(self, origin: &str, project: &str) -> Result<Request> {
        let id = match &self {
            Self::Revise { id, .. }
            | Self::Ack { id, .. }
            | Self::Withdraw { id, .. }
            | Self::Revision { id, .. }
            | Self::Comment { id, .. }
            | Self::Comments { id, .. } => id,
            Self::CommentsPaged(args) => return args.request(),
        };
        validate_id(id)?;
        let task = format!("/tasks/{id}");
        Ok(match self {
            Self::Revise {
                id,
                revision,
                json: file,
                token_file,
            } => {
                let mut edit: serde_json::Map<String, Value> =
                    serde_json::from_slice(&read_json(&file)?)?;
                if edit.is_empty()
                    || edit
                        .keys()
                        .any(|field| !matches!(field.as_str(), "title" | "document"))
                {
                    return Err("supply a title or document to revise".into());
                }
                edit.insert("revision".into(), revision.into());
                if let Some(token) = ticket_token(origin, project, &id, token_file.as_deref())? {
                    edit.insert("lease_token".into(), token.trim().into());
                }
                Request::new(
                    Method::PATCH,
                    format!("/nodes/{id}"),
                    Some(serde_json::to_vec(&edit)?),
                )
            }
            Self::Ack {
                id,
                revision,
                token_file,
            } => {
                let token = ticket_token(origin, project, &id, token_file.as_deref())?
                    .ok_or("ack requires the current ticket lease")?;
                Request::post(
                    format!("{task}/ack"),
                    json!({"revision":revision, "token":token.trim()}),
                )
            }
            Self::Withdraw { revision, .. } => {
                Request::post(format!("{task}/withdraw"), json!({"revision":revision}))
            }
            Self::Revision {
                revision, cursor, ..
            } => {
                let mut route = format!("{task}/revision/{revision}");
                if let Some(cursor) = cursor {
                    let query = url::form_urlencoded::Serializer::new(String::new())
                        .append_pair("cursor", &cursor)
                        .finish();
                    route.push('?');
                    route.push_str(&query);
                }
                Request::new(Method::GET, route, None)
            }
            Self::Comment { comment, .. } => {
                Request::post(format!("{task}/comment"), json!({"comment":comment}))
            }
            Self::Comments { id, after } => pages::turns_request(&id, after),
            Self::CommentsPaged(_) => unreachable!("comments request already constructed"),
        })
    }
}

fn ticket_token(
    origin: &str,
    project: &str,
    id: &str,
    file: Option<&Path>,
) -> Result<Option<Zeroizing<String>>> {
    if file.is_some() || env::var_os("TIXOLOGY_LEASE_TOKEN").is_some() {
        return read_token(file).map(Some);
    }
    let Some(path) = env::var_os("TIXOLOGY_TURN_BINDING") else {
        return Ok(None);
    };
    let data: Value = serde_json::from_slice(&read_input(Path::new(&path))?)?;
    if data["project"] != project || data["ticket"] != id {
        return Ok(None);
    }
    let claim = data["claim"].as_str().ok_or("invalid turn binding")?;
    keystore::load_lease(origin, project, claim).map_err(|(_, e)| e)
}

#[derive(Subcommand)]
pub(crate) enum SecretAdmin {
    /// Designate a manager using policy JSON (file or -)
    Designate { file: PathBuf },
    /// Withdraw a manager designation using JSON (file or -)
    Withdraw { file: PathBuf },
    /// Block inheritance of a reference at a task or project scope
    Block {
        /// JSON file or - for stdin
        file: PathBuf,
    },
    /// Remove a reference's inheritance block at a task or project scope
    ///
    /// Use a Nostr signer with delegable secrets-manage authority on the scope.
    /// The nearest remaining designation or inheritance block still applies.
    #[command(
        after_long_help = r#"Use the task scope's root ticket ID as scope_path.
  {"scope_kind":"task","scope_path":"release","reference":"registry-read"}

Use an empty scope_path for the project scope. Save the object to a file and
run tix secrets unblock FILE, or pass - to read it from stdin."#
    )]
    Unblock {
        /// JSON file containing scope_kind, scope_path and reference, or - for stdin
        file: PathBuf,
    },
    /// Acquire a scoped checkout as the designated manager
    Checkout {
        /// JSON file containing scope_kind, scope_path, reference and optional ttl, or - for stdin
        file: PathBuf,
    },
    /// Renew a live checkout as the designated manager
    ///
    /// Supply the same scope and the current checkout_generation from the
    /// checkout receipt. The ttl can be 1 to 3600 seconds and defaults to 60 seconds.
    #[command(
        after_long_help = r#"For a project checkout, put this object in renew.json and substitute the current generation.
  {"scope_kind":"project","scope_path":"","reference":"registry-read","checkout_generation":"GENERATION","ttl":120}

Run tix secrets renew renew.json. Use a root ticket ID as scope_path for a task
scope. In deployment mode, use tix authority secrets renew for the root scope."#
    )]
    Renew {
        /// JSON file or - for stdin
        file: PathBuf,
    },
    /// Release a live checkout as the designated manager
    ///
    /// Supply the same scope and exact checkout_generation from its receipt.
    /// Releasing frees the checkout so an authorized manager can acquire another.
    #[command(
        after_long_help = r#"For a project checkout, put this object in release.json and substitute the current generation.
  {"scope_kind":"project","scope_path":"","reference":"registry-read","checkout_generation":"GENERATION"}

Run tix secrets release release.json. Use a root ticket ID as scope_path for a task
scope. In deployment mode, use tix authority secrets release for the root scope."#
    )]
    Release {
        /// JSON file or - for stdin
        file: PathBuf,
    },
}

impl SecretAdmin {
    pub(crate) fn request(self) -> Result<Request> {
        let (action, file) = match self {
            Self::Designate { file } => ("designate", file),
            Self::Withdraw { file } => ("withdraw", file),
            Self::Block { file } => ("block", file),
            Self::Unblock { file } => ("unblock", file),
            Self::Checkout { file } => ("checkout", file),
            Self::Renew { file } => ("renew", file),
            Self::Release { file } => ("release", file),
        };
        Ok(Request::new(
            Method::POST,
            format!("/secrets/{action}"),
            Some(read_json(&file)?),
        ))
    }
}

#[derive(Subcommand)]
pub(crate) enum SecretsCommand {
    #[command(flatten)]
    Runtime(secrets_runtime::SecretRuntimeCommand),
    #[command(flatten)]
    Admin(SecretAdmin),
    /// Read or replace the signed project authoring policy
    ///
    /// Use a Nostr signer with delegable secrets-manage authority at /task/.
    /// Read the policy first, then use its revision as expected_revision when
    /// replacing it. Each enabled default maps canonical task paths to logical
    /// names from references. Both the names and their purposes are public.
    #[command(after_long_help = r#"An initial policy can look like this.
  {"expected_revision":0,"enabled":true,"references":{"registry-read":"Pull the approved build image"},"defaults":{"/task/release/":["registry-read"]}}

Run tix secrets authoring-policy FILE to replace the policy. To preview the
defaults for a prospective task, use tix template task --path /task/release/pack/."#)]
    AuthoringPolicy {
        /// Replacement policy JSON file or - for standard input
        file: Option<PathBuf>,
    },
    /// Preview logical secret references for a proposed task document
    ///
    /// Use a signer authorized to write at the canonical path for a new task.
    /// For an existing task, supply its native ID in ticket and use a signer with
    /// read and write access. The signed preview returns policy_revision and
    /// calculated secret_references.
    AuthoringPreview {
        /// Preview JSON file with path or ticket and document, or - for standard input
        file: PathBuf,
    },
    /// Check required provider readiness on this host before dispatch
    ///
    /// Run from the provider host under the same OS account and state directory
    /// as the provider. Use a signer with task read access and secrets-manage
    /// authority for tasks with required references. Dispatch after either ready
    /// or not_required. Inspect checkout_unavailable or provider_not_ready when
    /// the check fails.
    #[command(
        after_long_help = "Check the intended worker and task revision.\n  tix secrets task-readiness TICKET_ID --worker WORKER_PUBLIC_KEY --expected-revision WORK_REVISION"
    )]
    TaskReadiness {
        /// Native task ID to check
        #[arg(value_name = "TICKET_ID")]
        ticket: String,
        /// Intended worker's Nostr public key for secret delivery
        #[arg(long)]
        worker: String,
        /// Refuse the check if the effective work revision changed
        #[arg(long)]
        expected_revision: Option<i64>,
    },
    /// Check this signed claim's pinned references and local supervised providers
    ///
    /// Sign as the current Nostr claim owner. Use the generation and pinned work
    /// revision from that claim. With required references, this check needs
    /// matching local state from the supervised provider. For a managed launch,
    /// run provider-side task-readiness before dispatch and let the private
    /// controller verify authorization at startup.
    ///
    /// The status is ready, not_required, or unavailable. An unavailable
    /// provider or invalid claim returns a nonzero exit status.
    #[command(
        after_long_help = "Check the exact live claim before starting protected work.\n  tix secrets claim-readiness TICKET_ID --generation LEASE_GENERATION --revision WORK_REVISION"
    )]
    ClaimReadiness {
        /// Native task ID from the claim
        #[arg(value_name = "TICKET_ID")]
        ticket: String,
        /// Exact generation from the current claim receipt
        #[arg(long, value_name = "LEASE_GENERATION")]
        generation: String,
        /// Positive pinned work revision from the current assignment
        #[arg(long, value_name = "WORK_REVISION")]
        revision: i64,
    },
    /// Discover permitted secret references for a claimed ticket
    Catalog {
        id: String,
        #[arg(long)]
        generation: String,
    },
}

impl SecretsCommand {
    pub(crate) fn request(self) -> Result<Request> {
        match self {
            Self::Runtime(_) | Self::TaskReadiness { .. } | Self::ClaimReadiness { .. } => {
                unreachable!("local custody command")
            }
            Self::Admin(admin) => admin.request(),
            Self::AuthoringPolicy { file } => {
                let (method, body) = match file {
                    Some(file) => (Method::PUT, Some(read_json(&file)?)),
                    None => (Method::GET, None),
                };
                Ok(Request::new(method, "/secrets/authoring-policy", body))
            }
            Self::AuthoringPreview { file } => Ok(Request::new(
                Method::POST,
                "/secrets/authoring-preview",
                Some(read_json(&file)?),
            )),
            Self::Catalog { id, generation } => {
                validate_id(&id)?;
                let query = url::form_urlencoded::Serializer::new(String::new())
                    .append_pair("lease_generation", &generation)
                    .finish();
                Ok(Request::new(
                    Method::GET,
                    format!("/tasks/{id}/secrets?{query}"),
                    None,
                ))
            }
        }
    }
}
