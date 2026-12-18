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
    #[command(
        after_help = "Examples:\n  tix comments ID --latest 5 | jq '.updates[]'\n  tix comments ID --latest --turns-only\n  Use the returned .cursor with --after to read subsequent updates. The cursor includes ordinary comments even when only turn updates are shown."
    )]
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
    Designate {
        file: PathBuf,
    },
    /// Withdraw a manager designation using JSON (file or -)
    Withdraw {
        file: PathBuf,
    },
    /// Block or unblock an inherited reference using JSON (file or -)
    Block {
        file: PathBuf,
    },
    Unblock {
        file: PathBuf,
    },
    /// Acquire, renew or release one scoped checkout using JSON (file or -)
    Checkout {
        file: PathBuf,
    },
    Renew {
        file: PathBuf,
    },
    Release {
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
    AuthoringPolicy {
        /// Replacement policy JSON file or - for standard input
        file: Option<PathBuf>,
    },
    /// Preview logical secret references for a proposed task document
    AuthoringPreview {
        /// Preview JSON file with path or ticket and document, or - for standard input
        file: PathBuf,
    },
    /// Check required provider readiness on this host before dispatch
    TaskReadiness {
        ticket: String,
        /// Principal for the intended worker (a Nostr public key for secret delivery)
        #[arg(long)]
        worker: String,
        /// Refuse the check if the effective work revision changed
        #[arg(long)]
        expected_revision: Option<i64>,
    },
    /// Check this signed claim’s pinned references and local supervised providers
    ClaimReadiness {
        ticket: String,
        #[arg(long)]
        generation: String,
        #[arg(long)]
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
