use super::*;
use std::path::PathBuf;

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
    /// Read one page of comments and turn updates after a sequence
    Comments {
        id: String,
        #[arg(long, default_value_t = 0)]
        after: u64,
    },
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
            Self::Comments { after, .. } => {
                Request::new(Method::GET, format!("{task}/turns?after={after}"), None)
            }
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
            Self::Runtime(_) => unreachable!("local custody command"),
            Self::Admin(admin) => admin.request(),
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
