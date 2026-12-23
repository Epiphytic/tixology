use std::io::{self, Read};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::json;
use ureq::http::Method;
use zeroize::Zeroizing;

use crate::{Request, Result, validate_id};

#[derive(Subcommand)]
pub(crate) enum Command {
    /// List artifacts in the selected project
    List {
        #[arg(long)]
        after: Option<String>,
    },
    /// Register an external HTTPS artifact in the selected project
    Create {
        id: String,
        url: String,
        provenance: String,
    },
    /// Inspect an artifact in the selected project
    Inspect { id: String },
    /// Attach an artifact to a node in the selected project
    Attach {
        node: String,
        link: String,
        source_project: String,
        artifact: String,
        #[arg(long, default_value = "references", value_parser = ["references", "cites", "tracked-as", "related-to"])]
        relation: String,
        #[command(flatten)]
        claim: Claim,
    },
    /// Resolve an attachment with current source and destination access
    Resolve { node: String, link: String },
    /// Detach an artifact from the node
    Detach {
        node: String,
        link: String,
        #[command(flatten)]
        claim: Claim,
    },
    /// Attach an artifact to an exact ontology graph revision
    AttachGraph {
        link: String,
        source_project: String,
        artifact: String,
        destination: String,
        graph_source: String,
        graph_version: i64,
        #[arg(long, default_value = "references", value_parser = ["references", "cites", "tracked-as", "related-to"])]
        relation: String,
    },
    /// Resolve an artifact link on an ontology revision
    ResolveGraph { link: String },
    /// Detach an artifact link from an ontology revision
    DetachGraph { link: String },
    /// Find accessible destination links for an artifact in the selected project
    Reverse {
        id: String,
        destination: String,
        #[arg(long)]
        after: Option<String>,
    },
}

#[derive(Args)]
pub(crate) struct Claim {
    /// Current work revision of a claimed ticket
    #[arg(long, requires = "lease_stdin", value_parser = clap::value_parser!(i64).range(1..))]
    revision: Option<i64>,
    /// Read the current lease token from stdin
    #[arg(long, requires = "revision")]
    lease_stdin: bool,
}

#[derive(Serialize)]
struct ClaimBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    revision: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lease_token: Option<&'a str>,
}

#[derive(Serialize)]
struct AttachBody<'a> {
    source_project: String,
    artifact: String,
    relation: String,
    #[serde(flatten)]
    claim: ClaimBody<'a>,
}

impl Claim {
    fn token(&self) -> Result<Option<Zeroizing<String>>> {
        if !self.lease_stdin {
            return Ok(None);
        }
        let mut token = Zeroizing::new(String::new());
        io::stdin().lock().take(513).read_to_string(&mut token)?;
        let length = token.trim_end_matches(['\r', '\n']).len();
        if length == 0 || length > 512 || token[..length].chars().any(char::is_whitespace) {
            return Err("expected a nonempty lease token from stdin".into());
        }
        token.truncate(length);
        Ok(Some(token))
    }

    fn body<'a>(&self, token: &'a Option<Zeroizing<String>>) -> ClaimBody<'a> {
        ClaimBody {
            revision: self.revision,
            lease_token: token.as_ref().map(|token| token.as_str()),
        }
    }
}

fn artifact(id: &str) -> Result<String> {
    validate_id(id)?;
    Ok(format!("/artifacts/{id}"))
}

fn link(node: &str, link: &str) -> Result<String> {
    validate_id(node)?;
    validate_id(link)?;
    Ok(format!("/nodes/{node}/artifact-links/{link}"))
}

fn graph_link(id: &str) -> Result<String> {
    validate_id(id)?;
    Ok(format!("/ontology-artifact-links/{id}"))
}

impl Command {
    pub(crate) fn request(self) -> Result<Request> {
        Ok(match self {
            Self::List { after } => {
                let route = match after {
                    Some(after) => {
                        validate_id(&after)?;
                        format!("/artifacts?after={after}")
                    }
                    None => "/artifacts".into(),
                };
                Request::new(Method::GET, route, None)
            }
            Self::Create {
                id,
                url,
                provenance,
            } => Request::new(
                Method::PUT,
                artifact(&id)?,
                Some(
                    json!({"url": url, "provenance": provenance})
                        .to_string()
                        .into_bytes(),
                ),
            ),
            Self::Inspect { id } => Request::new(Method::GET, artifact(&id)?, None),
            Self::Attach {
                node,
                link: id,
                source_project,
                artifact,
                relation,
                claim,
            } => {
                validate_id(&source_project)?;
                validate_id(&artifact)?;
                let route = link(&node, &id)?;
                let token = claim.token()?;
                let body = AttachBody {
                    source_project,
                    artifact,
                    relation,
                    claim: claim.body(&token),
                };
                Request::new(Method::PUT, route, Some(serde_json::to_vec(&body)?))
            }
            Self::Resolve { node, link: id } => Request::new(Method::GET, link(&node, &id)?, None),
            Self::Detach {
                node,
                link: id,
                claim,
            } => {
                let route = link(&node, &id)?;
                let token = claim.token()?;
                let body = token
                    .as_ref()
                    .map(|_| serde_json::to_vec(&claim.body(&token)))
                    .transpose()?;
                Request::new(Method::DELETE, route, body)
            }
            Self::AttachGraph {
                link,
                source_project,
                artifact,
                destination,
                graph_source,
                graph_version,
                relation,
            } => {
                validate_id(&source_project)?;
                validate_id(&artifact)?;
                tixology::validate_path(&destination)?;
                Request::new(Method::PUT, graph_link(&link)?, Some(json!({
                    "artifact_link": {"source_project":source_project,"artifact":artifact,"relation":relation},
                    "graph": {"destination":destination,"graph_source":graph_source,"graph_version":graph_version},
                }).to_string().into_bytes()))
            }
            Self::ResolveGraph { link } => Request::new(Method::GET, graph_link(&link)?, None),
            Self::DetachGraph { link } => Request::new(Method::DELETE, graph_link(&link)?, None),
            Self::Reverse {
                id,
                destination,
                after,
            } => {
                validate_id(&destination)?;
                let mut route = format!("{}/reverse-links/{destination}", artifact(&id)?);
                if let Some(after) = after {
                    if after.is_empty()
                        || after.len() > 512
                        || !after
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
                    {
                        return Err("invalid reverse links cursor".into());
                    }
                    route.push_str(&format!("?after={after}"));
                }
                Request::new(Method::GET, route, None)
            }
        })
    }
}
