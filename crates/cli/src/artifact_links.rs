use std::io::{self, Read};

use clap::{Args, Subcommand};
use serde::Serialize;
use serde_json::json;
use ureq::http::Method;
use zeroize::Zeroizing;

use crate::{Request, Result, validate_id};

#[path = "artifact_links/transfer.rs"]
pub(crate) mod transfer;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Attach a project artifact to a conversation using a delegation
    ChatAttach {
        grant: String,
        id: String,
        artifact: String,
    },
    /// List the conversation references visible through a delegation
    ChatList { grant: String },
    /// Detach a conversation reference created by this delegation
    ChatDetach { grant: String, id: String },
    /// Stream a file into a reusable archive object, resuming its exact upload
    Upload(transfer::Upload),
    /// Verify and save archived bytes to a new local file
    Download {
        id: String,
        output: std::path::PathBuf,
    },
    /// Abort an unfinished upload without modifying finalized artifacts
    AbortUpload { id: String },
    /// List authorized links on an exact ticket or ontology revision
    ListLinks {
        #[arg(
            long,
            required_unless_present = "destination",
            conflicts_with = "destination"
        )]
        node: Option<String>,
        #[arg(long, requires_all = ["graph_source","graph_version"])]
        destination: Option<String>,
        #[arg(long, requires = "destination")]
        graph_source: Option<String>,
        #[arg(long, requires = "destination")]
        graph_version: Option<i64>,
        #[arg(long)]
        after: Option<String>,
    },
    /// Reconcile an exact previously prepared ticket or ontology link
    Reconcile {
        link: String,
        source_project: String,
        artifact: String,
        #[arg(
            long,
            required_unless_present = "destination",
            conflicts_with = "destination"
        )]
        node: Option<String>,
        #[arg(long, requires_all = ["graph_source","graph_version"])]
        destination: Option<String>,
        #[arg(long, requires = "destination")]
        graph_source: Option<String>,
        #[arg(long, requires = "destination")]
        graph_version: Option<i64>,
        #[arg(long, default_value = "references", value_parser = ["references", "cites", "tracked-as", "related-to"])]
        relation: String,
        #[command(flatten)]
        claim: Claim,
    },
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

fn chat_id(value: &str) -> Result<()> {
    if value.len() != 32
        || !value
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("expected a 32-character lowercase hexadecimal identifier".into());
    }
    Ok(())
}

fn chat_request(grant: &str, operation: &str, body: serde_json::Value) -> Result<Request> {
    chat_id(grant)?;
    Ok(Request::new(
        Method::POST,
        format!("/conversation-attachments/{grant}/{operation}"),
        Some(serde_json::to_vec(&body)?),
    ))
}

impl Command {
    pub(crate) fn is_delegated_chat(&self) -> bool {
        matches!(
            self,
            Self::ChatAttach { .. } | Self::ChatList { .. } | Self::ChatDetach { .. }
        )
    }

    pub(crate) fn request(self) -> Result<Request> {
        Ok(match self {
            Self::ChatAttach {
                grant,
                id,
                artifact,
            } => {
                validate_id(&id)?;
                chat_id(&artifact)?;
                chat_request(&grant, "attach", json!({"id":id,"artifact":artifact}))?
            }
            Self::ChatList { grant } => chat_request(&grant, "list", json!({}))?,
            Self::ChatDetach { grant, id } => {
                validate_id(&id)?;
                chat_request(&grant, "detach", json!({"id":id}))?
            }
            Self::Upload(_) | Self::Download { .. } => {
                unreachable!("artifact transfer handled by the client")
            }
            Self::AbortUpload { id } => {
                Request::new(Method::DELETE, transfer::upload_route(&id)?, None)
            }
            Self::ListLinks {
                node,
                destination,
                graph_source,
                graph_version,
                after,
            } => {
                let (mut path, mut params) = if let Some(node) = node {
                    validate_id(&node)?;
                    (
                        format!("/nodes/{node}/artifact-links"),
                        url::form_urlencoded::Serializer::new(String::new()),
                    )
                } else {
                    let destination =
                        destination.ok_or("an exact ontology destination is required")?;
                    tixology::validate_path(&destination)?;
                    let mut params = url::form_urlencoded::Serializer::new(String::new());
                    params.append_pair("destination", &destination);
                    params.append_pair(
                        "graph_source",
                        graph_source.as_deref().ok_or("graph source is required")?,
                    );
                    params.append_pair(
                        "graph_version",
                        &graph_version
                            .ok_or("graph version is required")?
                            .to_string(),
                    );
                    ("/ontology-artifact-links".into(), params)
                };
                if let Some(after) = after {
                    params.append_pair("after", &after);
                }
                let query = params.finish();
                if !query.is_empty() {
                    path.push('?');
                    path.push_str(&query);
                }
                Request::new(Method::GET, path, None)
            }
            Self::Reconcile {
                link: id,
                source_project,
                artifact,
                node,
                destination,
                graph_source,
                graph_version,
                relation,
                claim,
            } => {
                validate_id(&source_project)?;
                validate_id(&artifact)?;
                let token = claim.token()?;
                let intent = AttachBody {
                    source_project,
                    artifact,
                    relation,
                    claim: claim.body(&token),
                };
                let (route, body) = if let Some(node) = node {
                    (link(&node, &id)?, serde_json::to_vec(&intent)?)
                } else {
                    let destination = destination.ok_or("ontology destination required")?;
                    tixology::validate_path(&destination)?;
                    (
                        graph_link(&id)?,
                        serde_json::to_vec(&json!({"artifact_link":intent,
                        "graph":{"destination":destination,"graph_source":graph_source,
                            "graph_version":graph_version}}))?,
                    )
                };
                Request::new(Method::POST, format!("{route}/reconcile"), Some(body))
            }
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

#[cfg(test)]
mod transfer_contract {
    use super::*;
    use clap::Parser;

    #[test]
    fn chat_commands_use_only_the_exact_delegated_project_routes() {
        let grant = "0".repeat(32);
        let parsed = crate::Options::try_parse_from([
            "tix",
            "artifact",
            "chat-attach",
            &grant,
            "note",
            "11111111111111111111111111111111",
        ])
        .unwrap();
        let crate::Command::Artifact(command) = parsed.command else {
            panic!("expected artifact command")
        };
        let request = command.request().unwrap();
        assert_eq!(request.method, Method::POST);
        assert_eq!(
            request.route,
            format!("/conversation-attachments/{grant}/attach")
        );
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(request.body.as_deref().unwrap()).unwrap(),
            json!({"id":"note","artifact":"11111111111111111111111111111111"})
        );
    }

    #[test]
    fn parses_resumable_upload_and_verified_download() {
        for arguments in [
            &[
                "tix",
                "artifact",
                "upload",
                "0123456789abcdef0123456789abcdef",
                "payload.txt",
                "--media-type",
                "text/plain",
                "--provenance",
                "fixture",
                "--retention-policy",
                "fixture",
            ][..],
            &[
                "tix",
                "artifact",
                "download",
                "0123456789abcdef0123456789abcdef",
                "output.txt",
            ][..],
            &["tix", "artifact", "list-links", "--node", "task"][..],
        ] {
            assert!(
                crate::Options::try_parse_from(arguments).is_ok(),
                "{arguments:?}"
            );
        }
    }
    #[test]
    fn graph_arguments_are_rejected_for_ticket_targets() {
        for (command, positionals) in [
            ("list-links", &[][..]),
            ("reconcile", &["link", "source", "artifact"][..]),
        ] {
            for (option, value) in [
                ("--graph-source", "specification"),
                ("--graph-version", "1"),
            ] {
                let args = ["tix", "artifact", command]
                    .into_iter()
                    .chain(positionals.iter().copied())
                    .chain(["--node", "task", option, value]);
                assert!(crate::Options::try_parse_from(args).is_err());
            }
        }
    }
}
