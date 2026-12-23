use clap::Subcommand;
use serde_json::json;
use ureq::http::Method;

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
    },
    /// Resolve an attachment with current source and destination access
    Resolve { node: String, link: String },
    /// Detach an artifact from the node
    Detach { node: String, link: String },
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
            } => {
                validate_id(&source_project)?;
                validate_id(&artifact)?;
                Request::new(
                    Method::PUT,
                    link(&node, &id)?,
                    Some(json!({"source_project":source_project,"artifact":artifact,"relation":relation})
                        .to_string().into_bytes()),
                )
            }
            Self::Resolve { node, link: id } => Request::new(Method::GET, link(&node, &id)?, None),
            Self::Detach { node, link: id } => {
                Request::new(Method::DELETE, link(&node, &id)?, None)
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
