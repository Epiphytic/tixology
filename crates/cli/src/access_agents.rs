use clap::{Subcommand, ValueEnum};
use serde_json::json;
use ureq::http::Method;

use crate::{CliError, Credentials, Options, Request, input_error};

const ROUTE: &str = "/v1/deployment/agents";

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Action {
    Discover,
    Converse,
    Configure,
    Administer,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
pub(crate) enum Role {
    Viewer,
    Contributor,
    Maintainer,
    ProjectAdministrator,
}

fn value<T: ValueEnum>(arg: &T) -> String {
    arg.to_possible_value()
        .expect("all values are available")
        .get_name()
        .to_owned()
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    List {
        #[arg(long)]
        in_project: Option<String>,
    },
    Inspect {
        agent: String,
        #[arg(long)]
        in_project: Option<String>,
        #[arg(long)]
        grants: bool,
    },
    Register {
        agent: String,
        name: String,
    },
    Configure {
        agent: String,
        name: String,
        #[arg(long)]
        in_project: Option<String>,
    },
    Grant {
        agent: String,
        id: String,
        #[arg(
            long,
            conflicts_with = "recipient_project",
            required_unless_present = "recipient_project"
        )]
        principal: Option<String>,
        #[arg(long, requires = "minimum_role")]
        recipient_project: Option<String>,
        #[arg(long, requires = "recipient_project")]
        minimum_role: Option<Role>,
        #[arg(long = "action", required = true)]
        actions: Vec<Action>,
        #[arg(long)]
        expires_at: Option<i64>,
    },
    Revoke {
        agent: String,
        id: String,
        #[arg(long)]
        in_project: Option<String>,
    },
}

impl Command {
    pub(super) fn run(&self, options: &Options) -> Result<(), CliError> {
        if crate::session::active() || options.identity_file.is_some() {
            return Err(input_error(
                "select a local Nostr profile outside a signing session",
            ));
        }
        let origin = crate::authority_status_origin(options)?;
        let (_, url) = crate::canonical_origin(&origin).map_err(input_error)?;
        let signer = Credentials::from_env(options.profile.as_deref())?;
        if !signer.is_nostr() {
            return Err(input_error(
                "agent directory access requires a Nostr signer",
            ));
        }
        let agent_route = |agent: &str| {
            crate::validate_id(agent).map_err(input_error)?;
            Ok(format!("{ROUTE}/{agent}"))
        };
        let project_route = |mut route: String, project: &Option<String>| {
            if let Some(project) = project {
                crate::validate_id(project).map_err(input_error)?;
                route.push_str(&format!("/projects/{project}"));
            }
            Ok(route)
        };
        let request = match self {
            Self::List { in_project } => {
                let mut route = project_route(ROUTE.into(), in_project)?;
                if in_project.is_some() {
                    route.push_str("/directory");
                }
                Request::new(Method::GET, route, None)
            }
            Self::Inspect {
                agent,
                in_project,
                grants,
            } => {
                let mut route = project_route(agent_route(agent)?, in_project)?;
                if *grants {
                    route.push_str("/grants");
                }
                Request::new(Method::GET, route, None)
            }
            Self::Register { agent, name } => {
                Request::post(ROUTE, json!({"id": agent, "name": name}))
            }
            Self::Configure {
                agent,
                name,
                in_project,
            } => Request::post(
                format!(
                    "{}/configure",
                    project_route(agent_route(agent)?, in_project)?
                ),
                json!({"name": name}),
            ),
            Self::Grant {
                agent,
                id,
                principal,
                recipient_project,
                minimum_role,
                actions,
                expires_at,
            } => {
                if let Some(principal) = principal {
                    crate::nostr_public_key(principal).map_err(input_error)?;
                }
                Request::post(
                    format!("{}/grants", agent_route(agent)?),
                    json!({
                        "id": id, "principal": principal, "project": recipient_project,
                        "minimum_role": minimum_role.as_ref().map(value),
                        "actions": actions.iter().map(value).collect::<Vec<_>>(), "expires_at": expires_at,
                    }),
                )
            }
            Self::Revoke {
                agent,
                id,
                in_project,
            } => {
                crate::validate_id(id).map_err(input_error)?;
                Request::post(
                    format!(
                        "{}/grants/{id}/revoke",
                        project_route(agent_route(agent)?, in_project)?
                    ),
                    json!({}),
                )
            }
        };
        let url = url.join(&request.route).map_err(input_error)?;
        crate::send(request, url, &signer)
    }
}
