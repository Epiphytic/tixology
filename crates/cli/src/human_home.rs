use std::{io::Read, path::PathBuf};

use crate::http::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tixology_cli::human_workspace::{Binding, Branch, Error, Workspace};

use crate::{CliError, Credentials, Request, failure, input_error};

const HOME: &str = "/v1/deployment/home";

#[derive(clap::Args, Debug)]
pub(crate) struct Args {
    /// Existing private directory for this device's workspace mount manifests
    #[arg(long)]
    mount_directory: Option<PathBuf>,
    #[command(subcommand)]
    action: Option<Action>,
}

#[derive(clap::Subcommand, Debug)]
enum Action {
    /// Record a verified human owner using the deployment cold authority
    Enroll { owner: String },
    /// Allow one of your already enrolled devices to open this home
    AllowDevice { device: String },
    /// Record a reference under a local workspace branch
    Attach {
        #[arg(value_enum)]
        branch: Branch,
        alias: String,
        remote_origin: String,
        remote_project: String,
        scope: String,
        grant: String,
    },
    /// Remove a reference from the local workspace
    Detach {
        #[arg(value_enum)]
        branch: Branch,
        alias: String,
    },
}

#[derive(Deserialize)]
struct Home {
    owner: String,
    project: String,
}

impl Args {
    pub(crate) fn run(&self, origin: Option<&str>, profile: Option<&str>) -> Result<(), CliError> {
        let (origin, _) = crate::canonical_origin(
            origin.ok_or_else(|| input_error("home requires explicit --origin"))?,
        )
        .map_err(input_error)?;
        let credentials = Credentials::from_env(profile)?;
        if !credentials.is_nostr() {
            return Err(input_error("home requires Nostr credentials"));
        }
        let principal = credentials.public_key().map_err(input_error)?;
        let result = match &self.action {
            Some(Action::Enroll { owner }) => {
                crate::nostr_public_key(owner).map_err(input_error)?;
                exchange(
                    &credentials,
                    &origin,
                    Method::POST,
                    &format!("{HOME}/enroll"),
                    Some(json!({"owner":owner})),
                )?
            }
            Some(Action::AllowDevice { device }) => {
                crate::nostr_public_key(device).map_err(input_error)?;
                exchange(
                    &credentials,
                    &origin,
                    Method::POST,
                    &format!("{HOME}/devices/{device}"),
                    None,
                )?
            }
            action => {
                let home: Home = serde_json::from_value(exchange(
                    &credentials,
                    &origin,
                    Method::POST,
                    HOME,
                    None,
                )?)
                .map_err(|_| failure("invalid home response"))?;
                crate::nostr_public_key(&home.owner).map_err(input_error)?;
                let id = home.project.strip_prefix("home-").filter(|id| {
                    id.len() == 32
                        && id
                            .bytes()
                            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                });
                if id.is_none() {
                    return Err(failure("invalid home project"));
                }
                exchange(
                    &credentials,
                    &origin,
                    Method::POST,
                    &format!("/projects/{}/bootstrap", home.project),
                    None,
                )?;
                let mounts = self.mounts(&home, &principal, &credentials, action.as_ref())?;
                json!({"origin":origin, "project":home.project, "owner":home.owner,
                       "public_key":principal, "scope":"/task/", "mounts":mounts})
            }
        };
        println!("{result}");
        Ok(())
    }

    #[cfg(unix)]
    fn mounts(
        &self,
        home: &Home,
        principal: &str,
        credentials: &Credentials,
        action: Option<&Action>,
    ) -> Result<Vec<Value>, CliError> {
        let Some(directory) = &self.mount_directory else {
            return if action.is_none() {
                Ok(Vec::new())
            } else {
                Err(input_error("workspace mounts require --mount-directory"))
            };
        };
        let path = directory
            .canonicalize()
            .map_err(failure)?
            .join(format!("{}-{principal}.json", home.project));
        let mut workspace = match Workspace::reopen(&path) {
            Ok(workspace) => workspace,
            Err(Error::NotFound) => Workspace::default(),
            Err(_) => return Err(failure("private workspace mounts unavailable")),
        };
        match action {
            Some(Action::Attach {
                branch,
                alias,
                remote_origin,
                remote_project,
                scope,
                grant,
            }) => {
                let binding = Binding::new(remote_origin, remote_project, scope, principal, grant)
                    .map_err(|_| input_error("invalid workspace mount"))?;
                if !authorized(credentials, &binding) {
                    return Err(failure("workspace mount unavailable"));
                }
                workspace
                    .attach(*branch, alias, binding)
                    .map_err(|_| failure("workspace mount alias unavailable"))?;
            }
            Some(Action::Detach { branch, alias }) => {
                workspace
                    .detach(principal, *branch, alias)
                    .map_err(|_| failure("workspace mount alias unavailable"))?
            }
            None => {}
            _ => unreachable!(),
        }
        if action.is_some() {
            workspace
                .checkpoint(&path)
                .map_err(|_| failure("workspace mounts changed or are unavailable"))?;
        }
        // A mount is a flat reference. Its target never supplies another manifest.
        Ok(workspace
            .aliases(principal)
            .filter(|(_, _, binding)| authorized(credentials, binding))
            .map(|(branch, alias, binding)| json!({"branch":branch, "alias":alias, "binding":binding}))
            .collect())
    }

    #[cfg(not(unix))]
    fn mounts(
        &self,
        _home: &Home,
        _principal: &str,
        _credentials: &Credentials,
        action: Option<&Action>,
    ) -> Result<Vec<Value>, CliError> {
        if self.mount_directory.is_some() || action.is_some() {
            return Err(input_error("private workspace mounts require Unix"));
        }
        Ok(Vec::new())
    }
}

#[cfg(unix)]
fn authorized(credentials: &Credentials, binding: &Binding) -> bool {
    if tixology::validate_path(binding.subtree()).is_err() {
        return false;
    }
    let path = format!(
        "/projects/{}/workspace/mount/{}?scope={}",
        binding.project(),
        binding.grant(),
        binding.subtree()
    );
    exchange(credentials, binding.origin(), Method::GET, &path, None)
        .is_ok_and(|reply| reply["grant"] == binding.grant() && reply["scope"] == binding.subtree())
}

fn exchange(
    credentials: &Credentials,
    origin: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> Result<Value, CliError> {
    let (_, origin) = crate::canonical_origin(origin).map_err(input_error)?;
    let url = origin.join(path).map_err(input_error)?;
    let request = Request::new(
        method,
        path,
        body.map(|value| value.to_string().into_bytes()),
    );
    let mut response = crate::http_exchange(&request, &url, credentials, None, false)
        .map_err(|_| failure("workspace request unavailable"))?;
    if !response.status().is_success() {
        return Err(failure(format!(
            "workspace request returned HTTP {}",
            response.status().as_u16()
        )));
    }
    const MAX_REPLY: usize = 64 * 1024;
    let mut bytes = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take((MAX_REPLY + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() > MAX_REPLY {
        return Err(failure("workspace response is too large"));
    }
    serde_json::from_slice(&bytes).map_err(failure)
}
