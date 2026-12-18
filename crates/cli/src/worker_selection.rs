use super::*;
use tixology::execution_capabilities::{SELECTION_VERSION, WorkerSelection};

#[derive(clap::Args, Default)]
pub(super) struct Args {
    /// Supply a JSON map of public capability labels for optional worker selection
    #[arg(long, value_name = "JSON", value_parser = parse_capability_map::<WorkerCapabilities>)]
    worker_capabilities: Option<WorkerCapabilities>,
    /// Send only the local host.os and host.arch labels
    ///
    /// Omit the selection flags on older hosts that lack worker selection support.
    #[arg(long, conflicts_with = "worker_capabilities")]
    discover_worker_capabilities: bool,
    /// Ignore optional worker preferences for this invocation
    ///
    /// A trusted session attestation and live claim grants are still required
    /// for mandatory requirements. These checks apply to discovery and explicit
    /// capability labels as well.
    #[arg(long)]
    ignore_worker_requirements: bool,
    /// Require the current eligibility-policy revision to match this number
    #[arg(long)]
    eligibility_revision: Option<u64>,
}

impl Args {
    pub(super) fn options(&self) -> Option<WorkerSelection> {
        (self.discover_worker_capabilities
            || self.worker_capabilities.is_some()
            || self.ignore_worker_requirements
            || self.eligibility_revision.is_some())
        .then(|| WorkerSelection {
            version: SELECTION_VERSION,
            capabilities: if self.discover_worker_capabilities {
                WorkerCapabilities::default()
                    .with_local_platform()
                    .expect("two platform labels fit the public capability map")
            } else {
                self.worker_capabilities.clone().unwrap_or_default()
            },
            ignore_preferences: self.ignore_worker_requirements,
            policy_revision: self.eligibility_revision,
        })
    }

    pub(super) fn route(&self, mut route: String) -> Result<String> {
        if let Some(options) = self.options() {
            let encoded = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("worker_selection", &serde_json::to_string(&options)?)
                .finish();
            if encoded.len() > 48 * 1024 {
                return Err("worker selection query exceeds its limit".into());
            }
            route.push(if route.contains('?') { '&' } else { '?' });
            route.push_str(&encoded);
        }
        Ok(route)
    }

    pub(super) fn apply(&self, body: &mut Value) {
        if let Some(options) = self.options() {
            body["worker_selection"] = json!(options);
        }
    }

    pub(super) fn verify(
        &self,
        origin: &str,
        project: &str,
        credentials: &Credentials,
    ) -> std::result::Result<(), CliError> {
        if self.options().is_none() {
            return Ok(());
        }
        let request = Request::new(Method::GET, "/tasks/worker-selection", None);
        let url = request.url(origin, project).map_err(input_error)?;
        let mut proof = response(request, url, credentials)
            .map_err(|_| failure("could not verify worker selection support on this host"))?;
        let bytes = proof.body_mut().read_to_vec().map_err(failure)?;
        let advertised: Value = serde_json::from_slice(&bytes)
            .map_err(|_| failure("invalid worker selection protocol response"))?;
        if advertised["version"].as_u64() != Some(u64::from(SELECTION_VERSION)) {
            return Err(failure(
                "the host does not advertise worker selection version 1",
            ));
        }
        Ok(())
    }
}

pub(super) fn claim_request(route: impl Into<String>, body: Value) -> Result<Request> {
    let bytes = serde_json::to_vec(&body)?;
    if bytes.len() > MAX_BODY {
        return Err("claim request body exceeds 64 KiB".into());
    }
    Ok(Request::new(Method::POST, route, Some(bytes)))
}

#[cfg(test)]
mod tests;

#[derive(clap::Subcommand)]
pub(super) enum Session {
    /// Attest a fresh claim session as an independent Nostr project administrator
    ///
    /// Check the current mandatory revision with tix eligibility-policy.
    /// Both the worker and session need separate claim grants on this branch.
    /// Registration creates no grants. Sign claims with the session key.
    RegisterSession {
        /// Unused Nostr session public key
        #[arg(value_parser=public_key)]
        session: String,
        /// Independent worker's Nostr public key
        #[arg(long,value_parser=public_key)]
        worker: String,
        /// Canonical /task/ hierarchy path
        #[arg(long)]
        branch: String,
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..))]
        policy_revision: u64,
        /// Reviewed public worker labels matching the project vocabulary
        #[arg(long,value_name="JSON",value_parser=parse_capability_map::<WorkerCapabilities>)]
        capabilities: WorkerCapabilities,
        /// Lifetime in seconds from 1 through 3600
        #[arg(long,value_parser=clap::value_parser!(u64).range(1..=3600))]
        ttl_seconds: u64,
    },
    /// Revoke a session attestation as a Nostr project administrator. Revoke grants separately.
    RevokeSession {
        /// Registered session public key
        #[arg(value_parser=public_key)]
        session: String,
    },
}

fn public_key(value: &str) -> std::result::Result<String, String> {
    if value.len() != 64 || !value.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')) {
        return Err("expected a 64-character lowercase hexadecimal Nostr public key".into());
    }
    Ok(value.into())
}

impl Session {
    pub(super) fn request(self, credentials: &Credentials) -> Result<Request> {
        let issuer = credentials
            .public_key()
            .map_err(|_| "session attestation requires a Nostr project administrator")?;
        match self {
            Self::RegisterSession {
                session,
                worker,
                branch,
                policy_revision,
                capabilities,
                ttl_seconds,
            } => {
                if session == worker || worker == issuer || session == issuer {
                    return Err("session, worker and administrator require three distinct Nostr public keys".into());
                }
                if !branch.starts_with("/task/") || validate_path(&branch).is_err() {
                    return Err("--branch requires a canonical /task/ path".into());
                }
                let body = serde_json::to_vec(
                    &json!({"worker":worker,"branch":branch,"policy_revision":policy_revision,"capabilities":capabilities,"ttl_seconds":ttl_seconds}),
                )?;
                if body.len() > MAX_BODY {
                    return Err("session attestation exceeds 64 KiB".into());
                }
                Ok(Request::new(
                    Method::PUT,
                    format!("/eligibility-policy/sessions/{session}"),
                    Some(body),
                ))
            }
            Self::RevokeSession { session } => Ok(Request::new(
                Method::POST,
                format!("/eligibility-policy/sessions/{session}/revoke"),
                None,
            )),
        }
    }
}
