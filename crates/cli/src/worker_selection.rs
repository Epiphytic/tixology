use super::*;
use tixology::execution_capabilities::{SELECTION_VERSION, WorkerSelection};

#[derive(clap::Args, Default)]
pub(super) struct Args {
    /// Supply public worker capability labels for this invocation
    #[arg(long, value_name = "JSON", value_parser = parse_capability_map::<WorkerCapabilities>)]
    worker_capabilities: Option<WorkerCapabilities>,
    /// Ignore advisory task requirements for this invocation
    #[arg(long)]
    ignore_worker_requirements: bool,
    /// Require this revision of the project eligibility vocabulary
    #[arg(long)]
    eligibility_revision: Option<u64>,
}

impl Args {
    pub(super) fn options(&self) -> Option<WorkerSelection> {
        (self.worker_capabilities.is_some()
            || self.ignore_worker_requirements
            || self.eligibility_revision.is_some())
        .then(|| WorkerSelection {
            version: SELECTION_VERSION,
            capabilities: self.worker_capabilities.clone().unwrap_or_default(),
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
