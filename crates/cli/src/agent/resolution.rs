use super::*;
use sha2::{Digest, Sha256};

#[derive(Args)]
#[command(
    after_long_help = "Read the current version with: tix read TIX | jq '.version'\nRead the latest event with: tix resolution TIX | jq -r '.history[0].event_id // empty'\nFor an active lease, pass its exact --revision and token. A matching turn binding can supply the token. Fixed requires an existing completion or a current lease. Reopened requires the latest unsuccessful resolution."
)]
pub(crate) struct ResolveArgs {
    /// Native ticket ID
    id: String,
    /// The operational outcome
    #[arg(value_parser = ["fixed", "duplicate", "obsolete", "rejected", "superseded", "reopened"])]
    outcome: String,
    /// Current node version from tix read TIX
    #[arg(long)]
    expected_version: i64,
    /// Latest event ID from tix resolution TIX, when history exists
    #[arg(long)]
    expected_resolution: Option<String>,
    /// Replacement ticket for a duplicate or superseded result
    #[arg(long)]
    target: Option<String>,
    /// Reason for the outcome
    #[arg(long)]
    reason: String,
    /// Evidence reference. Repeat to include several references
    #[arg(long, required = true)]
    evidence: Vec<String>,
    /// Exact work revision when resolving an active lease
    #[arg(long)]
    revision: Option<i64>,
    /// File with the active lease token, or - for standard input
    #[arg(long, requires = "revision")]
    token_file: Option<PathBuf>,
}

impl ResolveArgs {
    pub(crate) fn validate(&self) -> Output<()> {
        validate_id(&self.id).map_err(input_error)?;
        const MAX_VERSION: i64 = 9_007_199_254_740_991;
        if !(1..=MAX_VERSION).contains(&self.expected_version)
            || self
                .revision
                .is_some_and(|revision| !(1..=MAX_VERSION).contains(&revision))
        {
            return Err(input_error(
                "resolution versions must be positive safe integers",
            ));
        }
        match (self.outcome.as_str(), self.target.as_deref()) {
            ("duplicate" | "superseded", Some(target)) if target != self.id => {
                validate_id(target).map_err(input_error)?;
            }
            ("duplicate" | "superseded", _) => {
                return Err(input_error(
                    "duplicate and superseded outcomes require a distinct --target",
                ));
            }
            (_, Some(_)) => return Err(input_error("this outcome does not take --target")),
            _ => {}
        }
        if let Some(event) = &self.expected_resolution {
            validate_id(event).map_err(input_error)?;
        } else if self.outcome == "reopened" {
            return Err(input_error("reopened requires --expected-resolution"));
        }
        if self.outcome == "reopened" && self.revision.is_some() {
            return Err(input_error("reopened does not take a revision or lease"));
        }
        if self.reason.trim().is_empty()
            || self.reason.len() > 4096
            || self.evidence.len() > 16
            || self
                .evidence
                .iter()
                .any(|value| value.trim().is_empty() || value.len() > 2048)
        {
            return Err(input_error(
                "resolution reason or evidence is empty or exceeds its limit",
            ));
        }
        Ok(())
    }

    fn token(&self, client: &Client<'_>) -> Output<Option<Zeroizing<String>>> {
        if self.revision.is_none() {
            return Ok(None);
        }
        if self.token_file.is_some() || env::var_os("TIXOLOGY_LEASE_TOKEN").is_some() {
            return read_token(self.token_file.as_deref())
                .map(Some)
                .map_err(input_error);
        }
        let missing = || {
            input_error(
                "--revision requires the current lease token. Pass --token-file or use the matching signing session and turn binding",
            )
        };
        let binding = current::load_binding()?.ok_or_else(missing)?;
        let principal = client
            .credentials
            .working_principal(client.project)
            .map_err(input_error)?;
        validate_execution_binding(&binding, client.origin, client.project, &principal)?;
        if binding["ticket"] != self.id {
            return Err(input_error(
                "turn binding does not match the resolution ticket",
            ));
        }
        keystore::load_lease(client.origin, client.project, field(&binding, "claim")?)?
            .map(Some)
            .ok_or_else(missing)
    }
}

pub(super) fn resolve(client: &Client<'_>, args: ResolveArgs) -> Output<()> {
    args.validate()?;
    let token = args.token(client)?;
    let request = Request::post(
        format!("/tasks/{}/resolve", args.id),
        json!({
            "outcome":args.outcome,"target":args.target,"expected_version":args.expected_version,
            "expected_resolution":args.expected_resolution,"reason":args.reason,
            "evidence":args.evidence,"revision":args.revision,
            "token":token.as_deref().map(|token| token.trim())
        }),
    );
    let reply = client.query(request)?;
    if reply["task_id"] != args.id || reply["history"][0]["outcome"] != args.outcome {
        return Err(unknown_outcome(
            "resolution receipt does not match the requested outcome",
        ));
    }
    if let Some(token) = token {
        let reference = hex::encode(Sha256::digest(token.trim().as_bytes()));
        secrets_runtime::evict_active(client.origin, client.project, client.credentials);
        lifecycle::retire_lease(client.origin, client.project, &reference)
            .map_err(committed_lease_error)?;
    }
    print_json(&reply)
}

pub(super) fn read(client: &Client<'_>, id: &str) -> Output<()> {
    validate_id(id).map_err(input_error)?;
    let result = client.query(Request::new(
        Method::GET,
        format!("/tasks/{id}/resolution"),
        None,
    ))?;
    print_json(&result)
}
