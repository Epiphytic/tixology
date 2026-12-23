use super::*;
use sha2::{Digest, Sha256};

#[derive(Args)]
pub(crate) struct Args {
    id: String,
    /// Acknowledged effective work revision from the claim or its latest acknowledgment
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    revision: i64,
    /// Lease generation, required when using an explicit token
    #[arg(long)]
    generation: Option<String>,
    /// Stable retry ID, defaults to the lease generation
    #[arg(long)]
    operation_id: Option<String>,
    /// Read the lease token from a file or standard input (-)
    #[arg(long, value_name = "FILE")]
    token_file: Option<PathBuf>,
}

#[derive(serde::Serialize)]
struct Binding<'a> {
    project: &'a str,
    task: &'a str,
    owner: &'a str,
    claim_id: &'a str,
    generation: &'a str,
    revision: i64,
    operation_id: &'a str,
}

impl Binding<'_> {
    fn verify(&self, receipt: &Value) -> Output<()> {
        let binding = serde_json::to_value(self).map_err(failure)?;
        if receipt["status"] != "released"
            || receipt.get("token").is_some()
            || receipt["released_at"].as_i64().is_none_or(|time| time <= 0)
            || binding
                .as_object()
                .is_none_or(|fields| fields.iter().any(|(key, value)| receipt[key] != *value))
        {
            return Err(unknown_outcome(
                "release receipt does not match the requested lease",
            ));
        }
        Ok(())
    }
}

pub(super) fn run(client: &Client<'_>, args: Args) -> Output<()> {
    validate_id(&args.id).map_err(input_error)?;
    let owner = client
        .credentials
        .working_principal(client.project)
        .map_err(input_error)?;
    let reference = env::var_os("TIXOLOGY_TURN_BINDING")
        .filter(|_| args.token_file.is_none() && env::var_os("TIXOLOGY_LEASE_TOKEN").is_none());
    let (claim, generation, token) = if let Some(path) = reference {
        let data: Value =
            serde_json::from_slice(&read_input(Path::new(&path)).map_err(input_error)?)
                .map_err(input_error)?;
        validate_execution_binding(&data, client.origin, client.project, &owner)?;
        let generation = field(&data, "generation")?;
        if data["ticket"] != args.id
            || args
                .generation
                .as_deref()
                .is_some_and(|supplied| supplied != generation)
        {
            return Err(input_error(
                "turn binding does not match the ticket and generation. Check tix status ID and resume from the originating enrolled checkout",
            ));
        }
        (
            field(&data, "claim")?.to_owned(),
            generation.to_owned(),
            None,
        )
    } else {
        let generation = args
            .generation
            .ok_or_else(|| input_error("use --generation with an explicit lease token"))?;
        if !crate::workflow_review::lower_hex(&generation, 64) {
            return Err(input_error("invalid lease generation"));
        }
        let token = read_token(args.token_file.as_deref()).map_err(input_error)?;
        (
            hex::encode(Sha256::digest(token.trim().as_bytes())),
            generation,
            Some(token),
        )
    };
    let operation = args.operation_id.as_deref().unwrap_or(&generation);
    validate_id(operation).map_err(input_error)?;
    let binding = Binding {
        project: client.project,
        task: &args.id,
        owner: &owner,
        claim_id: &claim,
        generation: &generation,
        revision: args.revision,
        operation_id: operation,
    };
    let route = format!("/tasks/{}/release", args.id);
    let (status, body) = client.read_response(Request::new(
        Method::GET,
        format!("{route}/{operation}"),
        None,
    ))?;
    let receipt = match status {
        StatusCode::OK => serde_json::from_slice(&body).map_err(unknown_outcome)?,
        StatusCode::NOT_FOUND => {
            let token = match token {
                Some(token) => token,
                None => keystore::load_lease(client.origin, client.project, &claim)?.ok_or_else(
                    || {
                        input_error(
                            "no saved release receipt and the bound lease token is unavailable",
                        )
                    },
                )?,
            };
            let token = token.trim();
            if hex::encode(Sha256::digest(token.as_bytes())) != claim {
                return Err(input_error("lease token does not match the binding"));
            }
            client.query(Request::post(route, json!({
                "token":token,"claim_id":claim,"generation":generation,"revision":args.revision,"operation_id":operation,
            })))?
        }
        _ => {
            return Err(failure(format!(
                "release receipt lookup returned HTTP {status}"
            )));
        }
    };
    commit_local_release(
        &binding,
        &receipt,
        || {
            secrets_runtime::evict_active(client.origin, client.project, client.credentials);
        },
        || lifecycle::retire_lease(client.origin, client.project, &claim),
    )?;
    print_json(&receipt)
}

fn commit_local_release(
    binding: &Binding<'_>,
    receipt: &Value,
    evict: impl FnOnce(),
    retire: impl FnOnce() -> Output<()>,
) -> Output<()> {
    binding.verify(receipt)?;
    evict();
    retire().map_err(committed_lease_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_evicts_worker_secrets_before_retirement_only_on_a_matching_receipt() {
        let binding = Binding {
            project: "project",
            task: "ticket",
            owner: "owner",
            claim_id: "claim",
            generation: "generation",
            revision: 2,
            operation_id: "operation",
        };
        let mut receipt = serde_json::to_value(&binding).unwrap();
        receipt["status"] = json!("released");
        receipt["released_at"] = json!(100);
        let calls = std::cell::RefCell::new(Vec::new());
        let commit = |receipt: &Value| {
            commit_local_release(
                &binding,
                receipt,
                || calls.borrow_mut().push("evict"),
                || {
                    calls.borrow_mut().push("retire");
                    Ok(())
                },
            )
        };
        let mut mismatch = receipt.clone();
        mismatch["generation"] = json!("different");
        assert!(commit(&mismatch).is_err());
        assert!(calls.borrow().is_empty());
        commit(&receipt).unwrap();
        assert_eq!(*calls.borrow(), ["evict", "retire"]);
    }

    #[test]
    fn lease_release_receipt_requires_the_exact_binding_and_excludes_the_token() {
        let binding = Binding {
            project: "project",
            task: "ticket",
            owner: "owner",
            claim_id: "claim",
            generation: "generation",
            revision: 2,
            operation_id: "operation",
        };
        let mut receipt = serde_json::to_value(&binding).unwrap();
        receipt["status"] = json!("released");
        receipt["released_at"] = json!(100);
        binding.verify(&receipt).unwrap();
        receipt["generation"] = json!("different");
        assert!(binding.verify(&receipt).is_err());
        receipt["generation"] = json!("generation");
        receipt["token"] = json!("unexpected");
        assert!(binding.verify(&receipt).is_err());
    }
}
