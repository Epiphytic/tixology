use std::collections::BTreeMap;

use sha2::{Digest, Sha256};
use tixology_workflow::{
    AdapterOperation, BoundaryFixture,
    composition::{
        Contract, Provider, catalog_contracts, qualification,
        resolution::{self, Connection, ExternalInput, ProviderAuthority, ResolvedPackage},
    },
};

use super::{discovery, *};

const ORIGIN: &str = "https://github.com/Epiphytic/tixology";
const MAX_REQUEST_BYTES: usize = 128 * 1024;
const MAX_LOCK_BYTES: usize = 128 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
    format_version: u32,
    engine_version: u32,
    approval_gate_enabled: bool,
    execution_authorized: bool,
    packages: Vec<PackagePin>,
    connections: Vec<PackageConnection>,
    external_inputs: Vec<RootInput>,
    providers: Vec<PolicyProvider>,
}

#[derive(Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackagePin {
    id: String,
    version: String,
    origin: String,
    source_sha256: String,
    package_digest: String,
    contract_digest: String,
    composition_digest: String,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PackageConnection {
    from: String,
    to: String,
    shape: String,
}

#[derive(Ord, PartialOrd, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RootInput {
    package: String,
    shape: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PolicyProvider {
    capability: String,
    origin: String,
    version: String,
    source_sha256: String,
    source_path: String,
    mode: String,
    priority: u32,
    allowed_actions: Vec<String>,
    allowed_operations: Vec<String>,
}

fn package_pin(contract: &Contract) -> Result<PackagePin> {
    let report = discovery::contract_report(contract)?;
    let composition_digest = report["composition_digest"]
        .as_str()
        .expect("composition digest is a string");
    Ok(PackagePin {
        id: contract.id.clone(),
        version: contract.version.clone(),
        origin: ORIGIN.into(),
        source_sha256: hex::encode(contract.source_sha256),
        package_digest: hex::encode(contract.package_digest),
        contract_digest: hex::encode(contract.contract_digest),
        composition_digest: composition_digest.into(),
    })
}

fn provider_source(provider: Provider) -> (&'static str, &'static [u8]) {
    match provider {
        Provider::Builder | Provider::ArtifactDispatch => (
            "crates/domain/src/workflow_role_preview/staged_working.rs",
            include_bytes!("../../../domain/src/workflow_role_preview/staged_working.rs"),
        ),
        Provider::OntologyReview | Provider::TechnicalReview => (
            "crates/domain/src/workflow_role_preview/staged_working/reviews.rs",
            include_bytes!("../../../domain/src/workflow_role_preview/staged_working/reviews.rs"),
        ),
    }
}

fn provider_pin(provider: Provider, operations: BTreeSet<&str>) -> PolicyProvider {
    let (source_path, source) = provider_source(provider);
    PolicyProvider {
        capability: provider.capability().into(),
        origin: ORIGIN.into(),
        version: "1".into(),
        source_sha256: sha256(source),
        source_path: source_path.into(),
        mode: "required".into(),
        priority: 0,
        allowed_actions: provider
            .required_actions()
            .iter()
            .map(|name| (*name).into())
            .collect(),
        allowed_operations: operations.into_iter().map(str::to_owned).collect(),
    }
}

fn provider_candidates(contracts: &[Contract]) -> BTreeMap<&'static str, PolicyProvider> {
    let mut definitions = BTreeMap::new();
    for step in contracts.iter().flat_map(|p| &p.steps) {
        let (provider, operations) = definitions
            .entry(step.provider.capability())
            .or_insert_with(|| (step.provider, BTreeSet::new()));
        debug_assert_eq!(*provider, step.provider);
        operations.extend(step.operation.map(AdapterOperation::name));
    }
    definitions
        .into_iter()
        .map(|(capability, (provider, operations))| {
            (capability, provider_pin(provider, operations))
        })
        .collect()
}

pub(super) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn template(contracts: &[Contract; 2]) -> Result<Value> {
    let [development, review] = contracts;
    let request = Request {
        format_version: FORMAT_VERSION,
        engine_version: WORKFLOW_ENGINE_VERSION,
        approval_gate_enabled: false,
        execution_authorized: false,
        packages: contracts
            .iter()
            .map(package_pin)
            .collect::<Result<Vec<_>>>()?,
        connections: vec![PackageConnection {
            from: development.id.clone(),
            to: review.id.clone(),
            shape: development.outputs[0].shape.name().into(),
        }],
        external_inputs: vec![RootInput {
            package: development.id.clone(),
            shape: development.inputs[0].shape.name().into(),
        }],
        providers: provider_candidates(contracts).into_values().collect(),
    };
    serde_json::to_value(request).map_err(failure)
}

fn read_document(path: &Path, limit: usize, label: &str) -> Result<Vec<u8>> {
    read_bounded(path, limit, label)?.ok_or_else(|| invalid(format!("missing {label}")))
}

fn load_request(path: &Path) -> Result<Request> {
    let document = read_document(path, MAX_REQUEST_BYTES, "composition request")?;
    serde_json::from_slice(&document).map_err(invalid)
}

fn resolve_request<'a>(
    contracts: &'a [Contract],
    request: &Request,
) -> Result<Vec<ResolvedPackage<'a>>> {
    if request.format_version != FORMAT_VERSION {
        return Err(invalid("unsupported composition request format"));
    }
    if request.execution_authorized {
        return Err(invalid("composition request cannot authorize execution"));
    }
    if request.engine_version != WORKFLOW_ENGINE_VERSION {
        return Err(invalid(resolution::ResolveError::UnsupportedEngine));
    }
    let packages = request
        .packages
        .iter()
        .map(|pin| {
            let package = contracts
                .iter()
                .find(|p| p.id == pin.id)
                .ok_or_else(|| invalid(resolution::ResolveError::UnknownPackage))?;
            if package_pin(package)? != *pin {
                return Err(invalid(format!("unapproved package pin for {}", pin.id)));
            }
            Ok(package)
        })
        .collect::<Result<Vec<_>>>()?;
    let approved = provider_candidates(contracts);
    let links: Vec<_> = request
        .connections
        .iter()
        .map(|link| Connection {
            from: &link.from,
            to: &link.to,
            shape: &link.shape,
        })
        .collect();
    let external: Vec<_> = request
        .external_inputs
        .iter()
        .map(|input| ExternalInput {
            package: &input.package,
            shape: &input.shape,
        })
        .collect();
    let scopes = request
        .providers
        .iter()
        .map(|provider| {
            let expected = approved
                .get(provider.capability.as_str())
                .ok_or_else(|| invalid(resolution::ResolveError::UndeclaredAuthority))?;
            if provider.mode != expected.mode {
                return Err(invalid(format!(
                    "unsupported provider mode for {}",
                    provider.capability
                )));
            }
            if provider.origin != expected.origin
                || provider.version != expected.version
                || provider.source_sha256 != expected.source_sha256
                || provider.source_path != expected.source_path
            {
                return Err(invalid(format!(
                    "unapproved provider pin for {}",
                    provider.capability
                )));
            }
            Ok(ProviderAuthority {
                capability: &provider.capability,
                actions: &provider.allowed_actions,
                operations: &provider.allowed_operations,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    resolution::resolve(
        &packages,
        &links,
        &external,
        &scopes,
        request.engine_version,
        request.approval_gate_enabled,
    )
    .map_err(invalid)
}

fn canonical_lock(contracts: &[Contract], request: &mut Request) -> Result<(Vec<u8>, String)> {
    let resolved = resolve_request(contracts, request)?;
    request.connections.sort_unstable();
    request.external_inputs.sort_unstable();
    request
        .providers
        .sort_unstable_by(|a, b| a.capability.cmp(&b.capability));
    for provider in &mut request.providers {
        provider.allowed_actions.sort_unstable();
        provider.allowed_operations.sort_unstable();
    }
    let packages = resolved.iter().map(|package| {
        Ok(json!({
            "pin": package_pin(package.contract)?,
            "source_path": package.contract.source_path,
            "inputs": package.contract.inputs.iter().map(discovery::port).collect::<Vec<_>>(),
            "outputs": package.outputs.iter().map(|port| discovery::port(port)).collect::<Vec<_>>(),
            "steps": package.steps.iter().map(|step| discovery::step(step)).collect::<Vec<_>>(),
        }))
    }).collect::<Result<Vec<_>>>()?;
    let operations = resolved
        .iter()
        .flat_map(|package| {
            package.steps.iter().map(move |step| {
                json!({
                    "package": package.contract.id,
                    "transition": step.transition,
                    "operation": step.operation.map(AdapterOperation::name),
                    "provider": step.provider.capability(),
                })
            })
        })
        .collect::<Vec<_>>();
    let mut priority_order: Vec<_> = request.providers.iter().collect();
    priority_order
        .sort_unstable_by_key(|provider| (provider.priority, provider.capability.as_str()));
    let mut policy = json!({
        "engine_version": request.engine_version,
        "approval_gate_enabled": request.approval_gate_enabled,
        "ordered_providers": priority_order,
        "operations": operations,
    });
    let policy_digest = sha256(&discovery::canonical_json(&mut policy)?);
    let mut lock = json!({
        "format_version": FORMAT_VERSION,
        "engine_version": request.engine_version,
        "vocabulary": WORKFLOW_VOCABULARY,
        "packages": packages,
        "providers": request.providers,
        "connections": request.connections,
        "external_inputs": request.external_inputs,
        "effective_policy": policy,
        "effective_policy_digest": policy_digest,
        "execution_authorized": false,
    });
    let digest = sha256(&discovery::canonical_json(&mut lock)?);
    lock["lock_digest"] = json!(digest);
    let mut bytes = discovery::canonical_json(&mut lock)?;
    bytes.push(b'\n');
    Ok((bytes, digest))
}

pub(super) fn print_template() -> Result<()> {
    let catalog = catalog_contracts().map_err(invalid)?;
    let mut report = template(&catalog)?;
    let bytes = discovery::canonical_json(&mut report)?;
    let mut output = io::stdout().lock();
    output.write_all(&bytes).map_err(failure)?;
    writeln!(output).map_err(failure)
}

pub(super) fn run(request: &Path, verify: Option<&Path>) -> Result<()> {
    let catalog = catalog_contracts().map_err(invalid)?;
    let (bytes, digest) = canonical_lock(&catalog, &mut load_request(request)?)?;
    let mut output = io::stdout().lock();
    if let Some(lock) = verify {
        verify_lock(lock, &bytes)?;
        writeln!(
            output,
            "{}",
            json!({"verified": true, "lock_digest": digest, "execution_authorized": false})
        )
        .map_err(failure)
    } else {
        output.write_all(&bytes).map_err(failure)
    }
}

fn verify_lock(path: &Path, bytes: &[u8]) -> Result<()> {
    if read_document(path, MAX_LOCK_BYTES, "composition lock")? != bytes {
        return Err(invalid(
            "composition lock bytes do not match the resolved request",
        ));
    }
    Ok(())
}

pub(super) struct Qualified {
    pub lock: String,
    pub lock_digest: String,
    pub report: String,
}

pub(super) fn qualify(request: &Path, lock: &Path) -> Result<Qualified> {
    let request = read_document(request, MAX_REQUEST_BYTES, "composition request")?;
    let lock = read_document(lock, MAX_LOCK_BYTES, "composition lock")?;
    qualify_bytes(&request, &lock)
}

pub(super) fn qualify_bytes(request: &[u8], lock: &[u8]) -> Result<Qualified> {
    if request.len() > MAX_REQUEST_BYTES || lock.len() > MAX_LOCK_BYTES {
        return Err(invalid("qualification input exceeds the size limit"));
    }
    let catalog = catalog_contracts().map_err(invalid)?;
    let mut request = serde_json::from_slice(request).map_err(invalid)?;
    let (bytes, lock_digest) = canonical_lock(&catalog, &mut request)?;
    if lock != bytes {
        return Err(invalid(
            "composition lock bytes do not match the resolved request",
        ));
    }
    let mut trials = Vec::new();
    for gate in [false, true] {
        request.approval_gate_enabled = gate;
        let resolved = resolve_request(&catalog, &request)?;
        let trial = qualification::run(&resolved, gate).map_err(invalid)?;
        let transitions: Vec<_> = trial.transitions.iter().map(|transition| json!({
            "package": transition.package,
            "transition": transition.transition,
            "fixtures": transition.fixtures.iter().copied().map(BoundaryFixture::name).collect::<Vec<_>>(),
        })).collect();
        trials.push(json!({
            "approval_gate_enabled": trial.approval_gate_enabled,
            "handoff_state": trial.handoff_state,
            "output_state": trial.output_state,
            "transitions": transitions,
        }));
    }
    let mut report = json!({
        "format_version": 1,
        "harness_version": qualification::VERSION,
        "harness_sha256": hex::encode(qualification::source_digest()),
        "engine_version": request.engine_version,
        "lock_digest": lock_digest,
        "lock_bytes_sha256": sha256(&bytes),
        "trials": trials,
        "execution_authorized": false,
    });
    let mut report_bytes = discovery::canonical_json(&mut report)?;
    report_bytes.push(b'\n');
    Ok(Qualified {
        lock: String::from_utf8(bytes).map_err(failure)?,
        lock_digest,
        report: String::from_utf8(report_bytes).map_err(failure)?,
    })
}

#[cfg(test)]
pub(super) fn test_candidate(directory: &Path, gate: bool) -> Qualified {
    let catalog = catalog_contracts().unwrap();
    let mut request: Request = serde_json::from_value(template(&catalog).unwrap()).unwrap();
    request.approval_gate_enabled = gate;
    let (bytes, _) = canonical_lock(&catalog, &mut request).unwrap();
    let request_path = directory.join(format!("candidate-{gate}.json"));
    let lock_path = directory.join(format!("candidate-{gate}.lock"));
    fs::write(&request_path, serde_json::to_vec(&request).unwrap()).unwrap();
    fs::write(&lock_path, bytes).unwrap();
    qualify(&request_path, &lock_path).unwrap()
}

#[cfg(test)]
#[test]
fn qualification_bytes_obey_d3_input_limits() {
    let oversized_request = vec![b' '; MAX_REQUEST_BYTES + 1];
    let oversized_lock = vec![b' '; MAX_LOCK_BYTES + 1];
    for (request, lock) in [
        (oversized_request.as_slice(), b"{}".as_slice()),
        (b"{}".as_slice(), oversized_lock.as_slice()),
    ] {
        let Err((_, error)) = qualify_bytes(request, lock) else {
            panic!("oversized qualification input accepted");
        };
        assert!(error.to_string().contains("size limit"), "{error}");
    }
}
