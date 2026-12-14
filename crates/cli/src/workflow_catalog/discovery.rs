use sha2::{Digest, Sha256};
use tixology_workflow::{
    AdapterOperation, BoundaryFixture, Evidence, Guard,
    composition::{Contract, Port, Step, catalog_contracts},
};

use super::*;

pub(super) fn port(port: &Port) -> Value {
    json!({
        "shape": port.shape.name(),
        "fields": port.shape.fields(),
        "state": port.state,
        "evidence": port.evidence.name(),
    })
}

pub(super) fn step(step: &Step) -> Value {
    json!({
        "transition": step.transition,
        "from": step.from,
        "to": step.to,
        "role": step.role,
        "event": step.event,
        "operation": step.operation.map(AdapterOperation::name),
        "evidence": step.evidence.iter().copied().map(Evidence::name).collect::<Vec<_>>(),
        "required_true": step.required_true.iter().copied().map(Guard::name).collect::<Vec<_>>(),
        "required_false": step.required_false.iter().copied().map(Guard::name).collect::<Vec<_>>(),
        "fixtures": step.fixtures.iter().copied().map(BoundaryFixture::name).collect::<Vec<_>>(),
        "provider": {
            "capability": step.provider.capability(),
            "mode": "required",
            "required_actions": step.provider.required_actions(),
            "authority_requirement": step.provider.authority(),
        },
    })
}

fn contract(contract: &Contract) -> Value {
    json!({
        "package": {
            "id": contract.id,
            "version": contract.version,
            "digest": hex::encode(contract.package_digest),
            "contract_digest": hex::encode(contract.contract_digest),
            "source_sha256": hex::encode(contract.source_sha256),
            "source_path": contract.source_path,
            "engine_version": WORKFLOW_ENGINE_VERSION,
            "vocabulary": WORKFLOW_VOCABULARY,
        },
        "preview": true,
        "inputs": contract.inputs.iter().map(port).collect::<Vec<_>>(),
        "outputs": contract.outputs.iter().map(port).collect::<Vec<_>>(),
        "steps": contract.steps.iter().map(step).collect::<Vec<_>>(),
    })
}

pub(super) fn canonical_json(value: &mut Value) -> Result<Vec<u8>> {
    value.sort_all_objects();
    serde_json::to_vec(value).map_err(failure)
}

pub(super) fn contract_report(declaration: &Contract) -> Result<Value> {
    let mut report = contract(declaration);
    let bytes = canonical_json(&mut report)?;
    report["composition_digest"] = json!(hex::encode(Sha256::digest(bytes)));
    Ok(report)
}

pub(super) fn run() -> Result<()> {
    let contracts = catalog_contracts().map_err(invalid)?;
    let reports = contracts
        .iter()
        .map(contract_report)
        .collect::<Result<Vec<_>>>()?;
    let report = json!({
        "format_version": 1,
        "source": "bundled-preview",
        "execution_authorized": false,
        "contracts": reports,
    });
    writeln!(io::stdout().lock(), "{report}").map_err(failure)
}
