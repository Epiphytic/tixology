//! Staged RDF ontology reader matching `integrations/agent-turn/scripts/read-ontology.py`.

use std::{
    path::Path,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::open_private_read,
    transport::SignedTransport,
};

pub const RDF_STAGE_PROTOCOL: &str = "tix-rdf-stage-v1";
pub const RDF_STAGE_READ: &str = "/imports/rdf-stage/read";
pub const MAX_INTAKE_BYTES: usize = 512 * 1024;
pub const MAX_PARTS: u64 = 128;
pub const MAX_BYTES: u64 = 5 * 1024 * 1024;
pub const READ_DEADLINE_SECS: u64 = 120;

pub fn select_source_from_context(
    context_path: &Path,
    destination: &str,
    source: &str,
) -> OntologyResult<Value> {
    let raw = open_private_read(context_path, MAX_INTAKE_BYTES)?;
    let doc: Value = serde_json::from_slice(&raw)?;
    let entries = doc
        .get("intake")
        .and_then(|i| i.get("project_ontologies"))
        .and_then(Value::as_array)
        .ok_or_else(|| {
            OntologyOpsError::new("invalid_intake", "missing intake.project_ontologies")
        })?;
    let matches: Vec<&Value> = entries
        .iter()
        .filter(|e| {
            e.get("destination").and_then(Value::as_str) == Some(destination)
                && e.get("source").and_then(Value::as_str) == Some(source)
        })
        .collect();
    if matches.len() != 1 {
        return Err(OntologyOpsError::source_not_found(
            "the exact source is unavailable in this claim context",
        ));
    }
    Ok(matches[0].clone())
}

pub fn read_staged_source(
    source: &Value,
    transport: &mut dyn SignedTransport,
) -> OntologyResult<Vec<u8>> {
    let delivery = source
        .get("delivery")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            OntologyOpsError::new("unsupported_profile", "source lacks delivery metadata")
        })?;
    if delivery.get("protocol").and_then(Value::as_str) != Some(RDF_STAGE_PROTOCOL)
        || delivery.get("route").and_then(Value::as_str) != Some(RDF_STAGE_READ)
    {
        return Err(OntologyOpsError::new(
            "unsupported_profile",
            "the source does not advertise staged RDF reads",
        ));
    }
    let parts = delivery
        .get("parts")
        .and_then(Value::as_u64)
        .ok_or_else(|| OntologyOpsError::new("invalid_input", "missing parts"))?;
    let size = delivery
        .get("bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| OntologyOpsError::new("invalid_input", "missing bytes"))?;
    let version = source
        .get("version")
        .and_then(Value::as_u64)
        .ok_or_else(|| OntologyOpsError::new("invalid_input", "missing version"))?;
    if parts > MAX_PARTS || size > MAX_BYTES || (parts == 0) != (size == 0) || version < 1 {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "invalid staged RDF delivery metadata",
        ));
    }
    let destination = source
        .get("destination")
        .and_then(Value::as_str)
        .ok_or_else(|| OntologyOpsError::new("invalid_input", "missing destination"))?;
    let src_name = source
        .get("source")
        .and_then(Value::as_str)
        .ok_or_else(|| OntologyOpsError::new("invalid_input", "missing source"))?;

    let deadline = Instant::now() + Duration::from_secs(READ_DEADLINE_SECS);
    let mut data = Vec::with_capacity(size as usize);
    for idx in 0..parts {
        if Instant::now() >= deadline {
            return Err(OntologyOpsError::new(
                "timeout",
                "staged RDF read exceeded its time limit",
            ));
        }
        let query = json!({
            "destination": destination,
            "source": src_name,
            "version": version,
            "part": idx,
        });
        let page = transport.request("POST", RDF_STAGE_READ, Some(&query))?;
        let expected_next = if idx + 1 < parts { Some(idx + 1) } else { None };
        let got_next = page.get("next_part").and_then(Value::as_u64);
        if page.get("destination").and_then(Value::as_str) != Some(destination)
            || page.get("source").and_then(Value::as_str) != Some(src_name)
            || page.get("version").and_then(Value::as_u64) != Some(version)
            || page.get("part").and_then(Value::as_u64) != Some(idx)
            || page.get("next_part").is_none()
            || got_next != expected_next
        {
            return Err(OntologyOpsError::new(
                "binding_mismatch",
                "staged RDF page does not match the selected source version",
            ));
        }
        let turtle = page
            .get("turtle")
            .and_then(Value::as_str)
            .ok_or_else(|| OntologyOpsError::new("invalid_parts", "missing turtle string"))?;
        data.extend_from_slice(turtle.as_bytes());
        if (data.len() as u64) > size {
            return Err(OntologyOpsError::new(
                "size_limit",
                "staged RDF read exceeds the declared size",
            ));
        }
    }
    Ok(data)
}
