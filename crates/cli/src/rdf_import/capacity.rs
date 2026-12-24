use super::*;
use sha2::{Digest, Sha256};

pub(super) fn usage(turtle: &PreparedTurtle<File>) -> [(&'static str, u64); 4] {
    let parts = turtle.manifest.parts();
    [
        ("max_parts", parts.len() as u64),
        (
            "max_bytes",
            parts.iter().map(|part| u64::from(part.byte_length)).sum(),
        ),
        (
            "max_statements",
            parts.iter().map(|part| u64::from(part.statements)).sum(),
        ),
        (
            "max_part_bytes",
            parts
                .iter()
                .map(|part| u64::from(part.byte_length))
                .max()
                .unwrap_or(0),
        ),
    ]
}

pub(super) fn limit(capability: &Value, key: &str) -> std::result::Result<u64, CliError> {
    capability[key]
        .as_u64()
        .filter(|limit| *limit > 0)
        .ok_or_else(|| failure(format!("invalid {PROTOCOL} capability limit {key}")))
}

fn sizes(turtle: &PreparedTurtle<File>) -> Value {
    let mut sizes = json!({});
    for (key, n) in usage(turtle) {
        sizes[key.trim_start_matches("max_")] = n.into();
    }
    sizes
}

impl StagedImport {
    pub(super) fn check_capacity(
        &self,
        capability: &Value,
        mut query: impl FnMut(Request) -> std::result::Result<Value, CliError>,
    ) -> std::result::Result<Value, CliError> {
        let mut report =
            json!({"fits":true,"candidate":sizes(&self.turtle),"limits":{},"remaining":{}});
        for (key, n) in usage(&self.turtle) {
            let ceiling = limit(capability, key)?;
            let name = key.trim_start_matches("max_");
            report["limits"][name] = ceiling.into();
            report["remaining"][name] = json!(i128::from(ceiling) - i128::from(n));
            if n > ceiling {
                report["fits"] = false.into();
            }
        }
        let mut binding =
            json!({"destination":self.metadata["destination"],"source":self.metadata["source"]});
        let version = query(Request::post(format!("{ROUTE}/version"), binding.clone()))?["version"]
            .as_u64()
            .ok_or_else(|| failure("invalid staged RDF binding version"))?;
        binding["version"] = version.into();
        report["current_version"] = version.into();
        report["current"] = if version == 0 {
            sizes(&PreparedTurtle::pack("", None).map_err(failure)?)
        } else if capability["source_checksum"]["profile"] == "tix-rdf-committed-parts-v1" {
            current_sizes(binding, query)?
        } else {
            Value::Null
        };
        Ok(report)
    }
}

// A checksum read may be unavailable even to publishers. Never backfill,
// probe a different revision or infer an empty graph from withheld proof.
fn current_sizes(
    mut binding: Value,
    mut query: impl FnMut(Request) -> std::result::Result<Value, CliError>,
) -> std::result::Result<Value, CliError> {
    let proof = match query(Request::post(format!("{ROUTE}/checksum"), binding.clone())) {
        Err((1, e)) if e.to_string().starts_with("HTTP 404 ") => return Ok(Value::Null),
        other => other?,
    };
    let invalid = || failure("invalid committed RDF checksum receipt");
    for key in ["destination", "source", "version"] {
        if proof[key] != binding[key] {
            return Err(invalid());
        }
    }
    match proof["state"].as_str() {
        Some("unverified") => return Ok(Value::Null),
        Some("verified") => {}
        _ => return Err(invalid()),
    }
    let hashes = proof["parts"]
        .as_array()
        .filter(|p| p.len() <= 128)
        .ok_or_else(invalid)?;
    let mut raw = String::new();
    for (index, hash) in hashes.iter().enumerate() {
        binding["part"] = index.into();
        let part = query(Request::post(
            format!("{ROUTE}/checksum/part"),
            binding.clone(),
        ))?;
        for key in ["destination", "source", "version", "part"] {
            if part[key] != binding[key] {
                return Err(invalid());
            }
        }
        let text = part["turtle"]
            .as_str()
            .filter(|s| s.len() <= MAX_BODY)
            .ok_or_else(invalid)?;
        if &part["sha256"] != hash || hash != &hex::encode(Sha256::digest(text)) {
            return Err(invalid());
        }
        raw.push_str(text);
    }
    // Inline graphs may predate staged packing. Use the same packed metric
    // for both revisions so headroom refers only to the replacement.
    Ok(sizes(&PreparedTurtle::pack(&raw, None).map_err(failure)?))
}
