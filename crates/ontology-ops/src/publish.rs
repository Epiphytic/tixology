//! Ontology canonicalization, history manifest/shard helpers, and signed
//! publication readback verification matching `deploy/cloudflare/publish_ontology.py`.

use std::collections::BTreeSet;

use oxrdf::Graph;
use oxttl::TurtleParser;
use serde_json::Value;

use crate::{
    error::{OntologyOpsError, OntologyResult},
    fs_and_proc::{is_valid_git_sha, is_valid_sha256, sha256_hex},
};

pub const HISTORY_DEST: &str = "/spec/repository/history/";
pub const MAX_RAW_BYTES: usize = 32 * 1024 * 1024;

pub fn official_origin(url: &str) -> bool {
    let trimmed = url.trim_end_matches(".git").to_ascii_lowercase();
    matches!(
        trimmed.as_str(),
        "git@github.com:epiphytic/tixology" | "https://github.com/epiphytic/tixology"
    )
}

pub fn manifest_source(source: &str) -> String {
    format!("{source}-manifest")
}

pub fn shard_source(digest: &str) -> String {
    format!("history-shard-{}", &digest[..12.min(digest.len())])
}

/// Parse Turtle bytes into an RDF `Graph` and emit deterministic sorted N-Triples.
pub fn canonical_graph_bytes(raw: &[u8]) -> OntologyResult<Vec<u8>> {
    let mut lines = BTreeSet::new();
    for triple_res in TurtleParser::new().for_slice(raw) {
        let triple = triple_res.map_err(|_| {
            OntologyOpsError::new("invalid_turtle", "failed to parse Turtle ontology graph")
        })?;
        lines.insert(format!("{triple} .\n"));
    }
    let mut out = Vec::new();
    for line in lines {
        out.extend_from_slice(line.as_bytes());
    }
    Ok(out)
}

/// Parse Turtle bytes into an `oxrdf::Graph`.
pub fn parse_turtle_graph(raw: &[u8]) -> OntologyResult<Graph> {
    let mut graph = Graph::new();
    for triple_res in TurtleParser::new().for_slice(raw) {
        let triple = triple_res.map_err(|_| {
            OntologyOpsError::new("invalid_turtle", "failed to parse Turtle ontology graph")
        })?;
        graph.insert(&triple);
    }
    Ok(graph)
}

/// Decode a JSON history shard manifest binding `(digest, byte_len)` tuples.
pub fn decode_history_manifest(source: &str, raw: &[u8]) -> OntologyResult<Vec<(String, usize)>> {
    let doc: Value = serde_json::from_slice(raw)?;
    if doc.get("source").and_then(Value::as_str) != Some(source) {
        return Err(OntologyOpsError::new(
            "invalid_history",
            "history manifest source mismatch",
        ));
    }
    let arr = doc
        .get("shards")
        .and_then(Value::as_array)
        .ok_or_else(|| OntologyOpsError::new("invalid_history", "manifest missing shards"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let digest = item
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| is_valid_sha256(s))
            .ok_or_else(|| OntologyOpsError::new("invalid_history", "invalid shard digest"))?;
        let len = item
            .get("bytes")
            .and_then(Value::as_u64)
            .ok_or_else(|| OntologyOpsError::new("invalid_history", "invalid shard size"))?
            as usize;
        out.push((digest.to_owned(), len));
    }
    Ok(out)
}

/// Reconstruct a sharded history graph and verify every shard digest.
pub fn reconstruct(
    source: &str,
    manifest_raw: &[u8],
    mut fetch: impl FnMut(&str) -> OntologyResult<Vec<u8>>,
) -> OntologyResult<Vec<u8>> {
    let shards = decode_history_manifest(source, manifest_raw)?;
    let mut combined = Vec::new();
    for (digest, expected_len) in shards {
        let name = shard_source(&digest);
        let bytes = fetch(&name)?;
        if bytes.len() != expected_len || sha256_hex(&bytes) != digest {
            return Err(OntologyOpsError::new(
                "digest_mismatch",
                "history shard digest or length mismatch",
            ));
        }
        combined.extend_from_slice(&bytes);
    }
    canonical_graph_bytes(&combined)
}

/// Validate the exact 3-row readback output emitted by `publish_ontology.py`.
pub fn verified_rows(raw: &str, tip: &str) -> OntologyResult<Vec<Value>> {
    if !is_valid_git_sha(tip) {
        return Err(OntologyOpsError::new(
            "invalid_input",
            "expected complete 40-char Git commit ID",
        ));
    }
    let rows: Vec<Value> = raw
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(serde_json::from_str)
        .collect::<Result<_, _>>()?;
    if rows.len() != 3 {
        return Err(OntologyOpsError::new(
            "incomplete_readback",
            "incomplete signed publication readback",
        ));
    }
    let first_source = rows[0].get("source").and_then(Value::as_str).unwrap_or("");
    let history_ok = first_source.strip_prefix("history-").is_some_and(|hex12| {
        hex12.len() == 12
            && hex12
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    });
    if !history_ok
        || rows[1].get("source").and_then(Value::as_str) != Some("vocabulary")
        || rows[2].get("source").and_then(Value::as_str) != Some("specification")
    {
        return Err(OntologyOpsError::new(
            "incomplete_readback",
            "unexpected readback source sequence",
        ));
    }
    let mut out = Vec::with_capacity(3);
    for row in &rows {
        let rev = row.get("revision").and_then(Value::as_str).unwrap_or("");
        let result = row.get("result").and_then(Value::as_str).unwrap_or("");
        let sha = row
            .get("graph_input_sha256")
            .and_then(Value::as_str)
            .unwrap_or("");
        if rev != tip || !matches!(result, "published" | "verified") || !is_valid_sha256(sha) {
            return Err(OntologyOpsError::new(
                "incomplete_readback",
                "readback row failed verification",
            ));
        }
        out.push(serde_json::json!({
            "source": row["source"],
            "result": result,
            "graph_input_sha256": sha,
        }));
    }
    Ok(out)
}
