//! Canonical JSON lock encoding and parsing matching
//! `integrations/agent-turn/skills/ci-setup/ci_lock.py`.

use serde_json::Value;

use crate::{
    error::CiResult,
    process::{canonical_json_bytes, parse_unique_json, sha256_hex},
};

pub fn encode(value: &Value) -> CiResult<Vec<u8>> {
    canonical_json_bytes(value)
}

pub fn parse(text: &str) -> CiResult<Value> {
    parse_unique_json(text)
}

pub fn digest(value: &Value) -> CiResult<String> {
    Ok(sha256_hex(&encode(value)?))
}
