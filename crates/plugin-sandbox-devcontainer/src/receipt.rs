//! SSH worker receipt statement building and framing validation.
//! Native replacement for the retired `.devcontainer/tix-worker/receipt.py`.

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};

use crate::{config::DevcontainerResolvedConfig, subscription::build_isolated_runner_argv};

pub const SSHSIG_NAMESPACE: &str = "tix-subscription-container-v1";
pub const MAX_INPUT_BYTES: usize = 2 * 1024 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptMode {
    Python,
    Rust,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptStatement {
    pub version: u32,
    pub mode: ReceiptMode,
    pub image: String,
    pub nonce: String,
    pub context_sha256: String,
    pub archive_sha256: String,
    pub argv_sha256: String,
    pub outcome: String,
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn encode_json_ensure_ascii(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c if c.is_ascii() => out.push(c),
            c => {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
}

fn write_canonical_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => encode_json_ensure_ascii(s, out),
        Value::Array(arr) => {
            out.push('[');
            for (i, item) in arr.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let sorted: BTreeMap<&str, &Value> = map.iter().map(|(k, v)| (k.as_str(), v)).collect();
            out.push('{');
            for (i, (k, v)) in sorted.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                encode_json_ensure_ascii(k, out);
                out.push(':');
                write_canonical_value(v, out);
            }
            out.push('}');
        }
    }
}

/// Encode `value` as canonical JSON matching Python
/// `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`.
/// Independent of `serde_json/preserve_order`.
pub fn canonical_json<T: Serialize>(value: &T) -> Result<Vec<u8>, PluginError> {
    let val = serde_json::to_value(value).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "receipt_serialize_error",
            "failed to serialize receipt payload",
        )
    })?;
    let mut out = String::new();
    write_canonical_value(&val, &mut out);
    Ok(out.into_bytes())
}

pub const RECEIPT_CONTEXT_FIELDS: &[&str] = &[
    "tenant",
    "user",
    "task",
    "generation",
    "revision",
    "expires",
    "provider",
    "model",
];

/// Compute SHA-256 over the canonical JSON of the 8 receipt context fields
/// from an operator policy object.
pub fn compute_receipt_context_sha256(
    policy: &serde_json::Map<String, Value>,
) -> Result<String, PluginError> {
    let mut ctx: BTreeMap<&str, &Value> = BTreeMap::new();
    for field in RECEIPT_CONTEXT_FIELDS {
        let val = policy.get(*field).ok_or_else(|| {
            PluginError::new(
                PluginErrorKind::InvalidConfig,
                "missing_receipt_context",
                format!("policy is missing receipt context field '{field}'"),
            )
        })?;
        ctx.insert(field, val);
    }
    let bytes = canonical_json(&ctx)?;
    Ok(sha256_hex(&bytes))
}

/// Format the canonical receipt JSON envelope `{signature, statement}`.
pub fn format_receipt_envelope(
    statement: &ReceiptStatement,
    signature_ascii: &str,
) -> Result<String, PluginError> {
    let env = serde_json::json!({
        "statement": statement,
        "signature": signature_ascii,
    });
    let bytes = canonical_json(&env)?;
    String::from_utf8(bytes).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "receipt_serialize_error",
            "receipt envelope is not valid UTF-8",
        )
    })
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

pub fn validate_ed25519_pin(pin: &str) -> Result<(), PluginError> {
    let parts: Vec<&str> = pin.split_whitespace().collect();
    if parts.len() != 2 || parts[0] != "ssh-ed25519" || parts[1].len() != 68 {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "receipt_invalid",
            "expected an ssh-ed25519 public key pin",
        ));
    }
    let decoded = STANDARD.decode(parts[1]).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "receipt_invalid",
            "invalid base64 in ssh-ed25519 pin",
        )
    })?;
    let prefix = b"\0\0\0\x0bssh-ed25519\0\0\0 ";
    if !decoded.starts_with(prefix) {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "receipt_invalid",
            "decoded pin header is not ssh-ed25519",
        ));
    }
    Ok(())
}

pub fn build_receipt_statement(
    mode: ReceiptMode,
    image: &str,
    context_sha256: &str,
    nonce: &str,
    data: &[u8],
    cfg: &DevcontainerResolvedConfig,
) -> Result<ReceiptStatement, PluginError> {
    if data.is_empty()
        || data.len() > MAX_INPUT_BYTES
        || !is_hex64(image)
        || !is_hex64(context_sha256)
        || !is_hex64(nonce)
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_worker_input",
            "invalid receipt input size or SHA-256 hex digest",
        ));
    }
    let argv = build_isolated_runner_argv(image, cfg, mode == ReceiptMode::Rust)?;
    let argv_bytes = canonical_json(&argv)?;
    Ok(ReceiptStatement {
        version: 1,
        mode,
        image: image.to_owned(),
        nonce: nonce.to_owned(),
        context_sha256: context_sha256.to_owned(),
        archive_sha256: sha256_hex(data),
        argv_sha256: sha256_hex(&argv_bytes),
        outcome: "container_exit_0".to_owned(),
    })
}

pub fn validate_sshsig_armor(signature: &[u8]) -> Result<(), PluginError> {
    let text = std::str::from_utf8(signature).map_err(|_| {
        PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_worker_receipt_framing",
            "SSH signature armor must be UTF-8",
        )
    })?;
    let lines: Vec<&str> = text.split('\n').collect();
    if lines.len() != 7
        || lines[0] != "-----BEGIN SSH SIGNATURE-----"
        || lines[5] != "-----END SSH SIGNATURE-----"
        || !lines[6].is_empty()
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_worker_receipt_framing",
            "unexpected SSHSIG armor framing",
        ));
    }
    let is_b64 = |s: &str, allow_eq: bool| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/' || (allow_eq && b == b'='))
    };
    if !lines[1..=3]
        .iter()
        .all(|l| l.len() == 70 && is_b64(l, false))
        || lines[4].len() != 58
        || !is_b64(lines[4], true)
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidConfig,
            "invalid_worker_receipt_framing",
            "invalid Ed25519 SSHSIG body length or alphabet",
        ));
    }
    Ok(())
}
