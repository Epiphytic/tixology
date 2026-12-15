//! Request-scoped proof of possession for a logical memory session.

use serde_json::{Value, json};

/// The inner NIP-98 statement uses a protocol identifier, never a transport URL.
pub fn statement(
    project: &str,
    route: &str,
    principal: &str,
    mutation: &Value,
) -> (String, Vec<u8>) {
    (
        format!("https://memory-session.tixology.invalid/projects/{project}{route}"),
        json!([principal, mutation]).to_string().into_bytes(),
    )
}
