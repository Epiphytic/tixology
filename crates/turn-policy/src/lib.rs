//! Pure Layer 1 crate for signed `path-policy-v1` evaluation,
//! `execution-brief-v1` verification, role guidance projection, and
//! externalized harness event/tool classification.
//!
//! Default features are free of OS, filesystem, process, network, and
//! `getrandom` APIs so `crates/turn-policy` compiles cleanly for
//! `wasm32-unknown-unknown` and is shared with `crates/dashboard-web`.

pub mod error;
pub mod execution_brief;
pub mod path_policy;
pub mod role_guidance;
pub mod tool_access;
pub mod wasm_api;

use tixology_config_core::{HarnessMapping, validate_harness_mapping_json};

pub const PATH_POLICY_FORMAT: &str = "path-policy-v1";
pub const EXECUTION_BRIEF_FORMAT: &str = "execution-brief-v1";
pub const MAX_PATHS: usize = 256;
pub const MAX_LEDGER_BYTES: usize = 512 * 1024;
pub const MAX_DELIVERIES: usize = 4096;
pub const MAX_BRIEF_BYTES: usize = 512 * 1024;
pub const MAX_WASM_PAYLOAD_BYTES: usize = 65_536;

pub const AGY_HARNESS_MAPPING_JSON: &str =
    include_str!("../../../schemas/harness-mappings/v1/agy.json");
pub const CLAUDE_HARNESS_MAPPING_JSON: &str =
    include_str!("../../../schemas/harness-mappings/v1/claude.json");
pub const CODEX_HARNESS_MAPPING_JSON: &str =
    include_str!("../../../schemas/harness-mappings/v1/codex.json");
pub const OPENCODE_HARNESS_MAPPING_JSON: &str =
    include_str!("../../../schemas/harness-mappings/v1/opencode.json");

pub use error::TurnPolicyError;
pub use execution_brief::{
    Generation, brief_content, canonical_json_bytes, parse_unique_json, python_json_compact_ascii,
    python_json_dumps, verify_envelope,
};
pub use path_policy::{
    LedgerState, NormalizedHookEvent, PolicyCheckResult, PolicyRule, denied_reason,
    evaluate_acknowledge, evaluate_handoff_policy, evaluate_restore, evaluate_tool_check,
    format_hook_output, mandatory_text, record_key, resolve_hook_event, seed_rules, unseen_rules,
    validate_policy_response,
};
pub use role_guidance::{RoleGuidanceInput, WorkflowRole, next_information, shlex_quote};
pub use tool_access::{
    AccessKind, COMMIT_DIFF_ARGS, RawToolAccess, ToolAccess, ToolInvocation, classify_tool_event,
    extract_tool_invocation, git_paths, is_tix_read, normalize_pure_paths, parse_ack_token,
    patch_paths, search_paths, shell_access, shell_words,
};

/// Return the embedded validated mapping JSON for a known harness ID.
pub fn default_harness_mapping_json(harness_id: &str) -> Result<&'static str, TurnPolicyError> {
    match harness_id {
        "agy" => Ok(AGY_HARNESS_MAPPING_JSON),
        "claude" => Ok(CLAUDE_HARNESS_MAPPING_JSON),
        "codex" => Ok(CODEX_HARNESS_MAPPING_JSON),
        "opencode" => Ok(OPENCODE_HARNESS_MAPPING_JSON),
        _ => Err(TurnPolicyError::new(
            "unknown_harness",
            format!("no embedded harness mapping for '{harness_id}'"),
        )),
    }
}

/// Load and validate the embedded default mapping for a known harness ID.
pub fn default_harness_mapping(harness_id: &str) -> Result<HarnessMapping, TurnPolicyError> {
    let raw = default_harness_mapping_json(harness_id)?;
    validate_harness_mapping_json(raw).map_err(Into::into)
}

/// Load and validate all four embedded harness mappings.
pub fn default_harness_mappings() -> Result<Vec<HarnessMapping>, TurnPolicyError> {
    ["agy", "claude", "codex", "opencode"]
        .into_iter()
        .map(default_harness_mapping)
        .collect()
}
