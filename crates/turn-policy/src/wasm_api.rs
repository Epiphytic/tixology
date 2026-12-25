//! Pure JSON-in / JSON-out boundary enforcing the 64 KiB WASM ABI limit.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tixology_config_core::validate_harness_mapping_json;

use crate::{
    MAX_WASM_PAYLOAD_BYTES, default_harness_mapping,
    error::TurnPolicyError,
    execution_brief::{Generation, brief_content, parse_unique_json, verify_envelope},
    path_policy::{
        LedgerState, PolicyCheckResult, evaluate_tool_check, resolve_hook_event,
        validate_policy_response,
    },
    role_guidance::{RoleGuidanceInput, WorkflowRole, next_information},
    tool_access::{ToolAccess, classify_tool_event, normalize_pure_paths},
};

#[derive(Serialize)]
struct OkEnvelope<'a, T: Serialize> {
    ok: bool,
    data: &'a T,
}

#[derive(Serialize)]
struct ErrEnvelope<'a> {
    ok: bool,
    error: &'a TurnPolicyError,
}

fn check_input_size(input: &str) -> Result<(), TurnPolicyError> {
    if input.len() > MAX_WASM_PAYLOAD_BYTES {
        return Err(TurnPolicyError::new(
            "payload_too_large",
            format!(
                "input exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({} bytes)",
                input.len()
            ),
        ));
    }
    Ok(())
}

fn ok_json<T: Serialize>(data: &T) -> String {
    let encoded = serde_json::to_string(&OkEnvelope { ok: true, data }).unwrap_or_else(|_| {
        err_json(&TurnPolicyError::new(
            "serialization_error",
            "failed to encode response",
        ))
    });
    if encoded.len() > MAX_WASM_PAYLOAD_BYTES {
        return err_json(&TurnPolicyError::new(
            "payload_too_large",
            format!(
                "output exceeds {MAX_WASM_PAYLOAD_BYTES} byte limit ({} bytes)",
                encoded.len()
            ),
        ));
    }
    encoded
}

fn err_json(error: &TurnPolicyError) -> String {
    const FALLBACK: &str = r#"{"ok":false,"error":{"code":"payload_too_large","message":"error output exceeded 65536 byte limit"}}"#;
    let encoded = serde_json::to_string(&ErrEnvelope { ok: false, error })
        .unwrap_or_else(|_| FALLBACK.to_string());
    if encoded.len() > MAX_WASM_PAYLOAD_BYTES {
        FALLBACK.to_string()
    } else {
        encoded
    }
}

fn parse_request<T: for<'de> Deserialize<'de>>(raw: &str) -> Result<T, TurnPolicyError> {
    check_input_size(raw)?;
    let value = parse_unique_json(raw)?;
    serde_json::from_value(value)
        .map_err(|_| TurnPolicyError::new("invalid_request", "invalid request payload"))
}

fn load_mapping(
    harness_id: &str,
    mapping_json: Option<&str>,
) -> Result<tixology_config_core::HarnessMapping, TurnPolicyError> {
    match mapping_json {
        Some(raw) => validate_harness_mapping_json(raw).map_err(Into::into),
        None => default_harness_mapping(harness_id),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBriefRequest {
    envelope: Value,
    project: String,
    ticket: String,
    generation: Generation,
    revision: u64,
}

#[derive(Serialize)]
struct VerifyBriefResponse {
    sha256: String,
    rendered: String,
}

pub fn verify_execution_brief_json(raw: &str) -> String {
    let result = (|| -> Result<VerifyBriefResponse, TurnPolicyError> {
        let req: VerifyBriefRequest = parse_request(raw)?;
        let wire = verify_envelope(
            &req.envelope,
            &req.project,
            &req.ticket,
            &req.generation,
            req.revision,
        )?;
        let sha256 = req
            .envelope
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let rendered = brief_content(&sha256, &wire)?;
        Ok(VerifyBriefResponse { sha256, rendered })
    })();
    match result {
        Ok(data) => ok_json(&data),
        Err(err) => err_json(&err),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvaluatePathPolicyRequest {
    ledger: LedgerState,
    access: ToolAccess,
    #[serde(default)]
    event_id: Option<String>,
    policy_response: Value,
    project: String,
    ticket: String,
    revision: u64,
    #[serde(default)]
    include_declared_revision_paths: bool,
    ack_token: String,
    #[serde(default)]
    host: Option<String>,
}

#[derive(Serialize)]
struct EvaluatePathPolicyResponse {
    output: Value,
    ledger: LedgerState,
}

pub fn evaluate_path_policy_json(raw: &str) -> String {
    let result = (|| -> Result<EvaluatePathPolicyResponse, TurnPolicyError> {
        let mut req: EvaluatePathPolicyRequest = parse_request(raw)?;
        let parsed: PolicyCheckResult = validate_policy_response(
            &req.policy_response,
            &req.project,
            &req.ticket,
            req.revision,
            &req.access.paths,
            req.include_declared_revision_paths,
        )?;
        let output = evaluate_tool_check(
            &mut req.ledger,
            &req.access,
            req.event_id.as_deref(),
            &parsed,
            &req.ack_token,
            req.host.as_deref(),
        )?;
        Ok(EvaluatePathPolicyResponse {
            output,
            ledger: req.ledger,
        })
    })();
    match result {
        Ok(data) => ok_json(&data),
        Err(err) => err_json(&err),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClassifyToolAccessRequest {
    harness_id: String,
    #[serde(default)]
    harness_mapping_json: Option<String>,
    event: Value,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Serialize)]
struct ClassifyToolAccessResponse {
    access: Option<ToolAccess>,
}

pub fn classify_tool_access_json(raw: &str) -> String {
    let result = (|| -> Result<ClassifyToolAccessResponse, TurnPolicyError> {
        let req: ClassifyToolAccessRequest = parse_request(raw)?;
        let mapping = load_mapping(&req.harness_id, req.harness_mapping_json.as_deref())?;
        let Some(raw_access) = classify_tool_event(&req.event, &mapping) else {
            return Ok(ClassifyToolAccessResponse { access: None });
        };
        let (paths, escaped) = if raw_access.workdir_invalid {
            (BTreeSet::new(), true)
        } else {
            let root = req.cwd.as_deref().unwrap_or("");
            if let Some(ref wd) = raw_access.workdir {
                let (wd_rel, wd_esc) = normalize_pure_paths(root, std::slice::from_ref(wd));
                if wd_esc && wd != "." && wd != root {
                    (BTreeSet::new(), true)
                } else {
                    let prefix = wd_rel.iter().next().map(String::as_str).unwrap_or("");
                    let joined: Vec<String> = raw_access
                        .paths
                        .iter()
                        .map(|p| {
                            if p.starts_with('/') || prefix.is_empty() {
                                p.clone()
                            } else {
                                format!("{prefix}/{p}")
                            }
                        })
                        .collect();
                    normalize_pure_paths(root, &joined)
                }
            } else {
                normalize_pure_paths(root, &raw_access.paths)
            }
        };
        Ok(ClassifyToolAccessResponse {
            access: Some(ToolAccess {
                kind: raw_access.kind,
                paths,
                unknown: raw_access.unknown || escaped,
            }),
        })
    })();
    match result {
        Ok(data) => ok_json(&data),
        Err(err) => err_json(&err),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleGuidanceRequest {
    role: String,
    #[serde(default)]
    task: Option<String>,
    #[serde(default)]
    proposal: Option<String>,
    #[serde(default)]
    ontology: Option<(String, String)>,
    #[serde(default)]
    review_turn: Option<String>,
}

#[derive(Serialize)]
struct RoleGuidanceResponse {
    guidance: String,
}

pub fn project_role_guidance_json(raw: &str) -> String {
    let result = (|| -> Result<RoleGuidanceResponse, TurnPolicyError> {
        let req: RoleGuidanceRequest = parse_request(raw)?;
        let role = WorkflowRole::parse(&req.role)?;
        let guidance = next_information(&RoleGuidanceInput {
            role,
            task: req.task,
            proposal: req.proposal,
            ontology: req.ontology,
            review_turn: req.review_turn,
        })?;
        Ok(RoleGuidanceResponse { guidance })
    })();
    match result {
        Ok(data) => ok_json(&data),
        Err(err) => err_json(&err),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolveHookEventRequest {
    harness_id: String,
    #[serde(default)]
    harness_mapping_json: Option<String>,
    event: Value,
}

pub fn resolve_hook_event_json(raw: &str) -> String {
    let result = (|| -> Result<crate::path_policy::NormalizedHookEvent, TurnPolicyError> {
        let req: ResolveHookEventRequest = parse_request(raw)?;
        let mapping = load_mapping(&req.harness_id, req.harness_mapping_json.as_deref())?;
        resolve_hook_event(&mapping, &req.event)
    })();
    match result {
        Ok(data) => ok_json(&data),
        Err(err) => err_json(&err),
    }
}
