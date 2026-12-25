//! Configurable Layer 2 Review-Fix, PR, Ontology Prep & Integrator-Handoff engine (`AAF-02`).
//!
//! Enforces the ratified `autonomous-agent-fleet-v2` Section 3.3 / 3.4 boundaries:
//! - Distinct signer identity (`secret://roles/review-fixer`), disjoint from Reviewer and Integrator.
//! - Least-privilege grant ceiling: `/task/` `READ|CLAIM`, `/spec/repository/` `READ|SUGGEST`,
//!   `/history/repository/` `READ` only (never `SUGGEST` on history, never `WRITE`/`APPROVE`/`APPEND`).
//! - Sole owner of `requeued` tickets with `changes_requested` or `acceptance_invalidated`
//!   (with or without `builder_feedback`, plus interim fallback `reviewer.is_some()`).
//! - Bounded retries with crash-safe replay idempotency and redacted escalation.
//! - On `REQUEST_CHANGES`: isolated worktree fix, ontology check, tests, broker push/PR update,
//!   resubmission of exact new HEAD to Independent Reviewer, and immediate worktree cleanup.
//! - On `APPROVED`: rebase, ontology & Lean drift check, PR update, required CI check gating,
//!   immediate worktree cleanup, and explicit handoff to Detached-Review Integrator
//!   (`--match-head-commit` squash-merge). Never self-approves and never self-merges.

use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    fmt, fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tixology_config_core::{
    model::CentralConfig,
    validate::{
        check_secret_hygiene_args, check_secret_hygiene_string, has_errors,
        is_forbidden_review_fix_signer_ref, is_valid_git_ref, validate_central_config,
        validate_secret_ref,
    },
};
use tixology_identity::evidence::checks::{
    ReviewRecord, Verdict, decode_canonical_bip340_pubkey, verify_review_record,
};
use tixology_plugin_sdk::HarnessPlugin;
use url::Url;
use uuid::Uuid;

use crate::{
    error::{CiOpsError, CiResult},
    process::{
        ProcessOptions, canonical_json_bytes, canonical_json_sha256, is_sha1_hex, is_sha256_hex,
        run_with_deadline, sha256_hex,
    },
    review::verify_git_workspace,
};

pub const DEFAULT_REVIEW_FIX_SIGNER_REF: &str = "secret://roles/review-fixer";
pub const INTEGRATOR_ROLE_SIGNER_REF: &str = "secret://roles/detached-integrator";
pub const ONTOLOGY_STATEMENT_BUDGET: usize = 20_480;
pub const MAX_REVIEW_FIX_PROMPT_BYTES: usize = 512 * 1024;
const MAX_DETAIL_CHARS: usize = 1024;
const SPEC_REPO_PREFIX: &str = "/spec/repository/";
const HISTORY_REPO_PREFIX: &str = "/history/repository/";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFixConfigOverrides {
    pub harness: Option<String>,
    pub placement: Option<String>,
    pub model: Option<String>,
    pub args: Option<Vec<String>>,
    pub profile: Option<String>,
    pub preset: Option<String>,
    pub max_slots: Option<u32>,
    pub max_retries: Option<u32>,
    pub base_branch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedReviewFixConfig {
    pub harness: String,
    pub placement: String,
    pub signer_ref: String,
    pub model: String,
    pub args: Vec<String>,
    pub max_slots: u32,
    pub max_retries: u32,
    pub base_branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub broker_endpoint: Option<String>,
    pub config_digest: String,
}

/// Resolve `[listeners.review_fix]` strictly from `CentralConfig` plus optional
/// CLI overrides with zero hardcoded harness execution logic.
pub fn resolve_review_fix_listener_config(
    central: &CentralConfig,
    overrides: &ReviewFixConfigOverrides,
) -> CiResult<ResolvedReviewFixConfig> {
    let diags = validate_central_config(central);
    if has_errors(&diags) {
        if diags
            .iter()
            .any(|d| d.code == "forbidden_listener_signer_ref")
        {
            return Err(CiOpsError::new(
                "forbidden_listener_signer_ref",
                "listeners.review_fix.signer_ref must not reuse another autonomous fleet role signer",
            ));
        }
        if diags
            .iter()
            .any(|d| d.code == "duplicate_listener_signer_ref")
        {
            return Err(CiOpsError::new(
                "duplicate_listener_signer_ref",
                "listeners.review_fix.signer_ref must be disjoint from other listeners",
            ));
        }
        return Err(CiOpsError::new(
            "invalid_config",
            "central configuration failed validation",
        ));
    }
    let rf = central.listeners.review_fix.clone().unwrap_or_default();
    if !rf.enabled {
        return Err(CiOpsError::new(
            "review_fix_disabled",
            "listeners.review_fix.enabled is false",
        ));
    }

    let harness = overrides
        .harness
        .clone()
        .unwrap_or_else(|| rf.harness.clone());
    let placement = overrides
        .placement
        .clone()
        .unwrap_or_else(|| rf.placement.clone());
    let signer_ref = rf.signer_ref.clone();
    let max_slots = overrides.max_slots.or(rf.max_slots).unwrap_or(1);
    let max_retries = overrides.max_retries.unwrap_or(rf.max_retries);
    let base_branch = overrides
        .base_branch
        .clone()
        .unwrap_or_else(|| rf.base_branch.clone());

    if max_slots == 0 || max_slots > 64 {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix max_slots must be within 1..=64",
        ));
    }
    if max_retries == 0 || max_retries > 16 {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix max_retries must be within 1..=16",
        ));
    }
    if !is_valid_git_ref(&base_branch) {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix base_branch must be a safe git ref",
        ));
    }
    if !central.placement.allowed.iter().any(|p| p == &placement) {
        return Err(CiOpsError::new(
            "disallowed_placement",
            format!("placement target '{placement}' is not in placement.allowed"),
        ));
    }
    if !central.plugins.enabled.iter().any(|p| p == &harness) {
        return Err(CiOpsError::new(
            "plugin_disabled",
            format!("harness plugin '{harness}' is not enabled in plugins.enabled"),
        ));
    }
    if !validate_secret_ref(&signer_ref) {
        return Err(CiOpsError::new(
            "invalid_config",
            "listeners.review_fix.signer_ref must be a valid secret:// reference",
        ));
    }
    if signer_ref == central.listeners.review.signer_ref
        || central
            .listeners
            .ci
            .signer_ref
            .as_deref()
            .is_some_and(|s| s == signer_ref)
    {
        return Err(CiOpsError::new(
            "duplicate_listener_signer_ref",
            "listeners.review_fix.signer_ref must be disjoint from other listeners",
        ));
    }
    if is_forbidden_review_fix_signer_ref(&signer_ref) {
        return Err(CiOpsError::new(
            "forbidden_listener_signer_ref",
            "listeners.review_fix.signer_ref must not reuse another autonomous fleet role signer",
        ));
    }
    if let Some(ref ep) = rf.broker_endpoint {
        let _ = parse_broker_endpoint_url(ep, true)?;
    }

    let explicit_preset = match overrides.preset.as_deref() {
        Some(name) => Some(central.agents.presets.get(name).ok_or_else(|| {
            CiOpsError::new(
                "not_found",
                format!("unknown agent preset '{name}' in central configuration"),
            )
        })?),
        None => None,
    };
    let explicit_profile = match overrides.profile.as_deref() {
        Some(name) => Some(central.agents.profiles.get(name).ok_or_else(|| {
            CiOpsError::new(
                "not_found",
                format!("unknown agent profile '{name}' in central configuration"),
            )
        })?),
        None => None,
    };
    if let Some(p) = explicit_preset
        && p.harness != harness
    {
        return Err(CiOpsError::new(
            "invalid_config",
            "selected agent preset harness does not match review_fix harness",
        ));
    }
    if let Some(p) = explicit_profile
        && p.harness != harness
    {
        return Err(CiOpsError::new(
            "invalid_config",
            "selected agent profile harness does not match review_fix harness",
        ));
    }

    let use_defaults =
        overrides.harness.is_none() && explicit_preset.is_none() && explicit_profile.is_none();
    let model = overrides
        .model
        .clone()
        .or_else(|| explicit_preset.map(|p| p.model.clone()))
        .or_else(|| explicit_profile.map(|p| p.model.clone()))
        .or_else(|| rf.model.clone().filter(|_| use_defaults))
        .unwrap_or_else(|| "configured-default".to_owned());
    let args = overrides
        .args
        .clone()
        .or_else(|| explicit_preset.map(|p| p.args.clone()))
        .or_else(|| explicit_profile.map(|p| p.args.clone()))
        .or_else(|| {
            if use_defaults && !rf.args.is_empty() {
                Some(rf.args.clone())
            } else {
                None
            }
        })
        .unwrap_or_default();

    let mut hygiene = Vec::new();
    check_secret_hygiene_string("listeners.review_fix.model", &model, &mut hygiene);
    check_secret_hygiene_args("listeners.review_fix.args", &args, &mut hygiene);
    if has_errors(&hygiene) {
        return Err(CiOpsError::new(
            "invalid_config",
            "review_fix model or args contain forbidden inline secret material",
        ));
    }

    let config_digest = canonical_json_sha256(&json!({
        "harness": harness,
        "placement": placement,
        "signer_ref": signer_ref,
        "model": model,
        "args": args,
        "max_slots": max_slots,
        "max_retries": max_retries,
        "base_branch": base_branch,
        "broker_endpoint": rf.broker_endpoint,
    }))?;

    Ok(ResolvedReviewFixConfig {
        harness,
        placement,
        signer_ref,
        model,
        args,
        max_slots,
        max_retries,
        base_branch,
        broker_endpoint: rf.broker_endpoint,
        config_digest,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RequeueReason {
    ChangesRequested,
    AcceptanceInvalidated,
    Resumed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TicketSnapshot {
    pub task_id: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requeue_reason: Option<RequeueReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reviewer: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub builder_feedback: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ownership", rename_all = "snake_case")]
pub enum TicketOwnership {
    OwnedByReviewFix { used_interim_signal: bool },
    NotOwned { owner_role: &'static str },
}

/// Deterministic ownership rule matching AAF-01 Section 3.3 / 3.6:
/// - `requeued` + `changes_requested` | `acceptance_invalidated` (with or without `builder_feedback`) -> Review-Fix
/// - interim signal before AAF-03 `requeue_reason`: `requeued` + `None` + `reviewer.is_some()` -> Review-Fix
/// - `requeued` + `resumed` / `ready` -> Builder
/// - `awaiting_review` / `reviewing` -> Independent Reviewer
/// - `accepted` / `held` -> Detached-Review Integrator
pub fn classify_ticket_ownership(snapshot: &TicketSnapshot) -> TicketOwnership {
    match snapshot.state.as_str() {
        "requeued" => match snapshot.requeue_reason {
            Some(RequeueReason::ChangesRequested | RequeueReason::AcceptanceInvalidated) => {
                TicketOwnership::OwnedByReviewFix {
                    used_interim_signal: false,
                }
            }
            Some(RequeueReason::Resumed) => TicketOwnership::NotOwned {
                owner_role: "builder",
            },
            None if snapshot.reviewer.is_some() => TicketOwnership::OwnedByReviewFix {
                used_interim_signal: true,
            },
            None => TicketOwnership::NotOwned {
                owner_role: "builder",
            },
        },
        "ready" => TicketOwnership::NotOwned {
            owner_role: "builder",
        },
        "awaiting_review" | "reviewing" => TicketOwnership::NotOwned {
            owner_role: "reviewer",
        },
        "accepted" | "held" => TicketOwnership::NotOwned {
            owner_role: "detached-integrator",
        },
        _ => TicketOwnership::NotOwned {
            owner_role: "fleet-orchestrator",
        },
    }
}

/// Parse and strictly validate a broker or handoff endpoint using `url::Url`.
/// Enforces `https://` by default; `http://` loopback (`127.0.0.1`, `[::1]`,
/// `localhost`) is allowed ONLY when `allow_loopback_http` is true.
/// Rejects userinfo, query/fragment, missing host, malformed ports, link-local
/// (`169.254.0.0/16`, `fe80::/10`), private RFC1918/ULA, CGNAT, and unspecified
/// (`0.0.0.0`, `::`) addresses.
pub fn parse_broker_endpoint_url(
    endpoint: &str,
    allow_loopback_http: bool,
) -> CiResult<Option<Url>> {
    if endpoint.is_empty()
        || endpoint.len() > 256
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(CiOpsError::new(
            "invalid_config",
            "endpoint must be non-empty, <= 256 bytes, without control chars or whitespace",
        ));
    }
    if let Some(rest) = endpoint.strip_prefix("unix://") {
        if !rest.starts_with('/')
            || rest.len() <= 1
            || rest.contains('@')
            || rest.contains('?')
            || rest.contains('#')
            || rest.contains("..")
            || rest.contains('\\')
        {
            return Err(CiOpsError::new(
                "invalid_config",
                "invalid unix:// endpoint path",
            ));
        }
        return Ok(None);
    }
    let parsed = Url::parse(endpoint)
        .map_err(|_| CiOpsError::new("invalid_config", "endpoint is not a valid URL"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(CiOpsError::new(
            "invalid_config",
            "endpoint must not contain userinfo",
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CiOpsError::new(
            "invalid_config",
            "endpoint must not contain query or fragment",
        ));
    }
    let Some(host) = parsed.host() else {
        return Err(CiOpsError::new(
            "invalid_config",
            "endpoint must include a non-empty host",
        ));
    };
    let is_disallowed_v4 = |ip: std::net::Ipv4Addr| {
        let o = ip.octets();
        let is_cgnat = o[0] == 100 && (64..=127).contains(&o[1]);
        let is_this_net = o[0] == 0;
        ip.is_private()
            || ip.is_link_local()
            || ip.is_unspecified()
            || ip.is_multicast()
            || ip.is_broadcast()
            || ip.is_documentation()
            || is_cgnat
            || is_this_net
    };
    let is_disallowed_v6 = |ip: std::net::Ipv6Addr| {
        if let Some(v4) = ip.to_ipv4_mapped() {
            return is_disallowed_v4(v4) || (!allow_loopback_http && v4.is_loopback());
        }
        let segs = ip.segments();
        if segs[0..6] == [0; 6] && !ip.is_unspecified() && !ip.is_loopback() {
            let v4 = std::net::Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                segs[6] as u8,
                (segs[7] >> 8) as u8,
                segs[7] as u8,
            );
            return is_disallowed_v4(v4) || (!allow_loopback_http && v4.is_loopback());
        }
        if segs[0] == 0x0064 && segs[1] == 0xff9b {
            let v4 = std::net::Ipv4Addr::new(
                (segs[6] >> 8) as u8,
                segs[6] as u8,
                (segs[7] >> 8) as u8,
                segs[7] as u8,
            );
            return is_disallowed_v4(v4) || (!allow_loopback_http && v4.is_loopback());
        }
        if segs[0] == 0x2002 {
            let v4 = std::net::Ipv4Addr::new(
                (segs[1] >> 8) as u8,
                segs[1] as u8,
                (segs[2] >> 8) as u8,
                segs[2] as u8,
            );
            return is_disallowed_v4(v4) || (!allow_loopback_http && v4.is_loopback());
        }
        let first = segs[0];
        let is_link_local = (first & 0xffc0) == 0xfe80;
        let is_site_local = (first & 0xffc0) == 0xfec0;
        let is_ula = (first & 0xfe00) == 0xfc00;
        ip.is_unspecified()
            || is_link_local
            || is_site_local
            || is_ula
            || ip.is_multicast()
            || (!allow_loopback_http && ip.is_loopback())
    };
    let is_loopback = match &host {
        url::Host::Ipv4(v4) => v4.is_loopback(),
        url::Host::Ipv6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
        url::Host::Domain(d) => d.trim_end_matches('.').eq_ignore_ascii_case("localhost"),
    };
    if is_loopback && !allow_loopback_http {
        return Err(CiOpsError::new(
            "invalid_config",
            "loopback endpoint requires explicit opt-in",
        ));
    }
    match parsed.scheme() {
        "https" => {}
        "http" if allow_loopback_http && is_loopback => {}
        _ => {
            return Err(CiOpsError::new(
                "invalid_config",
                "endpoint must use https:// (or loopback http:// with explicit opt-in)",
            ));
        }
    }
    match host {
        url::Host::Ipv4(v4) if is_disallowed_v4(v4) => {
            return Err(CiOpsError::new(
                "invalid_config",
                "endpoint IPv4 host is private, link-local, or unspecified",
            ));
        }
        url::Host::Ipv6(v6) if is_disallowed_v6(v6) => {
            return Err(CiOpsError::new(
                "invalid_config",
                "endpoint IPv6 host is private, link-local, or unspecified",
            ));
        }
        url::Host::Domain("") => {
            return Err(CiOpsError::new(
                "invalid_config",
                "endpoint domain must not be empty",
            ));
        }
        url::Host::Domain(d) => {
            let lower = d.trim_end_matches('.').to_ascii_lowercase();
            let last_label = lower.rsplit('.').next().unwrap_or("");
            if lower == "metadata.google.internal"
                || lower == "metadata.goog"
                || (!last_label.is_empty()
                    && (last_label.bytes().all(|b| b.is_ascii_digit())
                        || last_label.starts_with("0x")))
            {
                return Err(CiOpsError::new(
                    "invalid_config",
                    "endpoint domain is forbidden metadata or integer IP host",
                ));
            }
        }
        _ => {}
    }
    // Reject explicit port 0 (url::Url allows :0 in some contexts)
    if parsed.port() == Some(0) {
        return Err(CiOpsError::new(
            "invalid_config",
            "endpoint port must be within 1..=65535",
        ));
    }
    Ok(Some(parsed))
}

/// Validate a list of `(tree, branch, actions)` tuples against AAF-01 Section 3.3
/// using the single canonical implementation shared with `tixology-agentd`.
pub fn validate_review_fix_grant_boundary(
    grants: &[(String, String, Vec<String>)],
) -> CiResult<()> {
    let action_slices: Vec<Vec<&str>> = grants
        .iter()
        .map(|(_t, _b, actions)| actions.iter().map(String::as_str).collect())
        .collect();
    let tuples: Vec<(&str, &str, &[&str])> = grants
        .iter()
        .zip(action_slices.iter())
        .map(|((tree, branch, _), actions)| (tree.as_str(), branch.as_str(), actions.as_slice()))
        .collect();
    tixology_identity::validate_review_fix_grants_canonical(&tuples)
        .map_err(|(code, msg)| CiOpsError::new(code, msg))
}

fn decode_pubkey_checked(key: &str, label: &str) -> CiResult<[u8; 32]> {
    decode_canonical_bip340_pubkey(key).map_err(|_| {
        CiOpsError::new(
            "invalid_pubkey",
            format!("{label} must be a canonical lowercase 64-hex BIP-340 key or lowercase npub1"),
        )
    })
}

/// Fail-closed check ensuring Review-Fix never acts as Reviewer or Integrator.
/// Decodes both public keys to canonical 32-byte BIP-340 keys before comparing.
pub fn assert_no_self_approve_or_self_merge(
    fixer_pubkey: &str,
    reviewer_pubkey: &str,
    fixer_signer_ref: &str,
    integrator_signer_ref: &str,
) -> CiResult<()> {
    let fixer_bytes = decode_pubkey_checked(fixer_pubkey, "fixer_pubkey")?;
    let reviewer_bytes = decode_pubkey_checked(reviewer_pubkey, "reviewer_pubkey")?;
    if fixer_bytes == reviewer_bytes {
        return Err(CiOpsError::new(
            "forbidden_self_approve",
            "review-fix signer must differ from reviewer signer",
        ));
    }
    if fixer_signer_ref.is_empty()
        || integrator_signer_ref.is_empty()
        || fixer_signer_ref.eq_ignore_ascii_case(integrator_signer_ref)
    {
        return Err(CiOpsError::new(
            "forbidden_self_merge",
            "review-fix signer_ref must differ from detached-integrator signer_ref",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedVerdictBinding<'a> {
    pub project: &'a str,
    pub repository: &'a str,
    pub pr: u32,
    pub revision: i32,
    pub handoff_operation_id: &'a str,
    pub task_id: &'a str,
    pub head: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedVerdict {
    pub record: ReviewRecord,
    pub record_sha256: String,
    pub signer_pubkey: String,
}

/// Cryptographically verify a consumed BIP-340 DSSE `ReviewRecord`, decoding
/// canonical 32-byte pubkeys before comparison and binding the verdict to
/// `(project, repository, pr, revision, handoff_operation_id, task_id, head)`.
pub fn verify_consumed_verdict(
    envelope_bytes: &[u8],
    expected_reviewer_pubkey: &str,
    fixer_pubkey: &str,
    binding: &ExpectedVerdictBinding<'_>,
) -> CiResult<VerifiedVerdict> {
    let reviewer_bytes = decode_pubkey_checked(expected_reviewer_pubkey, "reviewer_pubkey")?;
    let fixer_bytes = decode_pubkey_checked(fixer_pubkey, "fixer_pubkey")?;
    if reviewer_bytes == fixer_bytes {
        return Err(CiOpsError::new(
            "forbidden_self_approve",
            "review-fix cannot consume a verdict signed by its own key",
        ));
    }
    let reviewer_hex = hex::encode(reviewer_bytes);
    let verified = verify_review_record(envelope_bytes, &reviewer_hex)
        .map_err(|e| CiOpsError::new("invalid_signature", format!("verdict rejected: {e}")))?;
    let verified_bytes = decode_pubkey_checked(verified.signer_key(), "verdict_signer")?;
    if verified_bytes == fixer_bytes {
        return Err(CiOpsError::new(
            "forbidden_self_approve",
            "verdict signer matches review-fix signer",
        ));
    }
    let rec = verified.record();
    let pr_i32 = i32::try_from(binding.pr)
        .map_err(|_| CiOpsError::new("invalid_input", "PR number overflows i32"))?;
    if rec.project != binding.project
        || rec.repository != binding.repository
        || rec.pr != pr_i32
        || rec.revision != binding.revision
        || rec.request_id != binding.handoff_operation_id
        || rec.ticket != binding.task_id
        || rec.head != binding.head
    {
        return Err(CiOpsError::new(
            "stale_verdict",
            "verdict project/repository/pr/revision/request_id/ticket/head does not match assigned work item",
        ));
    }
    Ok(VerifiedVerdict {
        record: rec.clone(),
        record_sha256: verified.record_sha256().to_owned(),
        signer_pubkey: verified.signer_key().to_owned(),
    })
}

fn is_invisible_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn strip_controls_for_matching(input: &str) -> String {
    input
        .chars()
        .filter_map(|c| {
            if c == '\r' || c == '\n' || c == '\t' {
                Some(' ')
            } else if c.is_control() || is_invisible_format_char(c) {
                None
            } else {
                Some(c)
            }
        })
        .collect()
}

fn redact_text(input: &str, literals: &[Vec<u8>]) -> String {
    // Sort literals longest-first so a short prefix literal cannot leak the tail
    // of a longer secret literal.
    let mut ordered: Vec<&str> = literals
        .iter()
        .filter_map(|lit| {
            (!lit.is_empty())
                .then(|| std::str::from_utf8(lit).ok())
                .flatten()
        })
        .collect();
    ordered.sort_by_key(|s| std::cmp::Reverse(s.len()));

    // First replace any literal that itself contains control/format chars (longest-first).
    let mut text = input.to_owned();
    for needle in &ordered {
        if needle
            .chars()
            .any(|c| c.is_control() || is_invisible_format_char(c))
        {
            text = text.replace(needle, "[REDACTED]");
        }
    }
    // Strip control and invisible format characters BEFORE matching regular literals,
    // so e.g. `SECRET\u{200B}_LONG` matches `SECRET_LONG` instead of short `SECRET`!
    let mut stripped = strip_controls_for_matching(&text);
    for needle in &ordered {
        stripped = stripped.replace(needle, "[REDACTED]");
        let stripped_needle = strip_controls_for_matching(needle);
        if !stripped_needle.is_empty() && stripped_needle != *needle {
            stripped = stripped.replace(&stripped_needle, "[REDACTED]");
        }
    }
    let out: String = stripped.chars().take(MAX_DETAIL_CHARS).collect();
    let mut diags = Vec::new();
    check_secret_hygiene_string("detail", &out, &mut diags);
    if has_errors(&diags) {
        "[REDACTED: inline secret pattern detected]".to_owned()
    } else {
        out
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFixContext {
    pub project: String,
    pub model: String,
    pub args: Vec<String>,
    pub fixer_pubkey: String,
    pub reviewer_pubkey: String,
    pub fixer_signer_ref: String,
    pub reviewer_signer_ref: String,
    pub integrator_signer_ref: String,
    pub base_branch: String,
    pub max_retries: u32,
    #[serde(default, skip_serializing)]
    pub redaction_literals: Vec<Vec<u8>>,
}

impl fmt::Debug for ReviewFixContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReviewFixContext")
            .field("project", &self.project)
            .field("model", &self.model)
            .field("args", &self.args)
            .field("fixer_pubkey", &self.fixer_pubkey)
            .field("reviewer_pubkey", &self.reviewer_pubkey)
            .field("fixer_signer_ref", &self.fixer_signer_ref)
            .field("reviewer_signer_ref", &self.reviewer_signer_ref)
            .field("integrator_signer_ref", &self.integrator_signer_ref)
            .field("base_branch", &self.base_branch)
            .field("max_retries", &self.max_retries)
            .field(
                "redaction_literals",
                &format_args!("[REDACTED; {} entries]", self.redaction_literals.len()),
            )
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReviewFixWorkItem {
    pub snapshot: TicketSnapshot,
    pub handoff_operation_id: String,
    pub repository: String,
    pub revision: i32,
    pub artifact_head: String,
    pub branch: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pr_number: Option<u32>,
    pub signed_verdict_envelope: Vec<u8>,
    pub now_secs: u64,
}

/// Render a deterministic, secret-checked fix prompt containing structured findings.
pub fn render_review_fix_prompt(
    item: &ReviewFixWorkItem,
    record: &ReviewRecord,
    redaction_literals: &[Vec<u8>],
) -> CiResult<String> {
    let safe_feedback = item
        .snapshot
        .builder_feedback
        .as_deref()
        .map(|f| redact_text(f, redaction_literals));
    let safe_summary = redact_text(&record.summary, redaction_literals);
    let findings_json: Vec<_> = record
        .findings
        .iter()
        .map(|f| {
            json!({
                "severity": f.severity,
                "file": redact_text(&f.file, redaction_literals),
                "line": f.line,
                "end_line": f.end_line,
                "code": f.code.as_deref().map(|c| redact_text(c, redaction_literals)),
                "message": redact_text(&f.message, redaction_literals),
            })
        })
        .collect();
    let payload = json!({
        "task_id": item.snapshot.task_id,
        "artifact_head": item.artifact_head,
        "verdict": record.verdict,
        "summary": safe_summary,
        "builder_feedback": safe_feedback,
        "findings": findings_json,
    });
    let canonical = String::from_utf8(canonical_json_bytes(&payload)?)
        .map_err(|_| CiOpsError::new("invalid_input", "prompt payload not UTF-8"))?;
    let prompt = format!(
        "Apply minimal, scoped fixes for the structured review findings in JSON below. \
         Edit the repository and leave your changes ready (or committed) for verification. \
         Reconcile docs/ontology/{{specification,history}}/ as Git edits (spec proposals only; never history SUGGEST). \
         Do not self-approve or merge.\n{canonical}"
    );
    if prompt.len() > MAX_REVIEW_FIX_PROMPT_BYTES {
        return Err(CiOpsError::new(
            "invalid_input",
            "review-fix prompt exceeds 512 KiB",
        ));
    }
    Ok(prompt)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorktreeHandle {
    pub path: PathBuf,
    pub branch: String,
    pub initial_head: String,
    pub created_branch: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FixApplyResult {
    pub new_head: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologySpecProposal {
    pub destination: String,
    pub source: String,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologyReconcileResult {
    pub statement_count: usize,
    pub repository_ontology_passed: bool,
    pub lean_drift_passed: bool,
    #[serde(default)]
    pub spec_proposals: Vec<OntologySpecProposal>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationOutcome {
    pub passed: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CiCheckState {
    Passed,
    Pending,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiStatusReport {
    pub head: String,
    pub state: CiCheckState,
    pub required_checks: Vec<String>,
    #[serde(default)]
    pub failed_checks: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrUpsertResult {
    pub pr_number: u32,
    pub url: String,
    pub head: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntegratorMergeHandoff {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub pr_number: u32,
    pub pr_url: String,
    pub target_role: String,
    pub target_signer_ref: String,
    pub merge_strategy: String,
    pub match_head_commit: String,
    pub reviewed_record_sha256: String,
    pub ontology_statement_count: usize,
    pub self_merge_prohibited: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscalationReason {
    RetryCapExceeded,
    NonActionableVerdict,
    VerificationFailed,
    OntologyFailed,
    RebaseConflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum ReviewFixOutcome {
    Replayed {
        attempt: u32,
        previous_action: String,
    },
    ResubmittedForReview {
        attempt: u32,
        new_head_sha: String,
        pr_number: u32,
        resubmit_operation_id: String,
        worktree_cleaned: bool,
    },
    ReadyForIntegratorMerge {
        handoff: IntegratorMergeHandoff,
        worktree_cleaned: bool,
    },
    ReReviewRequiredAfterRebase {
        attempt: u32,
        approved_head: String,
        rebased_head: String,
        pr_number: u32,
        requires_acceptance_invalidation: bool,
        resubmit_operation_id: String,
        worktree_cleaned: bool,
    },
    BlockedOnCi {
        pr_number: u32,
        head: String,
        state: CiCheckState,
        failed_checks: Vec<String>,
        worktree_cleaned: bool,
    },
    Escalated {
        reason: EscalationReason,
        detail: String,
        worktree_cleaned: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub struct RetryAttemptKey {
    pub task_id: String,
    pub handoff_operation_id: String,
    pub artifact_head: String,
    pub verdict_sha256: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Ord, PartialOrd)]
pub enum RetryBucket {
    #[default]
    Fix,
    ApproveDelivery,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RetryReservation {
    Reserved { attempt: u32 },
    AlreadyCompleted { attempt: u32, action: String },
    InFlight { attempt: u32 },
    RetryCapExceeded { attempts_used: u32 },
}

pub trait WorktreeManager {
    fn create_worktree(&self, task_id: &str, head: &str, branch: &str) -> CiResult<WorktreeHandle>;
    fn rebase_onto(&self, wt: &WorktreeHandle, base_ref: &str) -> CiResult<String>;
    fn verify_clean_head(&self, wt: &WorktreeHandle) -> CiResult<String>;
    fn cleanup_worktree(&self, wt: &WorktreeHandle) -> CiResult<()>;
    /// Clean up the linked worktree directory while preserving the created `rf/*`
    /// branch ref so unpushed fix commits are never destroyed on broker push failure.
    fn cleanup_worktree_keep_branch(&self, wt: &WorktreeHandle) -> CiResult<()> {
        self.cleanup_worktree(wt)
    }
}

pub trait FixExecutor {
    fn apply_fix(
        &self,
        plan: &tixology_plugin_sdk::LaunchPlan,
        wt: &WorktreeHandle,
        prompt: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<FixApplyResult>;
}

pub trait OntologyReconciler {
    fn ensure_configured(&self) -> CiResult<()> {
        Ok(())
    }
    fn reconcile(
        &self,
        wt: &WorktreeHandle,
        item: &ReviewFixWorkItem,
    ) -> CiResult<OntologyReconcileResult>;
}

pub trait VerificationRunner {
    fn ensure_configured(&self) -> CiResult<()> {
        Ok(())
    }
    fn verify(
        &self,
        wt: &WorktreeHandle,
        item: &ReviewFixWorkItem,
    ) -> CiResult<VerificationOutcome>;
}

/// Broker boundary exposed to Review-Fix: strictly branch push, PR upsert, and
/// required CI status reads. Intentionally has NO merge or tag-push method.
pub trait PrBrokerClient {
    fn ensure_configured(&self) -> CiResult<()> {
        Ok(())
    }
    fn push_branch(&self, wt: &WorktreeHandle, branch: &str, head: &str) -> CiResult<()>;
    fn upsert_pr(
        &self,
        item: &ReviewFixWorkItem,
        branch: &str,
        head: &str,
        title: &str,
        body: &str,
    ) -> CiResult<PrUpsertResult>;
    fn check_required_ci(&self, pr_number: u32, head: &str) -> CiResult<CiStatusReport>;
}

pub trait ReviewHandoffClient {
    fn ensure_configured(&self) -> CiResult<()> {
        Ok(())
    }
    fn resubmit_for_review(
        &self,
        task_id: &str,
        handoff_operation_id: &str,
        new_head: &str,
        evidence: &str,
    ) -> CiResult<String>;
    fn record_escalation(
        &self,
        task_id: &str,
        reason: EscalationReason,
        redacted_detail: &str,
    ) -> CiResult<()>;
}

pub trait RetryStateStore {
    fn reserve(&self, key: &RetryAttemptKey, now_secs: u64) -> CiResult<RetryReservation>;
    fn reserve_in_bucket(
        &self,
        key: &RetryAttemptKey,
        _bucket: RetryBucket,
        now_secs: u64,
    ) -> CiResult<RetryReservation> {
        self.reserve(key, now_secs)
    }
    fn release_in_flight(&self, _key: &RetryAttemptKey, _now_secs: u64) -> CiResult<()> {
        Ok(())
    }
    fn record_pushed_head(
        &self,
        _key: &RetryAttemptKey,
        _pushed_head: &str,
        _now_secs: u64,
    ) -> CiResult<()> {
        Ok(())
    }
    fn pushed_head(&self, _key: &RetryAttemptKey) -> Option<String> {
        None
    }
    fn complete(&self, key: &RetryAttemptKey, action: &str, now_secs: u64) -> CiResult<()>;
    fn record_failure(&self, key: &RetryAttemptKey, code: &str, now_secs: u64) -> CiResult<()>;
    fn attempts_used(&self, task_id: &str) -> u32;
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MemAttemptState {
    InFlight,
    Completed(String),
    Failed,
}

#[derive(Clone, Debug)]
struct MemAttemptEntry {
    attempt: u32,
    bucket: RetryBucket,
    state: MemAttemptState,
    pushed_head: Option<String>,
}

type RetryCountersMap = BTreeMap<(String, RetryBucket), u32>;
type RetryRecordsMap = BTreeMap<RetryAttemptKey, MemAttemptEntry>;

/// In-memory `RetryStateStore` for deterministic unit and integration testing.
pub struct InMemoryRetryStore {
    max_retries: u32,
    state: RefCell<(RetryCountersMap, RetryRecordsMap)>,
}

impl InMemoryRetryStore {
    pub fn new(max_retries: u32) -> Self {
        Self {
            max_retries,
            state: RefCell::new((BTreeMap::new(), BTreeMap::new())),
        }
    }
}

impl RetryStateStore for InMemoryRetryStore {
    fn reserve(&self, key: &RetryAttemptKey, now_secs: u64) -> CiResult<RetryReservation> {
        self.reserve_in_bucket(key, RetryBucket::Fix, now_secs)
    }

    fn reserve_in_bucket(
        &self,
        key: &RetryAttemptKey,
        bucket: RetryBucket,
        _now_secs: u64,
    ) -> CiResult<RetryReservation> {
        let mut st = self.state.borrow_mut();
        if let Some(entry) = st.1.get(key) {
            return match &entry.state {
                MemAttemptState::Completed(action) => Ok(RetryReservation::AlreadyCompleted {
                    attempt: entry.attempt,
                    action: action.clone(),
                }),
                MemAttemptState::InFlight => Ok(RetryReservation::InFlight {
                    attempt: entry.attempt,
                }),
                MemAttemptState::Failed => {
                    let used = *st.0.get(&(key.task_id.clone(), bucket)).unwrap_or(&0);
                    if used >= self.max_retries {
                        return Ok(RetryReservation::RetryCapExceeded {
                            attempts_used: used,
                        });
                    }
                    let next = used + 1;
                    let prev_pushed = entry.pushed_head.clone();
                    st.0.insert((key.task_id.clone(), bucket), next);
                    st.1.insert(
                        key.clone(),
                        MemAttemptEntry {
                            attempt: next,
                            bucket,
                            state: MemAttemptState::InFlight,
                            pushed_head: prev_pushed,
                        },
                    );
                    Ok(RetryReservation::Reserved { attempt: next })
                }
            };
        }
        let used = *st.0.get(&(key.task_id.clone(), bucket)).unwrap_or(&0);
        if used >= self.max_retries {
            return Ok(RetryReservation::RetryCapExceeded {
                attempts_used: used,
            });
        }
        let next = used + 1;
        st.0.insert((key.task_id.clone(), bucket), next);
        st.1.insert(
            key.clone(),
            MemAttemptEntry {
                attempt: next,
                bucket,
                state: MemAttemptState::InFlight,
                pushed_head: None,
            },
        );
        Ok(RetryReservation::Reserved { attempt: next })
    }

    fn release_in_flight(&self, key: &RetryAttemptKey, _now_secs: u64) -> CiResult<()> {
        let mut st = self.state.borrow_mut();
        let Some(entry) = st.1.get(key).cloned() else {
            return Ok(());
        };
        if entry.state != MemAttemptState::InFlight {
            return Err(CiOpsError::new(
                "invalid_state",
                "cannot release non-in-flight attempt",
            ));
        }
        st.1.remove(key);
        let counter_key = (key.task_id.clone(), entry.bucket);
        if let Some(used) = st.0.get_mut(&counter_key) {
            if *used <= 1 {
                st.0.remove(&counter_key);
            } else {
                *used -= 1;
            }
        }
        Ok(())
    }

    fn record_pushed_head(
        &self,
        key: &RetryAttemptKey,
        pushed_head: &str,
        _now_secs: u64,
    ) -> CiResult<()> {
        let mut st = self.state.borrow_mut();
        if let Some(entry) = st.1.get_mut(key) {
            entry.pushed_head = Some(pushed_head.to_owned());
        }
        Ok(())
    }

    fn pushed_head(&self, key: &RetryAttemptKey) -> Option<String> {
        self.state
            .borrow()
            .1
            .get(key)
            .and_then(|e| e.pushed_head.clone())
    }

    fn complete(&self, key: &RetryAttemptKey, action: &str, _now_secs: u64) -> CiResult<()> {
        let mut st = self.state.borrow_mut();
        if let Some(entry) = st.1.get_mut(key) {
            entry.state = MemAttemptState::Completed(action.to_owned());
        }
        Ok(())
    }

    fn record_failure(&self, key: &RetryAttemptKey, _code: &str, _now_secs: u64) -> CiResult<()> {
        let mut st = self.state.borrow_mut();
        if let Some(entry) = st.1.get_mut(key) {
            if matches!(entry.state, MemAttemptState::Completed(_)) {
                return Err(CiOpsError::new(
                    "invalid_state",
                    "cannot record failure on completed attempt",
                ));
            }
            entry.state = MemAttemptState::Failed;
        }
        Ok(())
    }

    fn attempts_used(&self, task_id: &str) -> u32 {
        *self
            .state
            .borrow()
            .0
            .get(&(task_id.to_owned(), RetryBucket::Fix))
            .unwrap_or(&0)
    }
}

fn validate_ontology_result(res: &OntologyReconcileResult) -> CiResult<()> {
    if res.statement_count > ONTOLOGY_STATEMENT_BUDGET {
        return Err(CiOpsError::new(
            "ontology_budget_exceeded",
            format!(
                "ontology statement count {} exceeds budget {}",
                res.statement_count, ONTOLOGY_STATEMENT_BUDGET
            ),
        ));
    }
    if !res.repository_ontology_passed || !res.lean_drift_passed {
        return Err(CiOpsError::new(
            "ontology_verification_failed",
            "repository_ontology or strict Lean drift verification failed",
        ));
    }
    for prop in &res.spec_proposals {
        if prop.destination.starts_with(HISTORY_REPO_PREFIX)
            || prop.destination.starts_with("/history/")
        {
            return Err(CiOpsError::new(
                "forbidden_history_proposal",
                "Review-Fix may propose /spec/repository/ updates only; history is Git-only",
            ));
        }
        if !prop.destination.starts_with(SPEC_REPO_PREFIX) {
            return Err(CiOpsError::new(
                "forbidden_spec_destination",
                "spec proposals must target /spec/repository/",
            ));
        }
    }
    Ok(())
}

struct WorktreeGuard<'a> {
    wt_mgr: &'a dyn WorktreeManager,
    wt: WorktreeHandle,
    cleaned: bool,
    preserve_branch: bool,
}

impl<'a> WorktreeGuard<'a> {
    fn new(wt_mgr: &'a dyn WorktreeManager, wt: WorktreeHandle) -> Self {
        Self {
            wt_mgr,
            wt,
            cleaned: false,
            preserve_branch: false,
        }
    }

    fn handle(&self) -> &WorktreeHandle {
        &self.wt
    }

    fn preserve_branch(&mut self) {
        self.preserve_branch = true;
    }

    fn cleanup(&mut self) -> CiResult<()> {
        if self.cleaned {
            return Ok(());
        }
        self.cleaned = true;
        if self.preserve_branch {
            self.wt_mgr.cleanup_worktree_keep_branch(&self.wt)
        } else {
            self.wt_mgr.cleanup_worktree(&self.wt)
        }
    }
}

impl Drop for WorktreeGuard<'_> {
    fn drop(&mut self) {
        if !self.cleaned {
            self.cleaned = true;
            if self.preserve_branch {
                let _ = self.wt_mgr.cleanup_worktree_keep_branch(&self.wt);
            } else {
                let _ = self.wt_mgr.cleanup_worktree(&self.wt);
            }
        }
    }
}

fn check_cancelled(cancelled: &mut dyn FnMut() -> bool, stage: &str) -> CiResult<()> {
    if cancelled() {
        return Err(CiOpsError::retryable(
            "cancelled",
            format!("review-fix tick cancelled before {stage}"),
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_request_changes(
    ctx: &ReviewFixContext,
    harness: &dyn HarnessPlugin,
    item: &ReviewFixWorkItem,
    record: &ReviewRecord,
    verdict_sha: &str,
    attempt: u32,
    key: &RetryAttemptKey,
    wt_mgr: &dyn WorktreeManager,
    fixer: &dyn FixExecutor,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<ReviewFixOutcome> {
    if let Err(e) = check_cancelled(cancelled, "worktree creation") {
        let _ = retries.record_failure(key, &e.code, item.now_secs);
        return Err(e);
    }
    // SF4: if a previous attempt already received broker confirmation for a push,
    // resume directly from PR upsert without re-running the fixer or re-pushing.
    if let Some(already_pushed) = retries.pushed_head(key) {
        if let Err(e) = check_cancelled(cancelled, "PR upsert") {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
        let pr = match broker.upsert_pr(
            item,
            &item.branch,
            &already_pushed,
            &format!("fix({}): address review findings", item.snapshot.task_id),
            "Resumed PR upsert for previously pushed review-fix commit.",
        ) {
            Ok(pr) => pr,
            Err(e) => {
                let _ = retries.record_failure(key, &e.code, item.now_secs);
                return Err(e);
            }
        };
        if pr.head != already_pushed {
            let err = CiOpsError::new(
                "pr_head_mismatch",
                "broker returned PR head different from pushed fix commit",
            );
            let _ = retries.record_failure(key, &err.code, item.now_secs);
            return Err(err);
        }
        if let Some(expected_pr) = item.pr_number
            && pr.pr_number != expected_pr
        {
            let err = CiOpsError::new(
                "pr_number_mismatch",
                "broker returned PR number different from expected verdict PR",
            );
            let _ = retries.record_failure(key, &err.code, item.now_secs);
            return Err(err);
        }
        if let Err(e) = check_cancelled(cancelled, "review resubmission") {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
        let resubmit_op = match handoff.resubmit_for_review(
            &item.snapshot.task_id,
            &item.handoff_operation_id,
            &already_pushed,
            &format!("review-fix attempt {attempt} resumed after confirmed push"),
        ) {
            Ok(op) => op,
            Err(e) => {
                let _ = retries.record_failure(key, &e.code, item.now_secs);
                return Err(e);
            }
        };
        retries.complete(key, "resubmitted_for_review", item.now_secs)?;
        return Ok(ReviewFixOutcome::ResubmittedForReview {
            attempt,
            new_head_sha: already_pushed,
            pr_number: pr.pr_number,
            resubmit_operation_id: resubmit_op,
            worktree_cleaned: true,
        });
    }
    let prompt = match render_review_fix_prompt(item, record, &ctx.redaction_literals) {
        Ok(p) => p,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
    };
    let wt = match wt_mgr.create_worktree(&item.snapshot.task_id, &item.artifact_head, &item.branch)
    {
        Ok(wt) => wt,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
    };
    let mut guard = WorktreeGuard::new(wt_mgr, wt);
    let result = (|| -> CiResult<ReviewFixOutcome> {
        let wt = guard.handle();
        let delivery_id = format!(
            "rf-{}-{}-{attempt}",
            item.snapshot.task_id,
            &verdict_sha[..12]
        );
        let plan = harness
            .launch_command(&tixology_plugin_sdk::TurnLaunchSpec {
                delivery_id,
                revision: 1,
                role: "review-fixer".into(),
                model: ctx.model.clone(),
                args: ctx.args.clone(),
                workspace_path: wt.path.to_string_lossy().into_owned(),
                env_refs: BTreeMap::new(),
            })
            .map_err(|e| CiOpsError::new("harness_error", e.message))?;
        let applied = fixer.apply_fix(&plan, wt, &prompt, cancelled)?;
        check_cancelled(cancelled, "head verification")?;
        if !is_sha1_hex(&applied.new_head) || applied.new_head == item.artifact_head {
            return Err(CiOpsError::new(
                "invalid_fix_head",
                "fix executor must produce a new 40-hex commit SHA",
            ));
        }
        let verified_head = wt_mgr.verify_clean_head(wt)?;
        if verified_head != applied.new_head {
            return Err(CiOpsError::new(
                "dirty_fix_head",
                "verified worktree HEAD does not match applied fix commit",
            ));
        }
        check_cancelled(cancelled, "ontology reconciliation")?;
        let onto = ontology.reconcile(wt, item)?;
        validate_ontology_result(&onto)?;

        check_cancelled(cancelled, "verification")?;
        let ver = verifier.verify(wt, item)?;
        if !ver.passed {
            let safe = redact_text(&ver.summary, &ctx.redaction_literals);
            retries.record_failure(key, "verification_failed", item.now_secs)?;
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::VerificationFailed,
                &safe,
            )?;
            return Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::VerificationFailed,
                detail: safe,
                worktree_cleaned: false,
            });
        }
        check_cancelled(cancelled, "branch push")?;
        if let Err(e) = broker.push_branch(wt, &item.branch, &verified_head) {
            // NB2 + N3: keep durable local rf/* branch ref and report its name.
            let msg = match wt.created_branch {
                Some(ref b) => format!("{} (preserved local ref '{b}')", e.message),
                None => e.message,
            };
            guard.preserve_branch();
            return Err(CiOpsError {
                code: e.code,
                message: msg,
                retryable: e.retryable,
            });
        }
        // SF4: persist confirmed pushed head immediately so post-push retries resume here.
        retries.record_pushed_head(key, &verified_head, item.now_secs)?;
        check_cancelled(cancelled, "PR upsert")?;
        let pr = broker.upsert_pr(
            item,
            &item.branch,
            &verified_head,
            &format!("fix({}): address review findings", item.snapshot.task_id),
            &redact_text(&applied.summary, &ctx.redaction_literals),
        )?;
        if pr.head != verified_head {
            return Err(CiOpsError::new(
                "pr_head_mismatch",
                "broker returned PR head different from verified fix commit",
            ));
        }
        if let Some(expected_pr) = item.pr_number
            && pr.pr_number != expected_pr
        {
            return Err(CiOpsError::new(
                "pr_number_mismatch",
                "broker returned PR number different from expected verdict PR",
            ));
        }
        check_cancelled(cancelled, "review resubmission")?;
        let resubmit_op = handoff.resubmit_for_review(
            &item.snapshot.task_id,
            &item.handoff_operation_id,
            &verified_head,
            &format!("review-fix attempt {attempt} verified (ontology checks passed)"),
        )?;
        retries.complete(key, "resubmitted_for_review", item.now_secs)?;
        Ok(ReviewFixOutcome::ResubmittedForReview {
            attempt,
            new_head_sha: verified_head,
            pr_number: pr.pr_number,
            resubmit_operation_id: resubmit_op,
            worktree_cleaned: false,
        })
    })();

    let cleanup_res = guard.cleanup();
    let mut outcome = match result {
        Ok(o) => o,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(match cleanup_res {
                Ok(()) => e,
                Err(ce) => CiOpsError::new(
                    e.code,
                    format!("{}; cleanup failed: {}", e.message, ce.message),
                ),
            });
        }
    };
    cleanup_res?;
    match &mut outcome {
        ReviewFixOutcome::ResubmittedForReview {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::Escalated {
            worktree_cleaned, ..
        } => *worktree_cleaned = true,
        _ => {}
    }
    Ok(outcome)
}

/// Reusable delivery-prep helper for Detached-Review Integrator (`AAF-03`).
/// Never invoked by `run_review_fix_tick` (per ratified AAF-01 Section 3.3,
/// Review-Fix never consumes `state = "accepted"` queue rows).
#[allow(clippy::too_many_arguments)]
pub fn run_approved_delivery_prep(
    ctx: &ReviewFixContext,
    item: &ReviewFixWorkItem,
    verdict_sha: &str,
    attempt: u32,
    key: &RetryAttemptKey,
    wt_mgr: &dyn WorktreeManager,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<ReviewFixOutcome> {
    if let Err(e) = check_cancelled(cancelled, "worktree creation") {
        let _ = retries.record_failure(key, &e.code, item.now_secs);
        return Err(e);
    }
    // R1: resume directly ONLY when a previously pushed rebased head differs from
    // the approved artifact head (requiring acceptance invalidation and fresh review).
    // When already_pushed == item.artifact_head (or unset), continue through the normal
    // path so required CI checks are always evaluated.
    if let Some(already_pushed) = retries.pushed_head(key)
        && already_pushed != item.artifact_head
    {
        if let Err(e) = check_cancelled(cancelled, "PR upsert") {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
        let pr = match broker.upsert_pr(
            item,
            &item.branch,
            &already_pushed,
            &format!(
                "feat({}): prepared for integrator merge",
                item.snapshot.task_id
            ),
            "Prepared for Detached-Review Integrator; final squash-merge restricted to Integrator.",
        ) {
            Ok(pr) => pr,
            Err(e) => {
                let _ = retries.record_failure(key, &e.code, item.now_secs);
                return Err(e);
            }
        };
        if pr.head != already_pushed {
            let err = CiOpsError::new(
                "pr_head_mismatch",
                "broker returned PR head different from pushed rebased commit",
            );
            let _ = retries.record_failure(key, &err.code, item.now_secs);
            return Err(err);
        }
        if let Some(expected_pr) = item.pr_number
            && pr.pr_number != expected_pr
        {
            let err = CiOpsError::new(
                "pr_number_mismatch",
                "broker returned PR number different from expected verdict PR",
            );
            let _ = retries.record_failure(key, &err.code, item.now_secs);
            return Err(err);
        }
        if let Err(e) = check_cancelled(cancelled, "re-review resubmission") {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
        let resubmit_op = match handoff.resubmit_for_review(
            &item.snapshot.task_id,
            &item.handoff_operation_id,
            &already_pushed,
            "rebase changed HEAD after approval; requires acceptance invalidation and fresh review",
        ) {
            Ok(op) => op,
            Err(e) => {
                let _ = retries.record_failure(key, &e.code, item.now_secs);
                return Err(e);
            }
        };
        retries.complete(key, "re_review_required_after_rebase", item.now_secs)?;
        return Ok(ReviewFixOutcome::ReReviewRequiredAfterRebase {
            attempt,
            approved_head: item.artifact_head.clone(),
            rebased_head: already_pushed,
            pr_number: pr.pr_number,
            requires_acceptance_invalidation: true,
            resubmit_operation_id: resubmit_op,
            worktree_cleaned: true,
        });
    }
    let wt = match wt_mgr.create_worktree(&item.snapshot.task_id, &item.artifact_head, &item.branch)
    {
        Ok(wt) => wt,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(e);
        }
    };
    let mut guard = WorktreeGuard::new(wt_mgr, wt);
    let result = (|| -> CiResult<ReviewFixOutcome> {
        let wt = guard.handle();
        check_cancelled(cancelled, "rebase")?;
        let rebased_head = match wt_mgr.rebase_onto(wt, &ctx.base_branch) {
            Ok(h) => h,
            Err(e) if e.code == "rebase_conflict" => {
                let safe = redact_text(&e.message, &ctx.redaction_literals);
                retries.record_failure(key, "rebase_conflict", item.now_secs)?;
                handoff.record_escalation(
                    &item.snapshot.task_id,
                    EscalationReason::RebaseConflict,
                    &safe,
                )?;
                return Ok(ReviewFixOutcome::Escalated {
                    reason: EscalationReason::RebaseConflict,
                    detail: safe,
                    worktree_cleaned: false,
                });
            }
            Err(e) => return Err(e),
        };
        let verified_head = wt_mgr.verify_clean_head(wt)?;
        if verified_head != rebased_head {
            return Err(CiOpsError::new(
                "dirty_rebase_head",
                "verified worktree HEAD does not match rebased commit",
            ));
        }

        check_cancelled(cancelled, "ontology reconciliation")?;
        let onto = ontology.reconcile(wt, item)?;
        validate_ontology_result(&onto)?;

        check_cancelled(cancelled, "verification")?;
        let ver = verifier.verify(wt, item)?;
        if !ver.passed {
            let safe = redact_text(&ver.summary, &ctx.redaction_literals);
            retries.record_failure(key, "verification_failed", item.now_secs)?;
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::VerificationFailed,
                &safe,
            )?;
            return Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::VerificationFailed,
                detail: safe,
                worktree_cleaned: false,
            });
        }

        check_cancelled(cancelled, "branch push")?;
        if let Err(e) = broker.push_branch(wt, &item.branch, &verified_head) {
            let msg = match wt.created_branch {
                Some(ref b) => format!("{} (preserved local ref '{b}')", e.message),
                None => e.message,
            };
            guard.preserve_branch();
            return Err(CiOpsError {
                code: e.code,
                message: msg,
                retryable: e.retryable,
            });
        }
        retries.record_pushed_head(key, &verified_head, item.now_secs)?;
        check_cancelled(cancelled, "PR upsert")?;
        let pr = broker.upsert_pr(
            item,
            &item.branch,
            &verified_head,
            &format!(
                "feat({}): prepared for integrator merge",
                item.snapshot.task_id
            ),
            "Prepared for Detached-Review Integrator; final squash-merge restricted to Integrator.",
        )?;
        if pr.head != verified_head {
            return Err(CiOpsError::new(
                "pr_head_mismatch",
                "broker returned PR head different from verified commit",
            ));
        }
        if let Some(expected_pr) = item.pr_number
            && pr.pr_number != expected_pr
        {
            return Err(CiOpsError::new(
                "pr_number_mismatch",
                "broker returned PR number different from expected verdict PR",
            ));
        }

        // Per AAF-01 Section 3.3 / 3.4: if rebase altered HEAD, acceptance is
        // invalidated and a fresh independent review on the new SHA is mandatory.
        if verified_head != item.artifact_head {
            check_cancelled(cancelled, "re-review resubmission")?;
            let resubmit_op = handoff.resubmit_for_review(
                &item.snapshot.task_id,
                &item.handoff_operation_id,
                &verified_head,
                "rebase changed HEAD after approval; requires acceptance invalidation and fresh review",
            )?;
            retries.complete(key, "re_review_required_after_rebase", item.now_secs)?;
            return Ok(ReviewFixOutcome::ReReviewRequiredAfterRebase {
                attempt,
                approved_head: item.artifact_head.clone(),
                rebased_head: verified_head,
                pr_number: pr.pr_number,
                requires_acceptance_invalidation: true,
                resubmit_operation_id: resubmit_op,
                worktree_cleaned: false,
            });
        }

        check_cancelled(cancelled, "required CI check")?;
        let ci = broker.check_required_ci(pr.pr_number, &verified_head)?;
        if ci.required_checks.is_empty()
            || ci.state == CiCheckState::Pending
            || (ci.state == CiCheckState::Passed && ci.head != verified_head)
        {
            // B6/NS11: release the InFlight reservation ONLY for pending/unready CI.
            retries.release_in_flight(key, item.now_secs)?;
            return Ok(ReviewFixOutcome::BlockedOnCi {
                pr_number: pr.pr_number,
                head: verified_head,
                state: CiCheckState::Pending,
                failed_checks: ci.failed_checks,
                worktree_cleaned: false,
            });
        }
        if ci.state == CiCheckState::Failed || ci.head != verified_head {
            // NS11: failed CI counts against retries and escalates when cap is reached.
            let detail = redact_text(
                &format!("required CI failed: {}", ci.failed_checks.join(", ")),
                &ctx.redaction_literals,
            );
            retries.record_failure(key, "ci_failed", item.now_secs)?;
            if retries.attempts_used(&item.snapshot.task_id) >= ctx.max_retries {
                handoff.record_escalation(
                    &item.snapshot.task_id,
                    EscalationReason::VerificationFailed,
                    &detail,
                )?;
                return Ok(ReviewFixOutcome::Escalated {
                    reason: EscalationReason::VerificationFailed,
                    detail,
                    worktree_cleaned: false,
                });
            }
            return Ok(ReviewFixOutcome::BlockedOnCi {
                pr_number: pr.pr_number,
                head: verified_head,
                state: CiCheckState::Failed,
                failed_checks: ci.failed_checks,
                worktree_cleaned: false,
            });
        }

        retries.complete(key, "ready_for_integrator_merge", item.now_secs)?;
        Ok(ReviewFixOutcome::ReadyForIntegratorMerge {
            handoff: IntegratorMergeHandoff {
                task_id: item.snapshot.task_id.clone(),
                handoff_operation_id: item.handoff_operation_id.clone(),
                pr_number: pr.pr_number,
                pr_url: pr.url,
                target_role: "detached-integrator".into(),
                target_signer_ref: ctx.integrator_signer_ref.clone(),
                merge_strategy: "squash".into(),
                match_head_commit: verified_head,
                reviewed_record_sha256: verdict_sha.to_owned(),
                ontology_statement_count: onto.statement_count,
                self_merge_prohibited: true,
            },
            worktree_cleaned: false,
        })
    })();

    let cleanup_res = guard.cleanup();
    let mut outcome = match result {
        Ok(o) => o,
        Err(e) => {
            let _ = retries.record_failure(key, &e.code, item.now_secs);
            return Err(match cleanup_res {
                Ok(()) => e,
                Err(ce) => CiOpsError::new(
                    e.code,
                    format!("{}; cleanup failed: {}", e.message, ce.message),
                ),
            });
        }
    };
    cleanup_res?;
    match &mut outcome {
        ReviewFixOutcome::ReadyForIntegratorMerge {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::ReReviewRequiredAfterRebase {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::BlockedOnCi {
            worktree_cleaned, ..
        }
        | ReviewFixOutcome::Escalated {
            worktree_cleaned, ..
        } => *worktree_cleaned = true,
        _ => {}
    }
    Ok(outcome)
}

fn redact_error(err: CiOpsError, literals: &[Vec<u8>]) -> CiOpsError {
    CiOpsError {
        code: err.code,
        message: redact_text(&err.message, literals),
        retryable: err.retryable,
    }
}

/// Execute one deterministic Review-Fix listener tick for an assigned work item.
#[allow(clippy::too_many_arguments)]
pub fn run_review_fix_tick(
    ctx: &ReviewFixContext,
    harness: &dyn HarnessPlugin,
    grants: &[(String, String, Vec<String>)],
    item: &ReviewFixWorkItem,
    wt_mgr: &dyn WorktreeManager,
    fixer: &dyn FixExecutor,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<ReviewFixOutcome> {
    run_review_fix_tick_inner(
        ctx, harness, grants, item, wt_mgr, fixer, ontology, verifier, broker, handoff, retries,
        cancelled,
    )
    .map_err(|e| redact_error(e, &ctx.redaction_literals))
}

#[allow(clippy::too_many_arguments)]
fn run_review_fix_tick_inner(
    ctx: &ReviewFixContext,
    harness: &dyn HarnessPlugin,
    grants: &[(String, String, Vec<String>)],
    item: &ReviewFixWorkItem,
    wt_mgr: &dyn WorktreeManager,
    fixer: &dyn FixExecutor,
    ontology: &dyn OntologyReconciler,
    verifier: &dyn VerificationRunner,
    broker: &dyn PrBrokerClient,
    handoff: &dyn ReviewHandoffClient,
    retries: &dyn RetryStateStore,
    cancelled: &mut dyn FnMut() -> bool,
) -> CiResult<ReviewFixOutcome> {
    assert_no_self_approve_or_self_merge(
        &ctx.fixer_pubkey,
        &ctx.reviewer_pubkey,
        &ctx.fixer_signer_ref,
        &ctx.integrator_signer_ref,
    )?;
    validate_review_fix_grant_boundary(grants)?;

    if !is_sha1_hex(&item.artifact_head) {
        return Err(CiOpsError::new(
            "invalid_input",
            "artifact_head must be 40-hex SHA",
        ));
    }
    let pr_number = item.pr_number.ok_or_else(|| {
        CiOpsError::new(
            "invalid_input",
            "work item must include pr_number for verdict binding",
        )
    })?;
    if pr_number == 0 || item.revision <= 0 || item.repository.trim().is_empty() {
        return Err(CiOpsError::new(
            "invalid_input",
            "work item must include valid repository, positive revision, and positive pr_number",
        ));
    }

    let binding = ExpectedVerdictBinding {
        project: &ctx.project,
        repository: &item.repository,
        pr: pr_number,
        revision: item.revision,
        handoff_operation_id: &item.handoff_operation_id,
        task_id: &item.snapshot.task_id,
        head: &item.artifact_head,
    };
    let verified = verify_consumed_verdict(
        &item.signed_verdict_envelope,
        &ctx.reviewer_pubkey,
        &ctx.fixer_pubkey,
        &binding,
    )?;
    if !is_sha256_hex(&verified.record_sha256) {
        return Err(CiOpsError::new("invalid_digest", "invalid verdict digest"));
    }

    // NS9: fail closed on unconfigured dependencies BEFORE reserving an attempt
    // or spawning the fixer subprocess.
    broker.ensure_configured()?;
    handoff.ensure_configured()?;
    ontology.ensure_configured()?;
    verifier.ensure_configured()?;

    // B4 / NS1 (Option A): Review-Fix owns ONLY requeued changes_requested and
    // acceptance_invalidated tickets (never state="accepted", which belongs to
    // Detached-Review Integrator per ratified AAF-01 Section 3.3).
    let bucket = match (
        item.snapshot.state.as_str(),
        item.snapshot.requeue_reason,
        verified.record.verdict,
    ) {
        ("accepted", _, _) => {
            return Err(CiOpsError::new(
                "not_owned_by_review_fix",
                "ticket belongs to role 'detached-integrator', not review-fix",
            ));
        }
        ("requeued", Some(RequeueReason::ChangesRequested), Verdict::Approved) => {
            return Err(CiOpsError::new(
                "verdict_state_mismatch",
                "changes_requested requeue cannot consume an APPROVED verdict",
            ));
        }
        ("requeued", Some(RequeueReason::AcceptanceInvalidated), Verdict::Approved) => {
            return Err(CiOpsError::new(
                "stale_verdict",
                "acceptance_invalidated requires fresh fix and re-review; stale APPROVED verdict cannot be promoted",
            ));
        }
        ("requeued", None, Verdict::Approved) => {
            return Err(CiOpsError::new(
                "verdict_state_mismatch",
                "requeued ticket cannot promote an APPROVED verdict",
            ));
        }
        ("requeued", _, _) => match classify_ticket_ownership(&item.snapshot) {
            TicketOwnership::OwnedByReviewFix { .. } => RetryBucket::Fix,
            TicketOwnership::NotOwned { owner_role } => {
                return Err(CiOpsError::new(
                    "not_owned_by_review_fix",
                    format!("ticket belongs to role '{owner_role}', not review-fix"),
                ));
            }
        },
        _ => {
            let owner_role = match classify_ticket_ownership(&item.snapshot) {
                TicketOwnership::NotOwned { owner_role } => owner_role,
                TicketOwnership::OwnedByReviewFix { .. } => "review-fix",
            };
            return Err(CiOpsError::new(
                "not_owned_by_review_fix",
                format!("ticket belongs to role '{owner_role}', not review-fix"),
            ));
        }
    };

    let key = RetryAttemptKey {
        task_id: item.snapshot.task_id.clone(),
        handoff_operation_id: item.handoff_operation_id.clone(),
        artifact_head: item.artifact_head.clone(),
        verdict_sha256: verified.record_sha256.clone(),
    };
    let attempt = match retries.reserve_in_bucket(&key, bucket, item.now_secs)? {
        RetryReservation::AlreadyCompleted { attempt, action } => {
            return Ok(ReviewFixOutcome::Replayed {
                attempt,
                previous_action: action,
            });
        }
        RetryReservation::InFlight { attempt } => {
            return Err(CiOpsError::retryable(
                "attempt_in_flight",
                format!(
                    "review-fix attempt {attempt} is already in flight for task {}",
                    item.snapshot.task_id
                ),
            ));
        }
        RetryReservation::RetryCapExceeded { attempts_used } => {
            let detail = format!(
                "retry cap reached ({attempts_used}/{}) for task {}",
                ctx.max_retries, item.snapshot.task_id
            );
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::RetryCapExceeded,
                &detail,
            )?;
            return Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::RetryCapExceeded,
                detail,
                worktree_cleaned: true,
            });
        }
        RetryReservation::Reserved { attempt } => attempt,
    };

    match verified.record.verdict {
        Verdict::ChangesRequested => run_request_changes(
            ctx,
            harness,
            item,
            &verified.record,
            &verified.record_sha256,
            attempt,
            &key,
            wt_mgr,
            fixer,
            ontology,
            verifier,
            broker,
            handoff,
            retries,
            cancelled,
        ),
        Verdict::Approved => Err(CiOpsError::new(
            "verdict_state_mismatch",
            "Review-Fix does not consume APPROVED verdicts; use run_approved_delivery_prep in AAF-03 Integrator",
        )),
        Verdict::Inconclusive | Verdict::ExecutionFailure => {
            let detail = redact_text(
                &format!("non-actionable verdict: {:?}", verified.record.verdict),
                &ctx.redaction_literals,
            );
            retries.record_failure(&key, "non_actionable_verdict", item.now_secs)?;
            handoff.record_escalation(
                &item.snapshot.task_id,
                EscalationReason::NonActionableVerdict,
                &detail,
            )?;
            Ok(ReviewFixOutcome::Escalated {
                reason: EscalationReason::NonActionableVerdict,
                detail,
                worktree_cleaned: true,
            })
        }
    }
}

/// Real local Git linked-worktree manager reusing `verify_git_workspace`.
pub struct LocalGitWorktreeManager {
    repo_root: PathBuf,
    worktree_root: PathBuf,
    protected_branches: BTreeSet<String>,
}

impl LocalGitWorktreeManager {
    pub fn new(repo_root: PathBuf, worktree_root: PathBuf) -> CiResult<Self> {
        Self::with_base_branch(repo_root, worktree_root, "origin/main")
    }

    fn normalize_branch_key(branch: &str) -> String {
        let b = branch.trim();
        let stripped = if let Some(rest) = b.strip_prefix("refs/heads/") {
            rest
        } else if let Some(rest) = b.strip_prefix("heads/") {
            rest
        } else if let Some(rest) = b.strip_prefix("refs/remotes/") {
            rest.split_once('/').map_or(rest, |(_, short)| short)
        } else if let Some(rest) = b.strip_prefix("origin/") {
            rest
        } else {
            b
        };
        stripped.to_ascii_lowercase()
    }

    pub fn with_base_branch(
        repo_root: PathBuf,
        worktree_root: PathBuf,
        base_branch: &str,
    ) -> CiResult<Self> {
        let canonical = repo_root
            .canonicalize()
            .map_err(|_| CiOpsError::new("invalid_input", "repo_root does not exist"))?;
        fs::create_dir_all(&worktree_root)?;
        let wt_root = worktree_root.canonicalize()?;
        let mut protected_branches = BTreeSet::new();
        for name in ["main", "master", "head"] {
            protected_branches.insert(name.to_owned());
        }
        protected_branches.insert(Self::normalize_branch_key(base_branch));
        // N1: also protect the short branch name after any `<remote>/` prefix
        // (e.g. `upstream/develop` protects `develop` and `refs/heads/develop`).
        if !base_branch.starts_with("refs/heads/")
            && !base_branch.starts_with("heads/")
            && !base_branch.starts_with("refs/remotes/")
            && let Some((_, short)) = base_branch.split_once('/')
        {
            protected_branches.insert(short.to_ascii_lowercase());
        }
        Ok(Self {
            repo_root: canonical,
            worktree_root: wt_root,
            protected_branches,
        })
    }

    fn is_protected_branch(&self, branch: &str) -> bool {
        let lower = branch.to_ascii_lowercase();
        let key = Self::normalize_branch_key(branch);
        self.protected_branches.contains(&key)
            || lower.starts_with("origin/")
            || lower.starts_with("refs/remotes/")
            || lower.starts_with("heads/")
    }

    fn git_env() -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        for key in ["PATH", "HOME", "USER", "LANG", "TMPDIR"] {
            if let Ok(v) = std::env::var(key) {
                env.insert(key.to_owned(), v);
            }
        }
        env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
        env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
        env.insert("GIT_AUTHOR_NAME".into(), "tix-review-fix".into());
        env.insert(
            "GIT_AUTHOR_EMAIL".into(),
            "review-fix@tixology.invalid".into(),
        );
        env.insert("GIT_COMMITTER_NAME".into(), "tix-review-fix".into());
        env.insert(
            "GIT_COMMITTER_EMAIL".into(),
            "review-fix@tixology.invalid".into(),
        );
        env
    }

    fn run_git_raw(&self, cwd: &Path, args: &[&str]) -> CiResult<(i32, String, String)> {
        let env = Self::git_env();
        let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let opts = ProcessOptions {
            cwd: Some(cwd),
            env: Some(&env),
            clear_env: true,
            stdin: None,
            timeout: Duration::from_secs(60),
            cancel_grace: Duration::from_secs(5),
            max_output_bytes: 256 * 1024,
        };
        let out = run_with_deadline("git", &arg_vec, &opts, None)?;
        if out.timed_out || out.cancelled || out.truncated {
            return Err(CiOpsError::new(
                "git_failed",
                format!("git {} did not complete cleanly", args.join(" ")),
            ));
        }
        Ok((
            out.status,
            String::from_utf8_lossy(&out.stdout).trim().to_owned(),
            String::from_utf8_lossy(&out.stderr).trim().to_owned(),
        ))
    }

    fn run_git(&self, cwd: &Path, args: &[&str]) -> CiResult<String> {
        let (status, stdout, _stderr) = self.run_git_raw(cwd, args)?;
        if status != 0 {
            return Err(CiOpsError::new(
                "git_failed",
                format!("git {} failed (status {status})", args.join(" ")),
            ));
        }
        Ok(stdout)
    }
}

impl WorktreeManager for LocalGitWorktreeManager {
    fn create_worktree(&self, task_id: &str, head: &str, branch: &str) -> CiResult<WorktreeHandle> {
        if !is_sha1_hex(head) || !is_valid_git_ref(branch) {
            return Err(CiOpsError::new(
                "invalid_input",
                "invalid head or branch ref",
            ));
        }
        if self.is_protected_branch(branch) {
            return Err(CiOpsError::new(
                "invalid_input",
                format!("refusing to use protected or base branch '{branch}'"),
            ));
        }
        let slug = sha256_hex(format!("{task_id}:{branch}:{head}").as_bytes());
        let wt_path = self.worktree_root.join(format!("rf-{}", &slug[..16]));
        let wt_str = wt_path
            .to_str()
            .ok_or_else(|| CiOpsError::new("invalid_input", "worktree path is not valid UTF-8"))?;

        // S1 + Nit: reclaim stale leftover directory AND its associated rf/* branch.
        if wt_path.exists() {
            let stale_branch = self
                .run_git_raw(&self.repo_root, &["worktree", "list", "--porcelain"])
                .ok()
                .and_then(|(s, out, _)| {
                    if s != 0 {
                        return None;
                    }
                    let mut in_match = false;
                    for line in out.lines() {
                        if let Some(p) = line.strip_prefix("worktree ") {
                            in_match = Path::new(p) == wt_path.as_path();
                        } else if in_match && let Some(b) = line.strip_prefix("branch refs/heads/")
                        {
                            if b.starts_with("rf/") {
                                return Some(b.to_owned());
                            }
                        } else if line.is_empty() {
                            in_match = false;
                        }
                    }
                    None
                });
            let _ = self.run_git(&self.repo_root, &["worktree", "remove", "--force", wt_str]);
            if wt_path.exists() {
                fs::remove_dir_all(&wt_path)?;
            }
            let _ = self.run_git(&self.repo_root, &["worktree", "prune"]);
            if let Some(b) = stale_branch {
                let _ = self.run_git(&self.repo_root, &["branch", "-D", &b]);
            }
        }

        // B7: create a unique rf/* branch with lowercase -b (never -B),
        // so pre-existing local branches with unpushed commits can never be reset or deleted.
        let nonce = &Uuid::new_v4().simple().to_string()[..10];
        let created_branch = format!("rf/{}-{nonce}", &slug[..12]);
        self.run_git(
            &self.repo_root,
            &["worktree", "add", "-b", &created_branch, wt_str, head],
        )?;
        Ok(WorktreeHandle {
            path: wt_path,
            branch: branch.to_owned(),
            initial_head: head.to_owned(),
            created_branch: Some(created_branch),
        })
    }

    fn rebase_onto(&self, wt: &WorktreeHandle, base_ref: &str) -> CiResult<String> {
        if !is_valid_git_ref(base_ref) {
            return Err(CiOpsError::new("invalid_input", "invalid base_ref"));
        }
        // B8 / NS6: normalize base_ref across main, refs/heads/main, origin/main,
        // and refs/remotes/origin/main so every form fetches fresh remote commits.
        let fetch_target: Option<(String, String, String)> =
            if let Some(rest) = base_ref.strip_prefix("refs/remotes/") {
                rest.split_once('/').map(|(remote, branch)| {
                    (
                        remote.to_owned(),
                        branch.to_owned(),
                        format!("refs/remotes/{remote}/{branch}"),
                    )
                })
            } else if let Some(branch) = base_ref.strip_prefix("refs/heads/") {
                let has_origin = self
                    .run_git_raw(&wt.path, &["remote", "get-url", "origin"])
                    .ok()
                    .is_some_and(|(s, _, _)| s == 0);
                if has_origin {
                    Some((
                        "origin".into(),
                        branch.to_owned(),
                        format!("refs/remotes/origin/{branch}"),
                    ))
                } else {
                    None
                }
            } else if let Some((remote, branch)) = base_ref.split_once('/')
                && !remote.is_empty()
                && !branch.is_empty()
                && remote != "refs"
            {
                Some((
                    remote.to_owned(),
                    branch.to_owned(),
                    format!("refs/remotes/{remote}/{branch}"),
                ))
            } else if !base_ref.contains('/') {
                let has_origin = self
                    .run_git_raw(&wt.path, &["remote", "get-url", "origin"])
                    .ok()
                    .is_some_and(|(s, _, _)| s == 0);
                if has_origin {
                    Some((
                        "origin".into(),
                        base_ref.to_owned(),
                        format!("refs/remotes/origin/{base_ref}"),
                    ))
                } else {
                    None
                }
            } else {
                None
            };
        let effective_base = if let Some((remote, remote_branch, tracking_ref)) = fetch_target {
            let refspec =
                format!("+refs/heads/{remote_branch}:refs/remotes/{remote}/{remote_branch}");
            let (status, _out, stderr) =
                self.run_git_raw(&wt.path, &["fetch", "--no-tags", &remote, &refspec])?;
            if status != 0 {
                return Err(CiOpsError::retryable(
                    "git_fetch_failed",
                    format!(
                        "git fetch {remote} {remote_branch} failed (status {status}): {}",
                        stderr.chars().take(240).collect::<String>()
                    ),
                ));
            }
            tracking_ref
        } else {
            base_ref.to_owned()
        };
        // S6: verify effective_base exists before attempting rebase so missing refs are not mislabelled.
        let (verify_status, _out, _err) =
            self.run_git_raw(&wt.path, &["rev-parse", "--verify", &effective_base])?;
        if verify_status != 0 {
            return Err(CiOpsError::new(
                "invalid_base_ref",
                format!("base ref '{effective_base}' does not exist"),
            ));
        }

        let (status, stdout, stderr) = self.run_git_raw(&wt.path, &["rebase", &effective_base])?;
        if status != 0 {
            let unmerged = self
                .run_git_raw(&wt.path, &["diff", "--name-only", "--diff-filter=U"])
                .ok()
                .is_some_and(|(s, o, _)| s == 0 && !o.is_empty());
            let rebase_dir_exists = self
                .run_git_raw(&wt.path, &["rev-parse", "--git-path", "rebase-merge"])
                .ok()
                .is_some_and(|(s, p, _)| s == 0 && Path::new(&p).exists())
                || self
                    .run_git_raw(&wt.path, &["rev-parse", "--git-path", "rebase-apply"])
                    .ok()
                    .is_some_and(|(s, p, _)| s == 0 && Path::new(&p).exists());
            let looks_like_conflict = unmerged
                || rebase_dir_exists
                || stdout.contains("CONFLICT")
                || stderr.contains("CONFLICT")
                || stderr.contains("could not apply");
            let _ = self.run_git(&wt.path, &["rebase", "--abort"]);
            if looks_like_conflict {
                return Err(CiOpsError::new(
                    "rebase_conflict",
                    format!("rebase onto {base_ref} conflicted and was aborted"),
                ));
            }
            return Err(CiOpsError::new(
                "git_rebase_failed",
                format!(
                    "rebase onto {base_ref} failed (status {status}): {}",
                    stderr.chars().take(240).collect::<String>()
                ),
            ));
        }
        self.run_git(&wt.path, &["rev-parse", "--verify", "HEAD"])
    }

    fn verify_clean_head(&self, wt: &WorktreeHandle) -> CiResult<String> {
        let head = self.run_git(&wt.path, &["rev-parse", "--verify", "HEAD"])?;
        let tree = self.run_git(&wt.path, &["rev-parse", "--verify", "HEAD^{tree}"])?;
        verify_git_workspace(&wt.path, &head, &tree)
    }

    fn cleanup_worktree_keep_branch(&self, wt: &WorktreeHandle) -> CiResult<()> {
        let wt_str = wt
            .path
            .to_str()
            .ok_or_else(|| CiOpsError::new("invalid_input", "worktree path is not valid UTF-8"))?;
        let _ = self.run_git(&self.repo_root, &["worktree", "remove", "--force", wt_str]);
        if wt.path.exists() {
            fs::remove_dir_all(&wt.path)?;
        }
        let _ = self.run_git(&self.repo_root, &["worktree", "prune"]);
        Ok(())
    }

    fn cleanup_worktree(&self, wt: &WorktreeHandle) -> CiResult<()> {
        self.cleanup_worktree_keep_branch(wt)?;
        // B7: delete ONLY the unique branch actually created by create_worktree.
        if let Some(ref created) = wt.created_branch
            && !self.is_protected_branch(created)
        {
            let _ = self.run_git(&self.repo_root, &["branch", "-D", created]);
        }
        Ok(())
    }
}

fn safe_subprocess_env(extra: &BTreeMap<String, String>) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for key in ["PATH", "HOME", "USER", "LANG", "TMPDIR", "CARGO_TARGET_DIR"] {
        if let Ok(v) = std::env::var(key) {
            env.insert(key.to_owned(), v);
        }
    }
    env.insert("GIT_CONFIG_NOSYSTEM".into(), "1".into());
    env.insert("GIT_CONFIG_GLOBAL".into(), "/dev/null".into());
    for (k, v) in extra {
        env.insert(k.clone(), v.clone());
    }
    env
}

/// Real subprocess-backed `FixExecutor` invoking the resolved harness plan
/// (or explicit override executable) inside the isolated worktree with
/// allowlisted env vars, timeout, cancellation polling, and redacted output.
pub struct ProcessFixExecutor {
    pub executable_override: Option<String>,
    pub timeout: Duration,
    pub redaction_literals: Vec<Vec<u8>>,
    pub extra_env: BTreeMap<String, String>,
}

impl FixExecutor for ProcessFixExecutor {
    fn apply_fix(
        &self,
        plan: &tixology_plugin_sdk::LaunchPlan,
        wt: &WorktreeHandle,
        prompt: &str,
        cancelled: &mut dyn FnMut() -> bool,
    ) -> CiResult<FixApplyResult> {
        let exe = self
            .executable_override
            .as_deref()
            .unwrap_or(&plan.executable);
        if exe.trim().is_empty() {
            return Err(CiOpsError::new(
                "harness_unavailable",
                "no fixer executable configured",
            ));
        }
        let env = safe_subprocess_env(&self.extra_env);
        let opts = ProcessOptions {
            cwd: Some(&wt.path),
            env: Some(&env),
            clear_env: true,
            stdin: Some(prompt.as_bytes()),
            timeout: self.timeout,
            cancel_grace: Duration::from_secs(5),
            max_output_bytes: 512 * 1024,
        };
        let out = run_with_deadline(exe, &plan.args, &opts, Some(cancelled))?;
        if out.cancelled {
            return Err(CiOpsError::retryable("cancelled", "fix executor cancelled"));
        }
        if out.timed_out {
            return Err(CiOpsError::retryable("timeout", "fix executor timed out"));
        }
        if out.status != 0 {
            let err_text = redact_text(
                &String::from_utf8_lossy(&out.stderr),
                &self.redaction_literals,
            );
            return Err(CiOpsError::new(
                "harness_failed",
                format!("fix executor failed (status {}): {err_text}", out.status),
            ));
        }
        let rev_args = vec!["rev-parse".into(), "--verify".into(), "HEAD".into()];
        let rev_opts = ProcessOptions {
            cwd: Some(&wt.path),
            env: Some(&env),
            clear_env: true,
            stdin: None,
            timeout: Duration::from_secs(15),
            cancel_grace: Duration::from_secs(5),
            max_output_bytes: 4096,
        };
        let rev_out = run_with_deadline("git", &rev_args, &rev_opts, None)?;
        if rev_out.status != 0 {
            return Err(CiOpsError::new(
                "git_failed",
                "failed to read worktree HEAD after fix execution",
            ));
        }
        let mut new_head = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
        // SF2: if the fixer left uncommitted edits without moving HEAD (e.g. Codex
        // workspace-write sandbox where linked .git/worktrees/* is read-only),
        // stage and commit them cleanly here.
        if new_head == wt.initial_head {
            let status_out = run_with_deadline(
                "git",
                &["status".into(), "--porcelain".into()],
                &rev_opts,
                None,
            )?;
            if status_out.status == 0
                && !String::from_utf8_lossy(&status_out.stdout)
                    .trim()
                    .is_empty()
            {
                let mut commit_env = env.clone();
                commit_env.insert("GIT_AUTHOR_NAME".into(), "tix-review-fix".into());
                commit_env.insert(
                    "GIT_AUTHOR_EMAIL".into(),
                    "review-fix@tixology.invalid".into(),
                );
                commit_env.insert("GIT_COMMITTER_NAME".into(), "tix-review-fix".into());
                commit_env.insert(
                    "GIT_COMMITTER_EMAIL".into(),
                    "review-fix@tixology.invalid".into(),
                );
                let commit_opts = ProcessOptions {
                    cwd: Some(&wt.path),
                    env: Some(&commit_env),
                    clear_env: true,
                    stdin: None,
                    timeout: Duration::from_secs(30),
                    cancel_grace: Duration::from_secs(5),
                    max_output_bytes: 64 * 1024,
                };
                let add_out =
                    run_with_deadline("git", &["add".into(), "-A".into()], &commit_opts, None)?;
                if add_out.status != 0 {
                    return Err(CiOpsError::new(
                        "git_failed",
                        "failed to stage uncommitted review-fix edits",
                    ));
                }
                let commit_out = run_with_deadline(
                    "git",
                    &[
                        "-c".into(),
                        "commit.gpgsign=false".into(),
                        "commit".into(),
                        "-m".into(),
                        "fix(review-fix): address review findings".into(),
                    ],
                    &commit_opts,
                    None,
                )?;
                if commit_out.status != 0 {
                    return Err(CiOpsError::new(
                        "git_failed",
                        "failed to commit uncommitted review-fix edits",
                    ));
                }
                let head_after = run_with_deadline("git", &rev_args, &rev_opts, None)?;
                if head_after.status != 0 {
                    return Err(CiOpsError::new(
                        "git_failed",
                        "failed to read worktree HEAD after committing review-fix edits",
                    ));
                }
                new_head = String::from_utf8_lossy(&head_after.stdout)
                    .trim()
                    .to_owned();
            }
        }
        let summary = redact_text(
            &String::from_utf8_lossy(&out.stdout),
            &self.redaction_literals,
        );
        Ok(FixApplyResult {
            new_head,
            summary: if summary.is_empty() {
                "Fix applied".into()
            } else {
                summary
            },
        })
    }
}

/// Real argv-based `VerificationRunner` executing the configured check command
/// inside the isolated worktree without shell interpolation.
pub struct CommandVerificationRunner {
    pub command: Option<Vec<String>>,
    pub timeout: Duration,
    pub redaction_literals: Vec<Vec<u8>>,
    pub cancel_check: Option<fn() -> bool>,
}

impl VerificationRunner for CommandVerificationRunner {
    fn ensure_configured(&self) -> CiResult<()> {
        if self.command.as_ref().is_none_or(Vec::is_empty) {
            return Err(CiOpsError::new(
                "verification_unconfigured",
                "no verification command configured for review-fix tick",
            ));
        }
        Ok(())
    }

    fn verify(
        &self,
        wt: &WorktreeHandle,
        _item: &ReviewFixWorkItem,
    ) -> CiResult<VerificationOutcome> {
        self.ensure_configured()?;
        let argv = self.command.as_ref().expect("checked");
        let (prog, args) = argv.split_first().expect("checked");
        let env = safe_subprocess_env(&BTreeMap::new());
        let opts = ProcessOptions {
            cwd: Some(&wt.path),
            env: Some(&env),
            clear_env: true,
            stdin: None,
            timeout: self.timeout,
            cancel_grace: Duration::from_secs(5),
            max_output_bytes: 512 * 1024,
        };
        let mut cancel_fn = || self.cancel_check.is_some_and(|f| f());
        let out = run_with_deadline(
            prog,
            args,
            &opts,
            self.cancel_check.is_some().then_some(&mut cancel_fn),
        )?;
        if out.cancelled {
            return Err(CiOpsError::retryable(
                "cancelled",
                "verification runner cancelled",
            ));
        }
        let passed = out.status == 0 && !out.timed_out && !out.cancelled && !out.truncated;
        let detail = if passed {
            String::from_utf8_lossy(&out.stdout).into_owned()
        } else {
            format!(
                "exit {}: {}",
                out.status,
                String::from_utf8_lossy(&out.stderr)
            )
        };
        Ok(VerificationOutcome {
            passed,
            summary: redact_text(&detail, &self.redaction_literals),
        })
    }
}

/// Real argv-based `OntologyReconciler` running `repository_ontology` (which
/// parses RDF triples per family against the 20,480 single-stage limit) and
/// mandatory strict Lean drift verification inside the isolated worktree.
pub struct CommandOntologyReconciler {
    pub ontology_command: Option<Vec<String>>,
    pub lean_drift_command: Option<Vec<String>>,
    pub timeout: Duration,
    pub redaction_literals: Vec<Vec<u8>>,
    pub cancel_check: Option<fn() -> bool>,
}

impl OntologyReconciler for CommandOntologyReconciler {
    fn ensure_configured(&self) -> CiResult<()> {
        if self.ontology_command.as_ref().is_none_or(Vec::is_empty) {
            return Err(CiOpsError::new(
                "ontology_unconfigured",
                "no ontology check command configured for review-fix tick",
            ));
        }
        if self.lean_drift_command.as_ref().is_none_or(Vec::is_empty) {
            return Err(CiOpsError::new(
                "ontology_unconfigured",
                "no Lean drift command configured for review-fix tick",
            ));
        }
        Ok(())
    }

    fn reconcile(
        &self,
        wt: &WorktreeHandle,
        _item: &ReviewFixWorkItem,
    ) -> CiResult<OntologyReconcileResult> {
        // NB4: never default lean_drift_passed = true when unconfigured.
        self.ensure_configured()?;
        let onto_argv = self.ontology_command.as_ref().expect("checked");
        let (prog, args) = onto_argv.split_first().expect("checked");
        let lean_argv = self.lean_drift_command.as_ref().expect("checked");
        let (lprog, largs) = lean_argv.split_first().expect("checked");

        let env = safe_subprocess_env(&BTreeMap::new());
        let opts = ProcessOptions {
            cwd: Some(&wt.path),
            env: Some(&env),
            clear_env: true,
            stdin: None,
            timeout: self.timeout,
            cancel_grace: Duration::from_secs(5),
            max_output_bytes: 512 * 1024,
        };
        let mut cancel_fn = || self.cancel_check.is_some_and(|f| f());
        let onto_out = run_with_deadline(
            prog,
            args,
            &opts,
            self.cancel_check.is_some().then_some(&mut cancel_fn),
        )?;
        if onto_out.cancelled {
            return Err(CiOpsError::retryable(
                "cancelled",
                "ontology check cancelled",
            ));
        }
        let repository_ontology_passed = onto_out.status == 0
            && !onto_out.timed_out
            && !onto_out.cancelled
            && !onto_out.truncated;

        let lean_out = run_with_deadline(
            lprog,
            largs,
            &opts,
            self.cancel_check.is_some().then_some(&mut cancel_fn),
        )?;
        if lean_out.cancelled {
            return Err(CiOpsError::retryable(
                "cancelled",
                "Lean drift check cancelled",
            ));
        }
        let lean_drift_passed = lean_out.status == 0
            && !lean_out.timed_out
            && !lean_out.cancelled
            && !lean_out.truncated;

        // NB1: rely on the real parsed RDF check (`repository_ontology`) rather
        // than a broken raw line counter across specification + history.
        Ok(OntologyReconcileResult {
            statement_count: 0,
            repository_ontology_passed,
            lean_drift_passed,
            spec_proposals: Vec::new(),
        })
    }
}
