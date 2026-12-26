//! Runtime validation rules and secret hygiene enforcement for `CentralConfig`.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{
    SUPPORTED_SCHEMA_VERSION,
    error::{ConfigDiagnostic, DiagnosticSeverity},
    model::CentralConfig,
};

pub const VALID_HARNESSES: &[&str] = &["agy", "claude", "codex", "opencode"];
pub const VALID_ORCHESTRATORS: &[&str] = &[
    "native-pool",
    "local",
    "devcontainer",
    "localvm",
    "kubernetes",
    "gcp",
];
pub const VALID_PLACEMENTS: &[&str] = &["local", "devcontainer", "localvm", "kubernetes", "gcp"];
pub const VALID_LOCAL_PROVIDERS: &[&str] = &["codex", "claude", "antigravity"];
pub const VALID_REVIEW_MODES: &[&str] = &["auto", "manual", "dry-run"];
pub const VALID_MERGE_STRATEGIES: &[&str] = &["squash", "merge", "rebase"];
pub const VALID_RELEASE_MODES: &[&str] = &["shadow", "production"];
pub const VALID_RELEASE_NETWORK_ISOLATION_MODES: &[&str] = &[
    "dedicated-host",
    "devcontainer-egress-fence",
    "localvm-isolated",
    "kubernetes-network-policy",
];
pub const VALID_DOCTOR_MANAGED_PERMISSIONS: &[&str] = &["observe", "transcript", "screen"];

/// Fleet role signer prefixes that Agent Doctor must never reuse (AAF-01 Section 3.7).
pub const FORBIDDEN_AGENT_DOCTOR_SIGNER_PREFIXES: &[&str] = &[
    "secret://roles/builder",
    "secret://roles/reviewer",
    "secret://roles/review-fixer",
    "secret://roles/review_fixer",
    "secret://roles/detached-integrator",
    "secret://roles/detached_integrator",
    "secret://roles/integrator",
    "secret://roles/release-agent",
    "secret://roles/release_agent",
    "secret://roles/release",
    "secret://roles/fleet-orchestrator",
    "secret://roles/fleet_orchestrator",
    "secret://roles/orchestrator",
    "secret://roles/ci",
    "secret://roles/ci-worker",
    "secret://roles/ci_worker",
];

pub fn is_allowed_agent_doctor_signer_ref(signer_ref: &str) -> bool {
    if signer_ref == "secret://roles/agent-doctor" {
        return true;
    }
    if let Some(slot) = signer_ref.strip_prefix("secret://roles/agent-doctor/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    false
}

pub fn is_forbidden_agent_doctor_signer_ref(signer_ref: &str) -> bool {
    let lower = signer_ref.to_ascii_lowercase();
    if FORBIDDEN_AGENT_DOCTOR_SIGNER_PREFIXES.iter().any(|prefix| {
        lower == *prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return true;
    }
    !is_allowed_agent_doctor_signer_ref(signer_ref)
}

pub fn is_valid_doctor_investigation_branch(branch: &str) -> bool {
    const ROOTS: [&str; 5] = [
        "/task/investigations/",
        "/task/diagnostics/",
        "/task/doctor/",
        "/task/agent-doctor/",
        "/task/findings/",
    ];
    if !branch.starts_with('/')
        || !branch.ends_with('/')
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains('*')
        || branch.to_ascii_lowercase().contains("%2e")
        || branch.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    ROOTS.iter().any(|root| branch.starts_with(root))
}

pub const OFFICIAL_PRODUCTION_REPOSITORY: &str = "epiphytic/tixology";
pub const OFFICIAL_PRODUCTION_REPOSITORY_ID: i64 = 1_481_722_192;

/// Fleet role signer prefixes that Fleet Orchestrator must never reuse (AAF-01 Section 3.6).
pub const FORBIDDEN_FLEET_ORCHESTRATOR_SIGNER_PREFIXES: &[&str] = &[
    "secret://roles/builder",
    "secret://roles/reviewer",
    "secret://roles/review-fixer",
    "secret://roles/review_fixer",
    "secret://roles/detached-integrator",
    "secret://roles/detached_integrator",
    "secret://roles/integrator",
    "secret://roles/release-agent",
    "secret://roles/release_agent",
    "secret://roles/release",
    "secret://roles/agent-doctor",
    "secret://roles/agent_doctor",
    "secret://roles/doctor",
    "secret://roles/ci",
    "secret://roles/ci-worker",
    "secret://roles/ci_worker",
];

pub fn is_allowed_fleet_orchestrator_signer_ref(signer_ref: &str) -> bool {
    if signer_ref == "secret://roles/fleet-orchestrator" {
        return true;
    }
    if let Some(slot) = signer_ref.strip_prefix("secret://roles/fleet-orchestrator/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    false
}

pub fn is_forbidden_fleet_orchestrator_signer_ref(signer_ref: &str) -> bool {
    let lower = signer_ref.to_ascii_lowercase();
    if FORBIDDEN_FLEET_ORCHESTRATOR_SIGNER_PREFIXES
        .iter()
        .any(|prefix| {
            lower == *prefix
                || lower
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return true;
    }
    !is_allowed_fleet_orchestrator_signer_ref(signer_ref)
}

/// Fleet role signer prefixes that Isolated Release Agent must never reuse (AAF-01 Section 3.5).
pub const FORBIDDEN_RELEASE_AGENT_SIGNER_PREFIXES: &[&str] = &[
    "secret://roles/builder",
    "secret://roles/reviewer",
    "secret://roles/review-fixer",
    "secret://roles/review_fixer",
    "secret://roles/detached-integrator",
    "secret://roles/detached_integrator",
    "secret://roles/integrator",
    "secret://roles/fleet-orchestrator",
    "secret://roles/fleet_orchestrator",
    "secret://roles/orchestrator",
    "secret://roles/agent-doctor",
    "secret://roles/agent_doctor",
    "secret://roles/doctor",
    "secret://roles/ci",
    "secret://roles/ci-worker",
    "secret://roles/ci_worker",
];

pub fn is_allowed_release_agent_signer_ref(signer_ref: &str) -> bool {
    if signer_ref == "secret://roles/release-agent" {
        return true;
    }
    if let Some(slot) = signer_ref.strip_prefix("secret://roles/release-agent/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    false
}

pub fn is_forbidden_release_agent_signer_ref(signer_ref: &str) -> bool {
    let lower = signer_ref.to_ascii_lowercase();
    if FORBIDDEN_RELEASE_AGENT_SIGNER_PREFIXES
        .iter()
        .any(|prefix| {
            lower == *prefix
                || lower
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return true;
    }
    !is_allowed_release_agent_signer_ref(signer_ref)
}

pub fn is_allowed_release_tag_key_ref(tag_key_ref: &str, signer_ref: &str) -> bool {
    if !validate_secret_ref(tag_key_ref) || tag_key_ref == signer_ref {
        return false;
    }
    let lower = tag_key_ref.to_ascii_lowercase();
    if FORBIDDEN_RELEASE_AGENT_SIGNER_PREFIXES
        .iter()
        .any(|prefix| {
            lower == *prefix
                || lower
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return false;
    }
    if let Some(slot) = tag_key_ref.strip_prefix("secret://roles/release-agent/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    if let Some(slot) = tag_key_ref.strip_prefix("secret://release/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    false
}

pub fn placement_matches_release_isolation(placement: &str, isolation_mode: &str) -> bool {
    matches!(
        (placement, isolation_mode),
        ("local" | "gcp", "dedicated-host")
            | ("devcontainer", "devcontainer-egress-fence")
            | ("localvm", "localvm-isolated")
            | ("kubernetes", "kubernetes-network-policy")
    )
}

pub fn is_valid_release_repository(repo: &str) -> bool {
    let Some((owner, name)) = repo.split_once('/') else {
        return false;
    };
    if name.contains('/') || owner.is_empty() || name.is_empty() {
        return false;
    }
    let owner_ok = owner
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    let name_first = name.as_bytes()[0];
    let name_ok = (name_first.is_ascii_alphanumeric() || name_first == b'_')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    owner_ok && name_ok
}

pub fn is_valid_release_egress_origin(origin: &str) -> bool {
    if origin.is_empty()
        || origin.len() > 256
        || origin.chars().any(|c| c.is_control() || c.is_whitespace())
        || origin.contains('?')
        || origin.contains('#')
    {
        return false;
    }
    let (is_http, authority) = if let Some(rest) = origin.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = origin.strip_prefix("http://") {
        (true, rest)
    } else {
        return false;
    };
    if authority.contains('/') {
        return false;
    }
    let Some((host, _port)) = parse_broker_authority(authority) else {
        return false;
    };
    if is_http {
        return matches!(host, "127.0.0.1" | "::1" | "localhost");
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return !is_disallowed_broker_ipv4(v4);
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return !is_disallowed_broker_ipv6(v6, true);
    }
    if is_disallowed_broker_hostname(host) {
        return false;
    }
    host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            let lb = label.as_bytes();
            !lb.is_empty()
                && lb.len() <= 63
                && lb[0].is_ascii_alphanumeric()
                && lb[lb.len() - 1].is_ascii_alphanumeric()
                && lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

/// Fleet role signer prefixes that Detached-Review Integrator must never reuse (AAF-01 Section 3.4).
pub const FORBIDDEN_DETACHED_INTEGRATOR_SIGNER_PREFIXES: &[&str] = &[
    "secret://roles/builder",
    "secret://roles/reviewer",
    "secret://roles/review-fixer",
    "secret://roles/review_fixer",
    "secret://roles/release-agent",
    "secret://roles/release_agent",
    "secret://roles/release",
    "secret://roles/fleet-orchestrator",
    "secret://roles/fleet_orchestrator",
    "secret://roles/orchestrator",
    "secret://roles/agent-doctor",
    "secret://roles/agent_doctor",
    "secret://roles/doctor",
    "secret://roles/ci",
    "secret://roles/ci-worker",
    "secret://roles/ci_worker",
];

pub fn is_allowed_detached_integrator_signer_ref(signer_ref: &str) -> bool {
    if signer_ref == "secret://roles/detached-integrator" {
        return true;
    }
    if let Some(slot) = signer_ref.strip_prefix("secret://roles/detached-integrator/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    false
}

pub fn is_forbidden_detached_integrator_signer_ref(signer_ref: &str) -> bool {
    let lower = signer_ref.to_ascii_lowercase();
    if FORBIDDEN_DETACHED_INTEGRATOR_SIGNER_PREFIXES
        .iter()
        .any(|prefix| {
            lower == *prefix
                || lower
                    .strip_prefix(prefix)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    {
        return true;
    }
    !is_allowed_detached_integrator_signer_ref(signer_ref)
}

/// Fleet role signer prefixes that Review-Fix must never reuse (AAF-01 Section 3.3).
pub const FORBIDDEN_REVIEW_FIX_SIGNER_PREFIXES: &[&str] = &[
    "secret://roles/builder",
    "secret://roles/reviewer",
    "secret://roles/detached-integrator",
    "secret://roles/detached_integrator",
    "secret://roles/integrator",
    "secret://roles/release-agent",
    "secret://roles/release_agent",
    "secret://roles/release",
    "secret://roles/fleet-orchestrator",
    "secret://roles/fleet_orchestrator",
    "secret://roles/orchestrator",
    "secret://roles/agent-doctor",
    "secret://roles/agent_doctor",
    "secret://roles/doctor",
    "secret://roles/ci",
    "secret://roles/ci-worker",
    "secret://roles/ci_worker",
];

pub fn is_allowed_review_fix_signer_ref(signer_ref: &str) -> bool {
    if signer_ref == "secret://roles/review-fixer" {
        return true;
    }
    if let Some(slot) = signer_ref.strip_prefix("secret://roles/review-fixer/") {
        return !slot.is_empty() && !slot.contains('/') && is_valid_identifier(slot);
    }
    false
}

pub fn is_forbidden_review_fix_signer_ref(signer_ref: &str) -> bool {
    let lower = signer_ref.to_ascii_lowercase();
    if FORBIDDEN_REVIEW_FIX_SIGNER_PREFIXES.iter().any(|prefix| {
        lower == *prefix
            || lower
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return true;
    }
    !is_allowed_review_fix_signer_ref(signer_ref)
}

const INLINE_SECRET_MARKERS: &[&str] = &[
    "-----BEGIN ",
    "sk-",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "npm_",
    "AIza",
    "nsec1",
    "AKIA",
    "ASIA",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxr-",
    "xoxs-",
    "glpat-",
    "Bearer ",
];

const SENSITIVE_KEY_NAMES: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "token",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "authorization",
];

const SECRET_REF_ERR_MSG: &str =
    "secret reference field must match secret://<segment>(/<segment>)*";
const INLINE_SECRET_ERR_MSG: &str = "inline secret detected; use a secret:// reference instead";

pub fn has_errors(diagnostics: &[ConfigDiagnostic]) -> bool {
    diagnostics
        .iter()
        .any(|d| d.severity == DiagnosticSeverity::Error)
}

pub fn validate_secret_ref(value: &str) -> bool {
    if value.len() > 256 {
        return false;
    }
    let Some(rest) = value.strip_prefix("secret://") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    rest.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
}

fn contains_token_prefix(value: &str, prefix: &str) -> bool {
    let mut search_from = 0;
    while let Some(rel) = value[search_from..].find(prefix) {
        let start = search_from + rel;
        let at_boundary = start == 0
            || !value[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_ascii_alphanumeric());
        if at_boundary {
            return true;
        }
        let step = value[start..].chars().next().map_or(1, char::len_utf8);
        search_from = start + step;
    }
    false
}

fn contains_url_userinfo(value: &str) -> bool {
    let mut search_from = 0;
    while let Some(rel) = value[search_from..].find("://") {
        let scheme_end = search_from + rel;
        let before = &value[..scheme_end];
        let scheme_len = before
            .bytes()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
            .count();
        let has_valid_scheme =
            scheme_len > 0 && before.as_bytes()[before.len() - scheme_len].is_ascii_alphabetic();
        let after_start = scheme_end + 3;
        if has_valid_scheme {
            let authority_end = value[after_start..]
                .find(|c: char| {
                    matches!(c, '/' | '?' | '#' | '"' | '\'') || c.is_ascii_whitespace()
                })
                .map_or(value.len(), |idx| after_start + idx);
            let authority = &value[after_start..authority_end];
            if let Some((userinfo, host)) = authority.split_once('@')
                && !host.is_empty()
                && userinfo.contains(':')
            {
                return true;
            }
        }
        search_from = after_start;
    }
    false
}

pub fn is_sensitive_key_name(raw_key: &str) -> bool {
    let trimmed = raw_key.trim_start_matches('-').to_ascii_lowercase();
    let normalized = trimmed.replace('-', "_");
    if normalized.ends_with("_ref") {
        return false;
    }
    SENSITIVE_KEY_NAMES.iter().any(|sens| {
        normalized == *sens
            || normalized
                .strip_suffix(sens)
                .is_some_and(|prefix| prefix.ends_with('_'))
    })
}

fn contains_sensitive_flag_or_assignment(value: &str) -> bool {
    let tokens: Vec<&str> = value.split_whitespace().collect();
    for (idx, token) in tokens.iter().enumerate() {
        if let Some((lhs, rhs)) = token.split_once('=') {
            let clean_rhs = rhs.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
            if is_sensitive_key_name(lhs)
                && !clean_rhs.is_empty()
                && !validate_secret_ref(clean_rhs)
            {
                return true;
            }
        } else if token.starts_with('-')
            && is_sensitive_key_name(token)
            && let Some(next) = tokens.get(idx + 1)
        {
            let clean_next = next.trim_matches(|c| matches!(c, '"' | '\'' | ',' | ';'));
            if !clean_next.is_empty()
                && !clean_next.starts_with('-')
                && !validate_secret_ref(clean_next)
            {
                return true;
            }
        }
    }
    false
}

pub fn contains_inline_secret(value: &str) -> bool {
    if validate_secret_ref(value) {
        return false;
    }
    INLINE_SECRET_MARKERS
        .iter()
        .any(|marker| contains_token_prefix(value, marker))
        || contains_url_userinfo(value)
        || contains_sensitive_flag_or_assignment(value)
}

pub fn is_valid_plugin_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_identifier(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(*b, b'.' | b'_' | b'-'))
}

pub fn is_valid_gcp_project_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (6..=30).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes[bytes.len() - 1].is_ascii_alphanumeric()
        && !bytes[bytes.len() - 1].is_ascii_uppercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_gcp_connection(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("tix-") else {
        return false;
    };
    let bytes = rest.as_bytes();
    (2..=59).contains(&bytes.len())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

pub fn is_valid_image_digest(digest: &str) -> bool {
    if digest == "sha256:placeholder" {
        return true;
    }
    let Some(hex_part) = digest.strip_prefix("sha256:") else {
        return false;
    };
    hex_part.len() == 64
        && hex_part
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

pub fn is_valid_git_ref(git_ref: &str) -> bool {
    let bytes = git_ref.as_bytes();
    if !(1..=128).contains(&bytes.len())
        || git_ref == "HEAD"
        || git_ref == "@"
        || git_ref.starts_with('-')
        || git_ref.starts_with('/')
        || git_ref.starts_with('.')
        || git_ref.ends_with('/')
        || git_ref.ends_with('.')
        || git_ref.ends_with(".lock")
        || git_ref.contains("..")
        || git_ref.contains("//")
        || git_ref.contains("@{")
        || git_ref.contains('\\')
        || git_ref.chars().any(|c| c.is_control() || c.is_whitespace())
        || !bytes
            .iter()
            .all(|b| !matches!(*b, b'~' | b'^' | b':' | b'?' | b'*' | b'['))
    {
        return false;
    }
    git_ref.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.starts_with('.')
            && !seg.starts_with('-')
            && !seg.ends_with(".lock")
    })
}

fn is_disallowed_broker_ipv4(ip: std::net::Ipv4Addr) -> bool {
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
}

fn is_disallowed_broker_ipv6(ip: std::net::Ipv6Addr, allow_loopback: bool) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_disallowed_broker_ipv4(v4) || (!allow_loopback && v4.is_loopback());
    }
    let segs = ip.segments();
    // IPv4-compatible ::a.b.c.d
    if segs[0..6] == [0; 6] && !ip.is_unspecified() && !ip.is_loopback() {
        let v4 = std::net::Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_disallowed_broker_ipv4(v4) || (!allow_loopback && v4.is_loopback());
    }
    // NAT64 64:ff9b::/96
    if segs[0] == 0x0064 && segs[1] == 0xff9b {
        let v4 = std::net::Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            segs[6] as u8,
            (segs[7] >> 8) as u8,
            segs[7] as u8,
        );
        return is_disallowed_broker_ipv4(v4) || (!allow_loopback && v4.is_loopback());
    }
    // 6to4 2002::/16
    if segs[0] == 0x2002 {
        let v4 = std::net::Ipv4Addr::new(
            (segs[1] >> 8) as u8,
            segs[1] as u8,
            (segs[2] >> 8) as u8,
            segs[2] as u8,
        );
        return is_disallowed_broker_ipv4(v4) || (!allow_loopback && v4.is_loopback());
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
        || (!allow_loopback && ip.is_loopback())
}

fn is_disallowed_broker_hostname(host: &str) -> bool {
    let lower = host.trim_end_matches('.').to_ascii_lowercase();
    if lower == "metadata.google.internal" || lower == "metadata.goog" {
        return true;
    }
    // Reject decimal/hex/octal integer IPv4 encodings (e.g. 2852039166, 0xa9fea9fe).
    let last_label = lower.rsplit('.').next().unwrap_or("");
    if !last_label.is_empty()
        && (last_label.bytes().all(|b| b.is_ascii_digit()) || last_label.starts_with("0x"))
    {
        return true;
    }
    false
}

fn parse_broker_authority(authority: &str) -> Option<(&str, Option<u16>)> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port_str) = if let Some(rest) = authority.strip_prefix('[') {
        let close = rest.find(']')?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            None
        } else {
            Some(after.strip_prefix(':')?)
        };
        (host, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        if p.contains(':') {
            return None;
        }
        (h, Some(p))
    } else {
        (authority, None)
    };
    if host.is_empty() {
        return None;
    }
    let port = match port_str {
        None => None,
        Some(p) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let parsed: u16 = p.parse().ok()?;
            if parsed == 0 {
                return None;
            }
            Some(parsed)
        }
    };
    Some((host, port))
}

pub fn is_valid_broker_endpoint(endpoint: &str) -> bool {
    if endpoint.is_empty()
        || endpoint.len() > 256
        || endpoint
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
        || endpoint.contains('?')
        || endpoint.contains('#')
    {
        return false;
    }
    if let Some(rest) = endpoint.strip_prefix("unix://") {
        return rest.starts_with('/')
            && rest.len() > 1
            && !rest.contains('@')
            && !rest.contains("..")
            && !rest.contains('\\');
    }
    let (is_http, after_scheme) = if let Some(rest) = endpoint.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = endpoint.strip_prefix("http://") {
        (true, rest)
    } else {
        return false;
    };
    let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let Some((host, _port)) = parse_broker_authority(authority) else {
        return false;
    };
    if is_http {
        return matches!(host, "127.0.0.1" | "::1" | "localhost");
    }
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    if let Ok(v4) = host.parse::<std::net::Ipv4Addr>() {
        return !is_disallowed_broker_ipv4(v4);
    }
    if let Ok(v6) = host.parse::<std::net::Ipv6Addr>() {
        return !is_disallowed_broker_ipv6(v6, true);
    }
    if is_disallowed_broker_hostname(host) {
        return false;
    }
    // Require valid DNS hostname labels (no IPv6 brackets leaked, no empty/invalid labels)
    host.len() <= 253
        && !host.starts_with('.')
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            let lb = label.as_bytes();
            !lb.is_empty()
                && lb.len() <= 63
                && lb[0].is_ascii_alphanumeric()
                && lb[lb.len() - 1].is_ascii_alphanumeric()
                && lb.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

pub fn is_valid_k8s_namespace(ns: &str) -> bool {
    let bytes = ns.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 63
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && (bytes[bytes.len() - 1].is_ascii_lowercase() || bytes[bytes.len() - 1].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

/// Validates builder capacity compatibility with legacy native pool roster
/// rules (`integrations/native-pool/builder_roster.py`).
pub fn validate_native_builder_capacity(count: u32) -> Result<(), ConfigDiagnostic> {
    if matches!(count, 3 | 5) {
        Ok(())
    } else {
        Err(ConfigDiagnostic::error(
            "invalid_native_builder_capacity",
            "pool.builder_capacity",
            format!("native pool builder_capacity must be 3 or 5, got {count}"),
        ))
    }
}

pub fn check_secret_hygiene_string(path: &str, value: &str, out: &mut Vec<ConfigDiagnostic>) {
    if contains_inline_secret(value) {
        out.push(ConfigDiagnostic::error(
            "inline_secret_forbidden",
            path,
            INLINE_SECRET_ERR_MSG,
        ));
    }
}

pub fn check_secret_hygiene_args(
    base_path: &str,
    args: &[String],
    out: &mut Vec<ConfigDiagnostic>,
) {
    let mut skip_next = false;
    for (idx, arg) in args.iter().enumerate() {
        if skip_next {
            skip_next = false;
            continue;
        }
        check_secret_hygiene_string(&format!("{base_path}[{idx}]"), arg, out);
        if arg.starts_with('-')
            && !arg.contains('=')
            && is_sensitive_key_name(arg)
            && let Some(next) = args.get(idx + 1)
            && !validate_secret_ref(next)
        {
            out.push(ConfigDiagnostic::error(
                "inline_secret_forbidden",
                format!("{base_path}[{}]", idx + 1),
                INLINE_SECRET_ERR_MSG,
            ));
            skip_next = true;
        }
    }
}

pub fn check_secret_hygiene_value(path: &str, value: &Value, out: &mut Vec<ConfigDiagnostic>) {
    let leaf_key = path.rsplit('.').next().unwrap_or(path);
    let in_ref = leaf_key.ends_with("_ref");
    let in_sensitive = is_sensitive_key_name(leaf_key);
    check_secret_hygiene_value_inner(path, value, in_ref, in_sensitive, out);
}

pub(crate) fn redact_key_name(key: &str, key_idx: usize) -> String {
    if contains_inline_secret(key) {
        format!("<redacted[{key_idx}]>")
    } else {
        key.to_owned()
    }
}

/// Checks secret hygiene for a single map entry while redacting secret-shaped
/// key names from emitted diagnostic paths without losing sensitivity semantics.
pub fn check_secret_hygiene_entry(
    base_path: &str,
    key: &str,
    key_idx: usize,
    value: &Value,
    out: &mut Vec<ConfigDiagnostic>,
) {
    let safe_key = redact_key_name(key, key_idx);
    let path = if base_path.is_empty() {
        safe_key
    } else {
        format!("{base_path}.{safe_key}")
    };
    let in_ref = key.ends_with("_ref");
    let in_sensitive = !in_ref && is_sensitive_key_name(key);
    check_secret_hygiene_value_inner(&path, value, in_ref, in_sensitive, out);
}

fn check_secret_hygiene_value_inner(
    path: &str,
    value: &Value,
    in_ref: bool,
    in_sensitive: bool,
    out: &mut Vec<ConfigDiagnostic>,
) {
    if in_ref {
        match value {
            Value::String(s) => {
                if !validate_secret_ref(s) {
                    out.push(ConfigDiagnostic::error(
                        "invalid_secret_ref",
                        path,
                        SECRET_REF_ERR_MSG,
                    ));
                }
            }
            Value::Array(items) => {
                if items.is_empty() {
                    out.push(ConfigDiagnostic::error(
                        "invalid_secret_ref",
                        path,
                        SECRET_REF_ERR_MSG,
                    ));
                }
                for (idx, item) in items.iter().enumerate() {
                    check_secret_hygiene_value_inner(
                        &format!("{path}[{idx}]"),
                        item,
                        true,
                        false,
                        out,
                    );
                }
            }
            _ => {
                out.push(ConfigDiagnostic::error(
                    "invalid_secret_ref",
                    path,
                    SECRET_REF_ERR_MSG,
                ));
            }
        }
        return;
    }

    match value {
        Value::String(s) => {
            if in_sensitive {
                if !validate_secret_ref(s) {
                    out.push(ConfigDiagnostic::error(
                        "inline_secret_forbidden",
                        path,
                        INLINE_SECRET_ERR_MSG,
                    ));
                }
            } else {
                check_secret_hygiene_string(path, s, out);
            }
        }
        Value::Array(items) => {
            let mut skip_next = false;
            for (idx, item) in items.iter().enumerate() {
                if skip_next {
                    skip_next = false;
                    continue;
                }
                check_secret_hygiene_value_inner(
                    &format!("{path}[{idx}]"),
                    item,
                    false,
                    in_sensitive,
                    out,
                );
                if let Value::String(flag) = item
                    && flag.starts_with('-')
                    && !flag.contains('=')
                    && is_sensitive_key_name(flag)
                    && let Some(Value::String(next)) = items.get(idx + 1)
                    && !validate_secret_ref(next)
                {
                    out.push(ConfigDiagnostic::error(
                        "inline_secret_forbidden",
                        format!("{path}[{}]", idx + 1),
                        INLINE_SECRET_ERR_MSG,
                    ));
                    skip_next = true;
                }
            }
        }
        Value::Object(map) => {
            for (k_idx, (k, v)) in map.iter().enumerate() {
                let safe_k = redact_key_name(k, k_idx);
                let child = if path.is_empty() {
                    safe_k
                } else {
                    format!("{path}.{safe_k}")
                };
                let child_ref = k.ends_with("_ref");
                let child_sensitive = !child_ref && (in_sensitive || is_sensitive_key_name(k));
                check_secret_hygiene_value_inner(&child, v, child_ref, child_sensitive, out);
            }
        }
        _ => {
            if in_sensitive {
                out.push(ConfigDiagnostic::error(
                    "inline_secret_forbidden",
                    path,
                    INLINE_SECRET_ERR_MSG,
                ));
            }
        }
    }
}

fn check_secret_ref_field(path: &str, value: &str, out: &mut Vec<ConfigDiagnostic>) {
    if !validate_secret_ref(value) {
        out.push(ConfigDiagnostic::error(
            "invalid_secret_ref",
            path,
            SECRET_REF_ERR_MSG,
        ));
    }
}

fn check_bounded_string(path: &str, value: &str, max_len: usize, out: &mut Vec<ConfigDiagnostic>) {
    if value.trim().is_empty() {
        out.push(ConfigDiagnostic::error(
            "empty_field",
            path,
            "field must not be empty",
        ));
    } else if value.chars().count() > max_len {
        out.push(ConfigDiagnostic::error(
            "string_too_long",
            path,
            format!("field exceeds maximum length of {max_len} characters"),
        ));
    }
}

fn check_optional_bounded_string(
    path: &str,
    value: Option<&str>,
    max_len: usize,
    out: &mut Vec<ConfigDiagnostic>,
) {
    if let Some(s) = value {
        check_bounded_string(path, s, max_len, out);
    }
}

fn check_max_len(path: &str, value: &str, max_len: usize, out: &mut Vec<ConfigDiagnostic>) {
    if value.chars().count() > max_len {
        out.push(ConfigDiagnostic::error(
            "string_too_long",
            path,
            format!("field exceeds maximum length of {max_len} characters"),
        ));
    }
}

fn check_devcontainer_bounds(
    prefix: &str,
    memory: Option<&str>,
    network: Option<&str>,
    cpus: Option<f64>,
    pids_limit: Option<u32>,
    out: &mut Vec<ConfigDiagnostic>,
) {
    check_optional_bounded_string(&format!("{prefix}.memory"), memory, 32, out);
    check_optional_bounded_string(&format!("{prefix}.network"), network, 64, out);
    if let Some(c) = cpus
        && (!c.is_finite() || c <= 0.0 || c > 128.0)
    {
        out.push(ConfigDiagnostic::error(
            "invalid_cpus",
            format!("{prefix}.cpus"),
            "devcontainer cpus must be finite and within (0, 128]",
        ));
    }
    if let Some(pids) = pids_limit
        && (pids == 0 || pids > 65536)
    {
        out.push(ConfigDiagnostic::error(
            "invalid_pids_limit",
            format!("{prefix}.pids_limit"),
            "devcontainer pids_limit must be within 1..=65536",
        ));
    }
}

pub fn validate_central_config(config: &CentralConfig) -> Vec<ConfigDiagnostic> {
    let mut diags = Vec::new();

    if config.schema_version != SUPPORTED_SCHEMA_VERSION {
        diags.push(ConfigDiagnostic::error(
            "unsupported_schema_version",
            "schema_version",
            format!(
                "unsupported schema_version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                config.schema_version
            ),
        ));
    }

    // Agents
    if !VALID_HARNESSES.contains(&config.agents.default_harness.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "agents.default_harness",
            "unknown harness",
        ));
    }
    if !VALID_ORCHESTRATORS.contains(&config.agents.default_orchestrator.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_orchestrator",
            "agents.default_orchestrator",
            "unknown orchestrator",
        ));
    }
    if config.agents.max_count == 0 || config.agents.max_count > 64 {
        diags.push(ConfigDiagnostic::error(
            "invalid_count",
            "agents.max_count",
            format!(
                "agents.max_count must be within 1..=64, got {}",
                config.agents.max_count
            ),
        ));
    }
    if config.agents.default_count == 0 || config.agents.default_count > config.agents.max_count {
        diags.push(ConfigDiagnostic::error(
            "invalid_count",
            "agents.default_count",
            format!(
                "agents.default_count ({}) must be within 1..=agents.max_count ({})",
                config.agents.default_count, config.agents.max_count
            ),
        ));
    }

    // Placement
    let mut allowed_set = BTreeSet::new();
    if config.placement.allowed.is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_allowed_placements",
            "placement.allowed",
            "placement.allowed must contain at least one target",
        ));
    }
    for (idx, target) in config.placement.allowed.iter().enumerate() {
        let p = format!("placement.allowed[{idx}]");
        if !VALID_PLACEMENTS.contains(&target.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_placement",
                p,
                "unknown placement target",
            ));
        } else if !allowed_set.insert(target.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "duplicate_placement",
                p,
                "duplicate placement target",
            ));
        }
    }
    if !allowed_set.contains(config.placement.default.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "disallowed_placement",
            "placement.default",
            "placement.default is not in placement.allowed",
        ));
    }
    let mut local_providers = BTreeSet::new();
    if config.placement.local_allowed_providers.is_empty() {
        diags.push(ConfigDiagnostic::error(
            "empty_local_providers",
            "placement.local_allowed_providers",
            "placement.local_allowed_providers must not be empty",
        ));
    }
    for (idx, provider) in config.placement.local_allowed_providers.iter().enumerate() {
        let p = format!("placement.local_allowed_providers[{idx}]");
        if !VALID_LOCAL_PROVIDERS.contains(&provider.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_local_provider",
                p,
                "unknown local provider",
            ));
        } else if !local_providers.insert(provider.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "duplicate_local_provider",
                p,
                "duplicate local provider",
            ));
        }
    }

    // Presets and profiles
    for (idx, (name, preset)) in config.agents.presets.iter().enumerate() {
        let safe_name = redact_key_name(name, idx);
        let base = format!("agents.presets.{safe_name}");
        if !is_valid_identifier(name) {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                &base,
                "invalid preset identifier",
            ));
        }
        if !VALID_HARNESSES.contains(&preset.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_harness",
                format!("{base}.harness"),
                "unknown harness",
            ));
        }
        check_bounded_string(&format!("{base}.model"), &preset.model, 128, &mut diags);
        if let Some(ref desc) = preset.description {
            check_max_len(&format!("{base}.description"), desc, 512, &mut diags);
        }
        for (idx, arg) in preset.args.iter().enumerate() {
            check_max_len(&format!("{base}.args[{idx}]"), arg, 512, &mut diags);
        }
        check_secret_hygiene_args(&format!("{base}.args"), &preset.args, &mut diags);
    }

    for (idx, (name, profile)) in config.agents.profiles.iter().enumerate() {
        let safe_name = redact_key_name(name, idx);
        let base = format!("agents.profiles.{safe_name}");
        if !is_valid_identifier(name) {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                &base,
                "invalid profile identifier",
            ));
        }
        if !VALID_HARNESSES.contains(&profile.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_harness",
                format!("{base}.harness"),
                "unknown harness",
            ));
        }
        check_bounded_string(&format!("{base}.model"), &profile.model, 128, &mut diags);
        if !VALID_ORCHESTRATORS.contains(&profile.orchestrator.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_orchestrator",
                format!("{base}.orchestrator"),
                "unknown orchestrator",
            ));
        }
        if let Some(count) = profile.count
            && (count == 0 || count > config.agents.max_count)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_count",
                format!("{base}.count"),
                format!(
                    "profile count ({count}) must be within 1..=agents.max_count ({})",
                    config.agents.max_count
                ),
            ));
        }
        if let Some(ref placement) = profile.placement
            && !allowed_set.contains(placement.as_str())
        {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                format!("{base}.placement"),
                "profile placement is not in placement.allowed",
            ));
        }
        if let Some(ref cp) = profile.cloud_profile
            && !is_valid_identifier(cp)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                format!("{base}.cloud_profile"),
                "invalid cloud_profile identifier",
            ));
        }
        if let Some(ref sp) = profile.sandbox_profile
            && !is_valid_identifier(sp)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                format!("{base}.sandbox_profile"),
                "invalid sandbox_profile identifier",
            ));
        }
        if let Some(ref preset_name) = profile.preset
            && !is_valid_identifier(preset_name)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                format!("{base}.preset"),
                "invalid preset identifier",
            ));
        }
        for (idx, arg) in profile.args.iter().enumerate() {
            check_max_len(&format!("{base}.args[{idx}]"), arg, 512, &mut diags);
        }
        check_secret_hygiene_args(&format!("{base}.args"), &profile.args, &mut diags);
    }

    // Clouds: GCP
    check_secret_ref_field(
        "clouds.gcp.secret_ref",
        &config.clouds.gcp.secret_ref,
        &mut diags,
    );
    check_bounded_string(
        "clouds.gcp.region",
        &config.clouds.gcp.region,
        64,
        &mut diags,
    );
    check_optional_bounded_string(
        "clouds.gcp.zone",
        config.clouds.gcp.zone.as_deref(),
        64,
        &mut diags,
    );
    if config.clouds.gcp.enabled {
        if config.clouds.gcp.project_id == "placeholder-project" {
            diags.push(ConfigDiagnostic::error(
                "placeholder_project_id",
                "clouds.gcp.project_id",
                "clouds.gcp.project_id must not be 'placeholder-project' when GCP is enabled",
            ));
        } else if !is_valid_gcp_project_id(&config.clouds.gcp.project_id) {
            diags.push(ConfigDiagnostic::error(
                "invalid_gcp_project_id",
                "clouds.gcp.project_id",
                "invalid GCP project_id",
            ));
        }
    } else {
        check_bounded_string(
            "clouds.gcp.project_id",
            &config.clouds.gcp.project_id,
            64,
            &mut diags,
        );
    }
    if let Some(ref conn) = config.clouds.gcp.connection
        && !is_valid_gcp_connection(conn)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_gcp_connection",
            "clouds.gcp.connection",
            "invalid GCP connection name",
        ));
    }
    for (idx, (name, profile)) in config.clouds.gcp.profiles.iter().enumerate() {
        let safe_name = redact_key_name(name, idx);
        let base = format!("clouds.gcp.profiles.{safe_name}");
        if let Some(ref sr) = profile.secret_ref {
            check_secret_ref_field(&format!("{base}.secret_ref"), sr, &mut diags);
        }
        check_optional_bounded_string(
            &format!("{base}.region"),
            profile.region.as_deref(),
            64,
            &mut diags,
        );
        check_optional_bounded_string(
            &format!("{base}.zone"),
            profile.zone.as_deref(),
            64,
            &mut diags,
        );
        if let Some(ref conn) = profile.connection
            && !is_valid_gcp_connection(conn)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_gcp_connection",
                format!("{base}.connection"),
                "invalid GCP connection name",
            ));
        }
        if let Some(ref pid) = profile.project_id
            && pid != "placeholder-project"
            && !is_valid_gcp_project_id(pid)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_gcp_project_id",
                format!("{base}.project_id"),
                "invalid GCP project_id",
            ));
        }
    }

    // Clouds: Cloudflare
    check_secret_ref_field(
        "clouds.cloudflare.account_ref",
        &config.clouds.cloudflare.account_ref,
        &mut diags,
    );
    check_optional_bounded_string(
        "clouds.cloudflare.worker_name",
        config.clouds.cloudflare.worker_name.as_deref(),
        64,
        &mut diags,
    );
    for (idx, (name, profile)) in config.clouds.cloudflare.profiles.iter().enumerate() {
        let safe_name = redact_key_name(name, idx);
        let base = format!("clouds.cloudflare.profiles.{safe_name}");
        if let Some(ref ar) = profile.account_ref {
            check_secret_ref_field(&format!("{base}.account_ref"), ar, &mut diags);
        }
        check_optional_bounded_string(
            &format!("{base}.worker_name"),
            profile.worker_name.as_deref(),
            64,
            &mut diags,
        );
    }

    // Sandboxes
    if !is_valid_image_digest(&config.sandboxes.devcontainer.image_digest) {
        diags.push(ConfigDiagnostic::error(
            "invalid_image_digest",
            "sandboxes.devcontainer.image_digest",
            "image_digest must be 'sha256:placeholder' or 'sha256:<64 lowercase hex chars>'",
        ));
    } else if config.sandboxes.devcontainer.image_digest == "sha256:placeholder"
        && (config.placement.default == "devcontainer"
            || (config.listeners.ci.enabled && config.listeners.ci.placement == "devcontainer"))
    {
        diags.push(ConfigDiagnostic::warning(
            "placeholder_image_digest",
            "sandboxes.devcontainer.image_digest",
            "devcontainer image_digest uses placeholder; pin a sha256 digest before CI execution",
        ));
    }
    check_devcontainer_bounds(
        "sandboxes.devcontainer",
        config.sandboxes.devcontainer.memory.as_deref(),
        config.sandboxes.devcontainer.network.as_deref(),
        config.sandboxes.devcontainer.cpus,
        config.sandboxes.devcontainer.pids_limit,
        &mut diags,
    );
    for (idx, (name, prof)) in config.sandboxes.devcontainer.profiles.iter().enumerate() {
        let safe_name = redact_key_name(name, idx);
        let base = format!("sandboxes.devcontainer.profiles.{safe_name}");
        if let Some(ref d) = prof.image_digest
            && !is_valid_image_digest(d)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_image_digest",
                format!("{base}.image_digest"),
                "image_digest must be 'sha256:placeholder' or 'sha256:<64 lowercase hex chars>'",
            ));
        }
        check_devcontainer_bounds(
            &base,
            prof.memory.as_deref(),
            prof.network.as_deref(),
            prof.cpus,
            prof.pids_limit,
            &mut diags,
        );
    }

    if !is_valid_identifier(&config.sandboxes.localvm.profile) {
        diags.push(ConfigDiagnostic::error(
            "invalid_identifier",
            "sandboxes.localvm.profile",
            "invalid localvm profile identifier",
        ));
    }
    for (idx, (name, prof)) in config.sandboxes.localvm.profiles.iter().enumerate() {
        if let Some(ref p) = prof.profile
            && !is_valid_identifier(p)
        {
            let safe_name = redact_key_name(name, idx);
            diags.push(ConfigDiagnostic::error(
                "invalid_identifier",
                format!("sandboxes.localvm.profiles.{safe_name}.profile"),
                "invalid localvm profile identifier",
            ));
        }
    }

    if !is_valid_k8s_namespace(&config.sandboxes.kubernetes.namespace) {
        diags.push(ConfigDiagnostic::error(
            "invalid_kubernetes_namespace",
            "sandboxes.kubernetes.namespace",
            "invalid Kubernetes namespace",
        ));
    }
    check_optional_bounded_string(
        "sandboxes.kubernetes.context",
        config.sandboxes.kubernetes.context.as_deref(),
        128,
        &mut diags,
    );
    for (idx, (name, prof)) in config.sandboxes.kubernetes.profiles.iter().enumerate() {
        let safe_name = redact_key_name(name, idx);
        let base = format!("sandboxes.kubernetes.profiles.{safe_name}");
        if let Some(ref ns) = prof.namespace
            && !is_valid_k8s_namespace(ns)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_kubernetes_namespace",
                format!("{base}.namespace"),
                "invalid Kubernetes namespace",
            ));
        }
        check_optional_bounded_string(
            &format!("{base}.context"),
            prof.context.as_deref(),
            128,
            &mut diags,
        );
    }

    // Listeners: CI (max_slots enforced even when disabled, matching schema.json)
    if config.listeners.ci.max_slots == 0 || config.listeners.ci.max_slots > 64 {
        diags.push(ConfigDiagnostic::error(
            "invalid_max_slots",
            "listeners.ci.max_slots",
            format!(
                "listeners.ci.max_slots must be within 1..=64, got {}",
                config.listeners.ci.max_slots
            ),
        ));
    }
    if !allowed_set.contains(config.listeners.ci.placement.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "disallowed_placement",
            "listeners.ci.placement",
            "listeners.ci.placement is not in placement.allowed",
        ));
    }
    if let Some(ref h) = config.listeners.ci.harness
        && !VALID_HARNESSES.contains(&h.as_str())
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "listeners.ci.harness",
            "unknown harness",
        ));
    }
    if let Some(ref o) = config.listeners.ci.orchestrator
        && !VALID_ORCHESTRATORS.contains(&o.as_str())
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_orchestrator",
            "listeners.ci.orchestrator",
            "unknown orchestrator",
        ));
    }
    if let Some(ref sr) = config.listeners.ci.signer_ref {
        check_secret_ref_field("listeners.ci.signer_ref", sr, &mut diags);
    }

    // Listeners: Review
    if !VALID_HARNESSES.contains(&config.listeners.review.harness.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_harness",
            "listeners.review.harness",
            "unknown harness",
        ));
    }
    if !VALID_REVIEW_MODES.contains(&config.listeners.review.mode.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "invalid_review_mode",
            "listeners.review.mode",
            "unknown review mode",
        ));
    }
    if !allowed_set.contains(config.listeners.review.placement.as_str()) {
        diags.push(ConfigDiagnostic::error(
            "disallowed_placement",
            "listeners.review.placement",
            "listeners.review.placement is not in placement.allowed",
        ));
    }
    check_secret_ref_field(
        "listeners.review.signer_ref",
        &config.listeners.review.signer_ref,
        &mut diags,
    );
    check_optional_bounded_string(
        "listeners.review.model",
        config.listeners.review.model.as_deref(),
        128,
        &mut diags,
    );
    if let Some(slots) = config.listeners.review.max_slots
        && (slots == 0 || slots > 64)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_max_slots",
            "listeners.review.max_slots",
            format!("listeners.review.max_slots must be within 1..=64, got {slots}"),
        ));
    }
    for (idx, arg) in config.listeners.review.args.iter().enumerate() {
        check_max_len(
            &format!("listeners.review.args[{idx}]"),
            arg,
            512,
            &mut diags,
        );
    }
    check_secret_hygiene_args(
        "listeners.review.args",
        &config.listeners.review.args,
        &mut diags,
    );

    // Listeners: Review-Fix (AAF-02)
    if let Some(ref rf) = config.listeners.review_fix {
        if !VALID_HARNESSES.contains(&rf.harness.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_harness",
                "listeners.review_fix.harness",
                "unknown harness",
            ));
        }
        if !allowed_set.contains(rf.placement.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                "listeners.review_fix.placement",
                "listeners.review_fix.placement is not in placement.allowed",
            ));
        }
        check_secret_ref_field(
            "listeners.review_fix.signer_ref",
            &rf.signer_ref,
            &mut diags,
        );
        if rf.signer_ref == config.listeners.review.signer_ref
            || config
                .listeners
                .ci
                .signer_ref
                .as_deref()
                .is_some_and(|ci_sr| ci_sr == rf.signer_ref)
        {
            diags.push(ConfigDiagnostic::error(
                "duplicate_listener_signer_ref",
                "listeners.review_fix.signer_ref",
                "listeners.review_fix.signer_ref must be disjoint from other listener signer_refs",
            ));
        } else if is_forbidden_review_fix_signer_ref(&rf.signer_ref) {
            diags.push(ConfigDiagnostic::error(
                "forbidden_listener_signer_ref",
                "listeners.review_fix.signer_ref",
                "listeners.review_fix.signer_ref must not reuse another autonomous fleet role signer",
            ));
        }
        check_optional_bounded_string(
            "listeners.review_fix.model",
            rf.model.as_deref(),
            128,
            &mut diags,
        );
        if let Some(slots) = rf.max_slots
            && (slots == 0 || slots > 64)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_slots",
                "listeners.review_fix.max_slots",
                format!("listeners.review_fix.max_slots must be within 1..=64, got {slots}"),
            ));
        }
        if rf.max_retries == 0 || rf.max_retries > 16 {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_retries",
                "listeners.review_fix.max_retries",
                format!(
                    "listeners.review_fix.max_retries must be within 1..=16, got {}",
                    rf.max_retries
                ),
            ));
        }
        if !is_valid_git_ref(&rf.base_branch) {
            diags.push(ConfigDiagnostic::error(
                "invalid_git_ref",
                "listeners.review_fix.base_branch",
                "listeners.review_fix.base_branch must be a safe git ref (1..=128 bytes)",
            ));
        }
        if let Some(ref endpoint) = rf.broker_endpoint {
            check_secret_hygiene_string(
                "listeners.review_fix.broker_endpoint",
                endpoint,
                &mut diags,
            );
            if !is_valid_broker_endpoint(endpoint) {
                diags.push(ConfigDiagnostic::error(
                    "invalid_broker_endpoint",
                    "listeners.review_fix.broker_endpoint",
                    "broker_endpoint must use public https://, loopback http://, or unix:// without userinfo, query, or fragment",
                ));
            }
        }
        for (idx, arg) in rf.args.iter().enumerate() {
            check_max_len(
                &format!("listeners.review_fix.args[{idx}]"),
                arg,
                512,
                &mut diags,
            );
        }
        check_secret_hygiene_args("listeners.review_fix.args", &rf.args, &mut diags);
    }

    // Listeners: Detached-Review Integrator (AAF-03)
    if let Some(ref di) = config.listeners.detached_integrator {
        if !allowed_set.contains(di.placement.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                "listeners.detached_integrator.placement",
                "listeners.detached_integrator.placement is not in placement.allowed",
            ));
        }
        check_secret_ref_field(
            "listeners.detached_integrator.signer_ref",
            &di.signer_ref,
            &mut diags,
        );
        if di.signer_ref == config.listeners.review.signer_ref
            || config
                .listeners
                .ci
                .signer_ref
                .as_deref()
                .is_some_and(|ci_sr| ci_sr == di.signer_ref)
            || config
                .listeners
                .review_fix
                .as_ref()
                .is_some_and(|rf| rf.signer_ref == di.signer_ref)
        {
            diags.push(ConfigDiagnostic::error(
                "duplicate_listener_signer_ref",
                "listeners.detached_integrator.signer_ref",
                "listeners.detached_integrator.signer_ref must be disjoint from other listener signer_refs",
            ));
        } else if is_forbidden_detached_integrator_signer_ref(&di.signer_ref) {
            diags.push(ConfigDiagnostic::error(
                "forbidden_listener_signer_ref",
                "listeners.detached_integrator.signer_ref",
                "listeners.detached_integrator.signer_ref must not reuse another autonomous fleet role signer",
            ));
        }
        if let Some(slots) = di.max_slots
            && (slots == 0 || slots > 64)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_slots",
                "listeners.detached_integrator.max_slots",
                format!(
                    "listeners.detached_integrator.max_slots must be within 1..=64, got {slots}"
                ),
            ));
        }
        if di.max_retries == 0 || di.max_retries > 16 {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_retries",
                "listeners.detached_integrator.max_retries",
                format!(
                    "listeners.detached_integrator.max_retries must be within 1..=16, got {}",
                    di.max_retries
                ),
            ));
        }
        if !is_valid_git_ref(&di.base_branch) {
            diags.push(ConfigDiagnostic::error(
                "invalid_git_ref",
                "listeners.detached_integrator.base_branch",
                "listeners.detached_integrator.base_branch must be a safe git ref (1..=128 bytes)",
            ));
        }
        if !VALID_MERGE_STRATEGIES.contains(&di.merge_strategy.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_merge_strategy",
                "listeners.detached_integrator.merge_strategy",
                "listeners.detached_integrator.merge_strategy must be squash, merge, or rebase",
            ));
        }
        if let Some(ref endpoint) = di.merge_endpoint {
            check_secret_hygiene_string(
                "listeners.detached_integrator.merge_endpoint",
                endpoint,
                &mut diags,
            );
            if !is_valid_broker_endpoint(endpoint) {
                diags.push(ConfigDiagnostic::error(
                    "invalid_broker_endpoint",
                    "listeners.detached_integrator.merge_endpoint",
                    "merge_endpoint must use public https://, loopback http://, or unix:// without userinfo, query, or fragment",
                ));
            }
        }
    }

    // Listeners: Isolated Release Agent (AAF-04)
    if let Some(ref ra) = config.listeners.release_agent {
        if !allowed_set.contains(ra.placement.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                "listeners.release_agent.placement",
                "listeners.release_agent.placement is not in placement.allowed",
            ));
        }
        if !VALID_RELEASE_NETWORK_ISOLATION_MODES.contains(&ra.network_isolation_mode.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_release_isolation_mode",
                "listeners.release_agent.network_isolation_mode",
                "listeners.release_agent.network_isolation_mode must be dedicated-host, devcontainer-egress-fence, localvm-isolated, or kubernetes-network-policy",
            ));
        } else if !placement_matches_release_isolation(&ra.placement, &ra.network_isolation_mode) {
            diags.push(ConfigDiagnostic::error(
                "incompatible_release_isolation",
                "listeners.release_agent.network_isolation_mode",
                "listeners.release_agent.network_isolation_mode does not match placement",
            ));
        }
        check_secret_ref_field(
            "listeners.release_agent.signer_ref",
            &ra.signer_ref,
            &mut diags,
        );
        if ra.signer_ref == config.listeners.review.signer_ref
            || config
                .listeners
                .ci
                .signer_ref
                .as_deref()
                .is_some_and(|ci_sr| ci_sr == ra.signer_ref)
            || config
                .listeners
                .review_fix
                .as_ref()
                .is_some_and(|rf| rf.signer_ref == ra.signer_ref)
            || config
                .listeners
                .detached_integrator
                .as_ref()
                .is_some_and(|di| di.signer_ref == ra.signer_ref)
        {
            diags.push(ConfigDiagnostic::error(
                "duplicate_listener_signer_ref",
                "listeners.release_agent.signer_ref",
                "listeners.release_agent.signer_ref must be disjoint from other listener signer_refs",
            ));
        } else if is_forbidden_release_agent_signer_ref(&ra.signer_ref) {
            diags.push(ConfigDiagnostic::error(
                "forbidden_listener_signer_ref",
                "listeners.release_agent.signer_ref",
                "listeners.release_agent.signer_ref must not reuse another autonomous fleet role signer",
            ));
        }
        check_secret_ref_field(
            "listeners.release_agent.tag_key_ref",
            &ra.tag_key_ref,
            &mut diags,
        );
        if ra.tag_key_ref == ra.signer_ref
            || ra.tag_key_ref == config.listeners.review.signer_ref
            || config
                .listeners
                .ci
                .signer_ref
                .as_deref()
                .is_some_and(|ci_sr| ci_sr == ra.tag_key_ref)
            || config
                .listeners
                .review_fix
                .as_ref()
                .is_some_and(|rf| rf.signer_ref == ra.tag_key_ref)
            || config
                .listeners
                .detached_integrator
                .as_ref()
                .is_some_and(|di| di.signer_ref == ra.tag_key_ref)
        {
            diags.push(ConfigDiagnostic::error(
                "duplicate_listener_signer_ref",
                "listeners.release_agent.tag_key_ref",
                "listeners.release_agent.tag_key_ref must be disjoint from signer_ref and other listeners",
            ));
        } else if !is_allowed_release_tag_key_ref(&ra.tag_key_ref, &ra.signer_ref) {
            diags.push(ConfigDiagnostic::error(
                "forbidden_release_tag_key_ref",
                "listeners.release_agent.tag_key_ref",
                "listeners.release_agent.tag_key_ref must be scoped under secret://roles/release-agent/ or secret://release/",
            ));
        }
        if !VALID_RELEASE_MODES.contains(&ra.release_mode.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "invalid_release_mode",
                "listeners.release_agent.release_mode",
                "listeners.release_agent.release_mode must be shadow or production",
            ));
        } else if !is_valid_release_repository(&ra.repository) || ra.repository_id <= 0 {
            diags.push(ConfigDiagnostic::error(
                "invalid_release_repository",
                "listeners.release_agent.repository",
                "listeners.release_agent.repository must be owner/repo with a positive repository_id",
            ));
        } else if ra.release_mode == "production"
            && (!ra
                .repository
                .eq_ignore_ascii_case(OFFICIAL_PRODUCTION_REPOSITORY)
                || ra.repository_id != OFFICIAL_PRODUCTION_REPOSITORY_ID)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_production_release_target",
                "listeners.release_agent.repository",
                "production release_mode only allows epiphytic/tixology (id 1481722192)",
            ));
        } else if ra.release_mode == "shadow"
            && (ra
                .repository
                .eq_ignore_ascii_case(OFFICIAL_PRODUCTION_REPOSITORY)
                || ra.repository_id == OFFICIAL_PRODUCTION_REPOSITORY_ID)
        {
            diags.push(ConfigDiagnostic::error(
                "forbidden_shadow_production_target",
                "listeners.release_agent.repository",
                "shadow release_mode forbids epiphytic/tixology (id 1481722192)",
            ));
        }
        if let Some(slots) = ra.max_slots
            && (slots == 0 || slots > 64)
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_slots",
                "listeners.release_agent.max_slots",
                format!("listeners.release_agent.max_slots must be within 1..=64, got {slots}"),
            ));
        }
        if ra.max_retries == 0 || ra.max_retries > 16 {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_retries",
                "listeners.release_agent.max_retries",
                format!(
                    "listeners.release_agent.max_retries must be within 1..=16, got {}",
                    ra.max_retries
                ),
            ));
        }
        if !is_valid_git_ref(&ra.base_branch) {
            diags.push(ConfigDiagnostic::error(
                "invalid_git_ref",
                "listeners.release_agent.base_branch",
                "listeners.release_agent.base_branch must be a safe git ref (1..=128 bytes)",
            ));
        }
        if ra.egress_allowlist.is_empty() || ra.egress_allowlist.len() > 16 {
            diags.push(ConfigDiagnostic::error(
                "invalid_release_egress_origin",
                "listeners.release_agent.egress_allowlist",
                "listeners.release_agent.egress_allowlist must contain 1..=16 origins",
            ));
        } else {
            let mut seen_origins = BTreeSet::new();
            for (idx, origin) in ra.egress_allowlist.iter().enumerate() {
                let path = format!("listeners.release_agent.egress_allowlist[{idx}]");
                check_secret_hygiene_string(&path, origin, &mut diags);
                if !is_valid_release_egress_origin(origin)
                    || !seen_origins.insert(origin.to_ascii_lowercase())
                {
                    diags.push(ConfigDiagnostic::error(
                        "invalid_release_egress_origin",
                        path,
                        "egress_allowlist entries must be unique origin-only public https:// or loopback http:// URLs",
                    ));
                }
            }
        }
        if ra.allow_production_deploy {
            diags.push(ConfigDiagnostic::error(
                "production_deploy_forbidden",
                "listeners.release_agent.allow_production_deploy",
                "production deployment outside GitHub Releases requires explicit operator authorization",
            ));
        }
    }

    // Listeners: Fleet Orchestrator (AAF-05)
    if let Some(ref fo) = config.listeners.fleet_orchestrator {
        if !allowed_set.contains(fo.placement.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                "listeners.fleet_orchestrator.placement",
                "listeners.fleet_orchestrator.placement is not in placement.allowed",
            ));
        }
        check_secret_ref_field(
            "listeners.fleet_orchestrator.signer_ref",
            &fo.signer_ref,
            &mut diags,
        );
        if fo.signer_ref == config.listeners.review.signer_ref
            || config
                .listeners
                .ci
                .signer_ref
                .as_deref()
                .is_some_and(|ci_sr| ci_sr == fo.signer_ref)
            || config
                .listeners
                .review_fix
                .as_ref()
                .is_some_and(|rf| rf.signer_ref == fo.signer_ref)
            || config
                .listeners
                .detached_integrator
                .as_ref()
                .is_some_and(|di| di.signer_ref == fo.signer_ref)
            || config
                .listeners
                .release_agent
                .as_ref()
                .is_some_and(|ra| ra.signer_ref == fo.signer_ref || ra.tag_key_ref == fo.signer_ref)
        {
            diags.push(ConfigDiagnostic::error(
                "duplicate_listener_signer_ref",
                "listeners.fleet_orchestrator.signer_ref",
                "listeners.fleet_orchestrator.signer_ref must be disjoint from other listener signer_refs",
            ));
        } else if is_forbidden_fleet_orchestrator_signer_ref(&fo.signer_ref) {
            diags.push(ConfigDiagnostic::error(
                "forbidden_listener_signer_ref",
                "listeners.fleet_orchestrator.signer_ref",
                "listeners.fleet_orchestrator.signer_ref must be scoped to secret://roles/fleet-orchestrator",
            ));
        }
        if !is_valid_git_ref(&fo.base_branch) {
            diags.push(ConfigDiagnostic::error(
                "invalid_git_ref",
                "listeners.fleet_orchestrator.base_branch",
                "listeners.fleet_orchestrator.base_branch must be a safe git ref (1..=128 bytes)",
            ));
        }
        if fo.builder_slots == 0 || fo.builder_slots > 64 {
            diags.push(ConfigDiagnostic::error(
                "invalid_builder_slots",
                "listeners.fleet_orchestrator.builder_slots",
                format!(
                    "listeners.fleet_orchestrator.builder_slots must be within 1..=64, got {}",
                    fo.builder_slots
                ),
            ));
        }
        if !(60..=3600).contains(&fo.slot_lease_seconds) {
            diags.push(ConfigDiagnostic::error(
                "invalid_slot_lease_seconds",
                "listeners.fleet_orchestrator.slot_lease_seconds",
                format!(
                    "listeners.fleet_orchestrator.slot_lease_seconds must be within 60..=3600, got {}",
                    fo.slot_lease_seconds
                ),
            ));
        }
        if !(1..=300).contains(&fo.poll_interval_seconds) {
            diags.push(ConfigDiagnostic::error(
                "invalid_poll_interval_seconds",
                "listeners.fleet_orchestrator.poll_interval_seconds",
                format!(
                    "listeners.fleet_orchestrator.poll_interval_seconds must be within 1..=300, got {}",
                    fo.poll_interval_seconds
                ),
            ));
        }
        if !(10..=3600).contains(&fo.drain_timeout_seconds) {
            diags.push(ConfigDiagnostic::error(
                "invalid_drain_timeout_seconds",
                "listeners.fleet_orchestrator.drain_timeout_seconds",
                format!(
                    "listeners.fleet_orchestrator.drain_timeout_seconds must be within 10..=3600, got {}",
                    fo.drain_timeout_seconds
                ),
            ));
        }
        if fo.max_recovery_attempts == 0 || fo.max_recovery_attempts > 16 {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_recovery_attempts",
                "listeners.fleet_orchestrator.max_recovery_attempts",
                format!(
                    "listeners.fleet_orchestrator.max_recovery_attempts must be within 1..=16, got {}",
                    fo.max_recovery_attempts
                ),
            ));
        }
        if fo.fallback_presets.len() > 16 {
            diags.push(ConfigDiagnostic::error(
                "invalid_fallback_presets",
                "listeners.fleet_orchestrator.fallback_presets",
                "listeners.fleet_orchestrator.fallback_presets may contain at most 16 entries",
            ));
        } else {
            let mut seen_presets = BTreeSet::new();
            for (idx, preset) in fo.fallback_presets.iter().enumerate() {
                let path = format!("listeners.fleet_orchestrator.fallback_presets[{idx}]");
                check_secret_hygiene_string(&path, preset, &mut diags);
                if !seen_presets.insert(preset.as_str()) {
                    diags.push(ConfigDiagnostic::error(
                        "duplicate_fallback_preset",
                        &path,
                        format!("duplicate fallback preset '{preset}'"),
                    ));
                } else if !config.agents.presets.contains_key(preset) {
                    diags.push(ConfigDiagnostic::error(
                        "unknown_fallback_preset",
                        &path,
                        format!("fallback preset '{preset}' is not defined in agents.presets"),
                    ));
                }
            }
        }
        if let Some(ref endpoint) = fo.broker_bind {
            check_secret_hygiene_string(
                "listeners.fleet_orchestrator.broker_bind",
                endpoint,
                &mut diags,
            );
            if !is_valid_broker_endpoint(endpoint) {
                diags.push(ConfigDiagnostic::error(
                    "invalid_broker_endpoint",
                    "listeners.fleet_orchestrator.broker_bind",
                    "broker_bind must use public https://, loopback http://, or unix:// without userinfo, query, or fragment",
                ));
            }
        }
        if let Some(ref repo) = fo.github_repository {
            check_secret_hygiene_string(
                "listeners.fleet_orchestrator.github_repository",
                repo,
                &mut diags,
            );
            if !is_valid_release_repository(repo) {
                diags.push(ConfigDiagnostic::error(
                    "invalid_release_repository",
                    "listeners.fleet_orchestrator.github_repository",
                    "github_repository must be owner/repo",
                ));
            }
        }
    }

    // Listeners: Agent Doctor (AAF-06)
    if let Some(ref ad) = config.listeners.agent_doctor {
        if !allowed_set.contains(ad.placement.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "disallowed_placement",
                "listeners.agent_doctor.placement",
                "listeners.agent_doctor.placement is not in placement.allowed",
            ));
        }
        check_secret_ref_field(
            "listeners.agent_doctor.signer_ref",
            &ad.signer_ref,
            &mut diags,
        );
        if ad.signer_ref == config.listeners.review.signer_ref
            || config
                .listeners
                .ci
                .signer_ref
                .as_deref()
                .is_some_and(|ci_sr| ci_sr == ad.signer_ref)
            || config
                .listeners
                .review_fix
                .as_ref()
                .is_some_and(|rf| rf.signer_ref == ad.signer_ref)
            || config
                .listeners
                .detached_integrator
                .as_ref()
                .is_some_and(|di| di.signer_ref == ad.signer_ref)
            || config
                .listeners
                .release_agent
                .as_ref()
                .is_some_and(|ra| ra.signer_ref == ad.signer_ref || ra.tag_key_ref == ad.signer_ref)
            || config
                .listeners
                .fleet_orchestrator
                .as_ref()
                .is_some_and(|fo| fo.signer_ref == ad.signer_ref)
        {
            diags.push(ConfigDiagnostic::error(
                "duplicate_listener_signer_ref",
                "listeners.agent_doctor.signer_ref",
                "listeners.agent_doctor.signer_ref must be disjoint from other listener signer_refs",
            ));
        } else if is_forbidden_agent_doctor_signer_ref(&ad.signer_ref) {
            diags.push(ConfigDiagnostic::error(
                "forbidden_listener_signer_ref",
                "listeners.agent_doctor.signer_ref",
                "listeners.agent_doctor.signer_ref must be scoped to secret://roles/agent-doctor",
            ));
        }
        if !(300..=86_400).contains(&ad.interval_seconds) {
            diags.push(ConfigDiagnostic::error(
                "invalid_doctor_interval_seconds",
                "listeners.agent_doctor.interval_seconds",
                format!(
                    "listeners.agent_doctor.interval_seconds must be within 300..=86400, got {}",
                    ad.interval_seconds
                ),
            ));
        }
        if !(60..=86_400).contains(&ad.stuck_dwell_sla_seconds) {
            diags.push(ConfigDiagnostic::error(
                "invalid_doctor_dwell_sla_seconds",
                "listeners.agent_doctor.stuck_dwell_sla_seconds",
                format!(
                    "listeners.agent_doctor.stuck_dwell_sla_seconds must be within 60..=86400, got {}",
                    ad.stuck_dwell_sla_seconds
                ),
            ));
        }
        if !(1..=16).contains(&ad.max_recovery_attempts) {
            diags.push(ConfigDiagnostic::error(
                "invalid_max_recovery_attempts",
                "listeners.agent_doctor.max_recovery_attempts",
                format!(
                    "listeners.agent_doctor.max_recovery_attempts must be within 1..=16, got {}",
                    ad.max_recovery_attempts
                ),
            ));
        }
        if !(60..=604_800).contains(&ad.dedup_cooldown_seconds) {
            diags.push(ConfigDiagnostic::error(
                "invalid_doctor_dedup_cooldown_seconds",
                "listeners.agent_doctor.dedup_cooldown_seconds",
                format!(
                    "listeners.agent_doctor.dedup_cooldown_seconds must be within 60..=604800, got {}",
                    ad.dedup_cooldown_seconds
                ),
            ));
        }
        check_secret_hygiene_string(
            "listeners.agent_doctor.investigation_branch",
            &ad.investigation_branch,
            &mut diags,
        );
        if !is_valid_doctor_investigation_branch(&ad.investigation_branch) {
            diags.push(ConfigDiagnostic::error(
                "invalid_doctor_investigation_branch",
                "listeners.agent_doctor.investigation_branch",
                "investigation_branch must be a canonical diagnostic/investigation root under /task/",
            ));
        }
        if let Some(ref parent_id) = ad.investigation_parent_id {
            check_secret_hygiene_string(
                "listeners.agent_doctor.investigation_parent_id",
                parent_id,
                &mut diags,
            );
            if !is_valid_identifier(parent_id) {
                diags.push(ConfigDiagnostic::error(
                    "invalid_doctor_investigation_parent_id",
                    "listeners.agent_doctor.investigation_parent_id",
                    "investigation_parent_id must be a valid identifier",
                ));
            }
        }
        if ad.managed_permissions.is_empty() || ad.managed_permissions.len() > 3 {
            diags.push(ConfigDiagnostic::error(
                "invalid_doctor_managed_permissions",
                "listeners.agent_doctor.managed_permissions",
                "managed_permissions must be a non-empty subset of [observe, transcript, screen]",
            ));
        } else {
            let mut seen_perms = BTreeSet::new();
            for (idx, perm) in ad.managed_permissions.iter().enumerate() {
                let path = format!("listeners.agent_doctor.managed_permissions[{idx}]");
                check_secret_hygiene_string(&path, perm, &mut diags);
                if !VALID_DOCTOR_MANAGED_PERMISSIONS.contains(&perm.as_str()) {
                    diags.push(ConfigDiagnostic::error(
                        "forbidden_doctor_managed_permission",
                        &path,
                        format!(
                            "managed permission '{perm}' exceeds Agent Doctor read-only ceiling [observe, transcript, screen]"
                        ),
                    ));
                } else if !seen_perms.insert(perm.as_str()) {
                    diags.push(ConfigDiagnostic::error(
                        "duplicate_doctor_managed_permission",
                        &path,
                        format!("duplicate managed permission '{perm}'"),
                    ));
                }
            }
        }
    }

    // Plugins
    let mut seen_plugins = BTreeSet::new();
    for (idx, id) in config.plugins.enabled.iter().enumerate() {
        let p = format!("plugins.enabled[{idx}]");
        if !is_valid_plugin_id(id) {
            diags.push(ConfigDiagnostic::error(
                "invalid_plugin_id",
                p,
                "invalid plugin id",
            ));
        } else if !seen_plugins.insert(id.as_str()) {
            diags.push(ConfigDiagnostic::error(
                "duplicate_plugin_id",
                p,
                "duplicate plugin id",
            ));
        }
    }
    for (idx, (plugin_id, settings_map)) in config.plugins.settings.iter().enumerate() {
        let valid_id = is_valid_plugin_id(plugin_id);
        let base = if valid_id && !contains_inline_secret(plugin_id) {
            format!("plugins.settings.{plugin_id}")
        } else {
            format!("plugins.settings[{idx}]")
        };
        if !valid_id {
            diags.push(ConfigDiagnostic::error(
                "invalid_plugin_id",
                &base,
                "invalid plugin id",
            ));
        }
        for (k_idx, (k, v)) in settings_map.iter().enumerate() {
            check_secret_hygiene_entry(&base, k, k_idx, v, &mut diags);
        }
    }

    // Pool
    if let Some(ref pool) = config.pool
        && (pool.builder_capacity == 0 || pool.builder_capacity > config.agents.max_count)
    {
        diags.push(ConfigDiagnostic::error(
            "invalid_builder_capacity",
            "pool.builder_capacity",
            format!(
                "pool.builder_capacity ({}) must be within 1..=agents.max_count ({})",
                pool.builder_capacity, config.agents.max_count
            ),
        ));
    }

    // Search compatibility section
    if let Some(ref search) = config.search {
        if search.version != SUPPORTED_SCHEMA_VERSION {
            diags.push(ConfigDiagnostic::error(
                "unsupported_schema_version",
                "search.version",
                format!(
                    "unsupported search.version {}; expected {SUPPORTED_SCHEMA_VERSION}",
                    search.version
                ),
            ));
        }
        if search.telemetry.max_events == 0 || search.telemetry.max_events > 100_000 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.telemetry.max_events",
                "search.telemetry.max_events must be within 1..=100000",
            ));
        }
        if search.telemetry.max_bytes < 1024 || search.telemetry.max_bytes > 104_857_600 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.telemetry.max_bytes",
                "search.telemetry.max_bytes must be within 1024..=104857600",
            ));
        }
        if search.telemetry.top_k_logged == 0 || search.telemetry.top_k_logged > 100 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.telemetry.top_k_logged",
                "search.telemetry.top_k_logged must be within 1..=100",
            ));
        }
        if search.telemetry.refinement_window_secs == 0
            || search.telemetry.refinement_window_secs > 3600
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.telemetry.refinement_window_secs",
                "search.telemetry.refinement_window_secs must be within 1..=3600",
            ));
        }
        if search.improver.interval_seconds < 60 || search.improver.interval_seconds > 604_800 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.improver.interval_seconds",
                "search.improver.interval_seconds must be within 60..=604800",
            ));
        }
        if search.improver.no_improvement_threshold == 0
            || search.improver.no_improvement_threshold > 100
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.improver.no_improvement_threshold",
                "search.improver.no_improvement_threshold must be within 1..=100",
            ));
        }
        check_bounded_string(
            "search.improver.benchmark_json_path",
            &search.improver.benchmark_json_path,
            256,
            &mut diags,
        );
        check_bounded_string(
            "search.improver.benchmark_md_path",
            &search.improver.benchmark_md_path,
            256,
            &mut diags,
        );
        if search.improver.min_telemetry_events == 0
            || search.improver.min_telemetry_events > 100_000
        {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.improver.min_telemetry_events",
                "search.improver.min_telemetry_events must be within 1..=100000",
            ));
        }
        if search.improver.max_tickets_per_run == 0 || search.improver.max_tickets_per_run > 20 {
            diags.push(ConfigDiagnostic::error(
                "invalid_search_config",
                "search.improver.max_tickets_per_run",
                "search.improver.max_tickets_per_run must be within 1..=20",
            ));
        }
    }

    // Full JSON sweep catches any inline secret strings in fields not checked individually.
    if let Ok(value) = serde_json::to_value(config) {
        let mut sweep = Vec::new();
        check_secret_hygiene_value("", &value, &mut sweep);
        for d in sweep {
            if !diags.contains(&d) {
                diags.push(d);
            }
        }
    }

    diags.sort();
    diags
}
