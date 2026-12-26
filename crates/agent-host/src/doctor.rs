//! Single-source-of-truth Agent Doctor pure diagnosis engine, exhaustive
//! secret/path redactor, exact structured binary classifier (`ExternalFailure`
//! vs `HarnessBug`), scoped external-dependency attribution, normalized
//! error-signature computation, and deterministic proposal generation
//! (`AAF-06`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const DEFAULT_HOURLY_INTERVAL_SECS: u64 = 3600;
pub const DEFAULT_DWELL_SLA_SECS: u64 = 1800;
pub const DEFAULT_DEDUP_COOLDOWN_SECS: u64 = 21_600;
pub const DEFAULT_RECONCILE_GRACE_SECS: u64 = 60;
pub const DEFAULT_MIN_ORPHAN_AGE_SECS: u64 = 3600;
pub const BACKOFF_SECS: [u64; 4] = [300, 900, 1800, 3600];

const REDACTED: &str = "[REDACTED]";

// ---------------------------------------------------------------------------
// Exhaustive shared redactor (covers B6 + V2-B1 patterns inline so distinct
// bugs sharing a redacted path or token do NOT collapse into one signature).
// ---------------------------------------------------------------------------

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn is_base64_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-')
}

fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-')
}

fn is_path_end(b: u8) -> bool {
    b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b',' | b';' | b')' | b']' | b'>')
}

fn starts_with_ignore_ascii_case(haystack: &[u8], prefix: &[u8]) -> bool {
    haystack.len() >= prefix.len() && haystack[..prefix.len()].eq_ignore_ascii_case(prefix)
}

fn push_redacted_marker(out: &mut String) {
    if !out.ends_with(REDACTED) {
        out.push_str(REDACTED);
    }
}

/// Match a URL with embedded userinfo credentials: `scheme://user:pass@host`.
/// Scans the full authority/token up to whitespace/quote/angle-bracket and
/// uses the **last** `@` so passwords containing `/`, `@`, `,`, `;`, or `)`
/// are completely redacted (V2-B1, V3-S1).
fn match_url_userinfo(bytes: &[u8], after_scheme: usize) -> Option<usize> {
    let mut i = after_scheme;
    let mut last_at = None;
    let mut saw_colon_before_at = false;
    while i < bytes.len() {
        let b = bytes[i];
        // V4-S4: Do NOT break on `]` because passwords may contain `]`.
        if b.is_ascii_whitespace() || matches!(b, b'"' | b'\'' | b'`' | b'>') {
            break;
        }
        if b == b'@' {
            if bytes[after_scheme..i].contains(&b':') {
                saw_colon_before_at = true;
            }
            last_at = Some(i);
        }
        i += 1;
    }
    let at_pos = last_at?;
    (saw_colon_before_at && at_pos > after_scheme).then_some(at_pos - after_scheme)
}

/// Match an `Authorization: <scheme> <value>` or `X-Api-Key:` / `Cookie:` /
/// `Set-Cookie:` header starting at `pos`.
fn match_sensitive_header(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos > 0 && is_ident_byte(bytes[pos - 1]) {
        return None;
    }
    let rest = &bytes[pos..];
    for header in [
        &b"authorization:"[..],
        &b"proxy-authorization:"[..],
        &b"x-api-key:"[..],
        &b"set-cookie:"[..],
        &b"cookie:"[..],
    ] {
        if !starts_with_ignore_ascii_case(rest, header) {
            continue;
        }
        let mut i = pos + header.len();
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if *header == *b"authorization:" || *header == *b"proxy-authorization:" {
            let scheme_start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i > scheme_start {
                let mut j = i;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                let val_start = j;
                while j < bytes.len()
                    && !matches!(bytes[j], b'\r' | b'\n' | b'"' | b'\'' | b';' | b',')
                    && !bytes[j].is_ascii_whitespace()
                {
                    j += 1;
                }
                if j > val_start {
                    return Some((val_start - pos, j - pos));
                }
            }
        }
        // Generic header value (Cookie, Set-Cookie, X-Api-Key, fallback auth).
        let val_start = i;
        while i < bytes.len() && !matches!(bytes[i], b'\r' | b'\n' | b'"' | b'\'') {
            if *header == *b"x-api-key:"
                && (bytes[i].is_ascii_whitespace() || matches!(bytes[i], b',' | b';'))
            {
                break;
            }
            i += 1;
        }
        if i > val_start {
            return Some((val_start - pos, i - pos));
        }
    }
    None
}

/// Match standalone `Bearer <tok>`, `Basic <b64>`, or `Nostr <b64/tok>` outside
/// an `Authorization:` prefix (including inside JSON strings — V2-B1).
fn match_standalone_auth_scheme(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
        return None;
    }
    let rest = &bytes[pos..];
    for (kw, min_len) in [
        (&b"bearer"[..], 4usize),
        (&b"basic"[..], 8usize),
        (&b"nostr"[..], 12usize),
    ] {
        if starts_with_ignore_ascii_case(rest, kw) {
            let after_kw = pos + kw.len();
            if after_kw >= bytes.len() || !matches!(bytes[after_kw], b' ' | b'\t') {
                continue;
            }
            let mut i = after_kw;
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            let val_start = i;
            while i < bytes.len()
                && (is_base64_byte(bytes[i]) || matches!(bytes[i], b'.' | b':' | b'~'))
            {
                i += 1;
            }
            let val_len = i - val_start;
            if val_len >= min_len {
                if kw == b"basic" {
                    let slice = &bytes[val_start..i];
                    let has_non_lower = slice.iter().any(|b| {
                        b.is_ascii_uppercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'+' | b'/' | b'=' | b':' | b'_')
                    });
                    if !has_non_lower {
                        continue;
                    }
                }
                if kw == b"nostr" {
                    let slice = &bytes[val_start..i];
                    let looks_encoded = slice.starts_with(b"eyJ")
                        || slice.iter().any(|b| {
                            b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'.')
                        })
                        || slice.len() >= 24;
                    if !looks_encoded {
                        continue;
                    }
                }
                return Some((val_start - pos, i - pos));
            }
        }
    }
    None
}

/// Match a JWT `eyJ<hdr>.<payload>.<sig>` starting at `pos`.
fn match_jwt(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
        return None;
    }
    if !bytes[pos..].starts_with(b"eyJ") {
        return None;
    }
    let mut i = pos;
    let mut dots = 0usize;
    let mut seg_len = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'.' {
            if seg_len < 4 {
                break;
            }
            dots += 1;
            seg_len = 0;
            i += 1;
        } else if is_base64_byte(b) {
            seg_len += 1;
            i += 1;
        } else {
            break;
        }
    }
    if (dots >= 2 && seg_len >= 4) || (dots == 1 && i - pos >= 20) {
        Some(i - pos)
    } else {
        None
    }
}

/// Match distinctive credential token prefixes. Deliberately drops the left
/// word-boundary restriction so embedded tokens like `run-ghp_...`,
/// `task_nsec1...`, and `job-sk-ant-...` are ALL redacted (V2-B1).
fn match_token_prefix(bytes: &[u8], pos: usize) -> Option<usize> {
    let rest = &bytes[pos..];

    // 0x + 64 hex chars (private keys / hex tokens — V2-B1).
    if rest.len() >= 66
        && rest[0] == b'0'
        && matches!(rest[1], b'x' | b'X')
        && rest[2..66].iter().all(|b| b.is_ascii_hexdigit())
    {
        let right_ok = rest.len() == 66 || !rest[66].is_ascii_hexdigit();
        if right_ok {
            return Some(66);
        }
    }

    // Case-sensitive Google / AWS / SendGrid prefixes.
    if rest.starts_with(b"AIza") {
        let mut i = pos + 4;
        while i < bytes.len() && is_ident_byte(bytes[i]) {
            i += 1;
        }
        if i - (pos + 4) >= 16 {
            return Some(i - pos);
        }
    }
    if rest.starts_with(b"SG.") {
        let mut i = pos + 3;
        while i < bytes.len() && (is_ident_byte(bytes[i]) || bytes[i] == b'.') {
            i += 1;
        }
        if i - (pos + 3) >= 12 {
            return Some(i - pos);
        }
    }
    for prefix in [&b"AKIA"[..], &b"ASIA"[..]] {
        if rest.starts_with(prefix) && rest.len() >= 20 {
            let tail = &rest[4..20];
            let right_ok = rest.len() == 20 || !is_ident_byte(rest[20]);
            if right_ok
                && tail
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                return Some(20);
            }
        }
    }

    // Case-insensitive distinctive token prefixes.
    // Note (V3-B4): `sk-` requires a non-ASCII-letter preceding byte so ordinary
    // identifiers like `task-fix-login-flow`, `subtask-...`, and `risk-assessment-...`
    // are preserved verbatim while `job-sk-ant-...` and `sk-proj-...` are redacted.
    for (prefix, min_tail) in [
        (&b"github_pat_"[..], 4usize),
        (&b"ghp_"[..], 4usize),
        (&b"gho_"[..], 4usize),
        (&b"ghu_"[..], 4usize),
        (&b"ghs_"[..], 4usize),
        (&b"ghr_"[..], 4usize),
        (&b"glpat-"[..], 4usize),
        (&b"glsa_"[..], 4usize),
        (&b"hf_"[..], 6usize),
        (&b"whsec_"[..], 6usize),
        (&b"xoxb-"[..], 4usize),
        (&b"xoxp-"[..], 4usize),
        (&b"xoxa-"[..], 4usize),
        (&b"xoxs-"[..], 4usize),
        (&b"xoxe-"[..], 4usize),
        (&b"xapp-"[..], 4usize),
        (&b"npm_"[..], 6usize),
        (&b"sk_live_"[..], 4usize),
        (&b"sk_test_"[..], 4usize),
        (&b"rk_live_"[..], 4usize),
        (&b"ncryptsec1"[..], 4usize),
        (&b"nsec1"[..], 4usize),
        (&b"sk-ant-"[..], 4usize),
        (&b"sk-"[..], 12usize),
    ] {
        if prefix == b"sk-" && pos > 0 && bytes[pos - 1].is_ascii_alphabetic() {
            continue;
        }
        if starts_with_ignore_ascii_case(rest, prefix) {
            let mut i = pos + prefix.len();
            while i < bytes.len() && is_ident_byte(bytes[i]) {
                i += 1;
            }
            if i - (pos + prefix.len()) >= min_tail {
                return Some(i - pos);
            }
        }
    }
    None
}

/// V4-S4: Normalize key names by stripping `_` and `-` and lowercasing before
/// suffix matching so camelCase, kebab-case, CLI flags, and UPPER_SNAKE names
/// (`authToken`, `apiToken`, `sessionToken`, `userPassword`, `signingKey`,
/// `sshPassphrase`, `secretKey`, `secretAccessKey`, `credential`, `--private-key`)
/// are all caught uniformly.
const SENSITIVE_KEY_SUFFIXES: &[&[u8]] = &[
    b"tixologyleasetoken",
    b"awssecretaccesskey",
    b"secretaccesskey",
    b"anthropicapikey",
    b"sshpassphrase",
    b"clientsecret",
    b"accesstoken",
    b"refreshtoken",
    b"sessiontoken",
    b"authtoken",
    b"apitoken",
    b"leasetoken",
    b"privatekey",
    b"signingkey",
    b"secretkey",
    b"accesskey",
    b"apikey",
    b"credentials",
    b"credential",
    b"userpassword",
    b"dbpassword",
    b"pgpassword",
    b"passphrase",
    b"password",
    b"passwd",
    b"pwd",
    b"secret",
    b"token",
    b"key",
];

fn normalize_key_name(raw_key: &[u8]) -> Vec<u8> {
    raw_key
        .iter()
        .filter(|b| !matches!(b, b'_' | b'-'))
        .map(|b| b.to_ascii_lowercase())
        .collect()
}

fn is_sensitive_key_name(raw_key: &[u8]) -> bool {
    let norm = normalize_key_name(raw_key);
    if norm.is_empty() {
        return false;
    }
    if SENSITIVE_KEY_SUFFIXES.contains(&norm.as_slice()) {
        return true;
    }
    // Match compound prefixes ending in any sensitive suffix (except bare `key`
    // so innocent words like `hotkey`/`turkey` are not flagged).
    for suffix in SENSITIVE_KEY_SUFFIXES {
        if *suffix == b"key" {
            continue;
        }
        if norm.ends_with(suffix) {
            return true;
        }
    }
    false
}

/// Count consecutive backslashes immediately before a `"` at `pos + bs_count`.
fn match_json_quote(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut bs = 0usize;
    while pos + bs < bytes.len() && bytes[pos + bs] == b'\\' {
        bs += 1;
    }
    if pos + bs < bytes.len() && bytes[pos + bs] == b'"' {
        Some(bs)
    } else {
        None
    }
}

/// Match sensitive key/value pairs in query strings, env vars, JSON objects,
/// single- or doubly-escaped JSON (`\"password\": \"...\"`, `\\"password\\": \\"...\\"`),
/// whitespace-spaced `password = x`, and CLI flags (`--token x`, `--private-key x`)
/// (V2-B1, V3-S1, V4-S4).
fn match_sensitive_kv(bytes: &[u8], pos: usize) -> Option<(usize, usize)> {
    if pos > 0 && is_ident_byte(bytes[pos - 1]) {
        return None;
    }
    let mut i = pos;
    let (quoted_key, quote_bs) = if let Some(bs) = match_json_quote(bytes, i) {
        i += bs + 1;
        (Some(b'"'), bs)
    } else if i < bytes.len() && bytes[i] == b'\'' {
        i += 1;
        (Some(b'\''), 0)
    } else {
        (None, 0)
    };
    let key_start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-')) {
        i += 1;
    }
    let key_end = i;
    if key_end == key_start || key_end - key_start > 64 {
        return None;
    }
    let key_bytes = &bytes[key_start..key_end];
    if !is_sensitive_key_name(key_bytes) {
        return None;
    }
    if let Some(q) = quoted_key {
        if q == b'"' {
            let bs = match_json_quote(bytes, i)?;
            if bs != quote_bs {
                return None;
            }
            i += bs + 1;
        } else {
            if i >= bytes.len() || bytes[i] != q {
                return None;
            }
            i += 1;
        }
    }
    let is_cli_flag = key_bytes.starts_with(b"--");
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
        i += 1;
    }
    let sep = if i < bytes.len() && matches!(bytes[i], b'=' | b':') {
        let s = bytes[i];
        i += 1;
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        Some(s)
    } else if is_cli_flag && quoted_key.is_none() && i > key_end {
        None
    } else {
        return None;
    };
    let val_start = i;
    if i >= bytes.len() {
        return None;
    }
    // Avoid double-redacting an already-redacted `[REDACTED]` / `[redacted]`
    // value (makes `redact_text` idempotent across lowercasing normalization
    // and prevents `[REDACTED]]` artifacts — V6-B1).
    if bytes[val_start..]
        .get(..REDACTED.len())
        .is_some_and(|v| v.eq_ignore_ascii_case(REDACTED.as_bytes()))
    {
        return None;
    }
    let val_end = if let Some(val_bs) = match_json_quote(bytes, i) {
        i += val_bs + 1;
        while i < bytes.len() {
            if bytes[i] == b'\\' {
                let mut run = 0usize;
                while i + run < bytes.len() && bytes[i + run] == b'\\' {
                    run += 1;
                }
                if i + run < bytes.len() && bytes[i + run] == b'"' {
                    if run == val_bs {
                        i += run + 1;
                        break;
                    }
                    // Escaped quote inside the (escaped) JSON string value.
                    i += run + 1;
                    continue;
                }
                i += run;
                continue;
            }
            if val_bs == 0 && bytes[i] == b'"' {
                i += 1;
                break;
            }
            i += 1;
        }
        i
    } else if bytes[i] == b'\'' {
        i += 1;
        while i < bytes.len() && bytes[i] != b'\'' {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                i += 2;
            } else {
                i += 1;
            }
        }
        if i < bytes.len() {
            i += 1;
        }
        i
    } else {
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(
                bytes[i],
                b'&' | b';' | b',' | b')' | b']' | b'}' | b'"' | b'\''
            )
        {
            i += 1;
        }
        i
    };
    let val_len = val_end - val_start;
    if val_len == 0 {
        return None;
    }
    // Avoid over-redacting innocent prose like `key: value`.
    let key_lower = normalize_key_name(key_bytes);
    if key_lower.as_slice() == b"key" {
        let val = &bytes[val_start..val_end];
        let is_hex_like = val.len() >= 16 && val.iter().all(|b| b.is_ascii_hexdigit());
        if sep != Some(b'=') && !is_hex_like && val.len() < 24 {
            return None;
        }
        if sep == Some(b'=') && val.len() < 8 && !is_hex_like {
            return None;
        }
    }
    // Avoid redacting `--token` followed by another flag (`--token --help`).
    if sep.is_none() && bytes[val_start] == b'-' {
        return None;
    }
    Some((val_start - pos, val_end - pos))
}

const PRIVATE_PATH_PREFIXES: &[&[u8]] = &[
    b"file:///Users/",
    b"file:///home/",
    b"file:///root/",
    b"file:///private/var/",
    b"file:///var/folders/",
    b"file:///Volumes/",
    b"/Users/",
    b"/home/",
    b"/root/",
    b"/private/var/",
    b"/var/folders/",
    b"/Volumes/",
    b"~/",
];

/// Match private local filesystem paths including `file://`, `/var/folders/`,
/// backticked paths, `-I/Users/...`, and quoted paths containing spaces (V2-B1).
fn match_private_path(bytes: &[u8], pos: usize) -> Option<usize> {
    let rest = &bytes[pos..];
    let left_ok = pos == 0
        || bytes[pos - 1].is_ascii_whitespace()
        || matches!(
            bytes[pos - 1],
            b'"' | b'\'' | b'`' | b'(' | b'[' | b'{' | b'@' | b'=' | b':' | b',' | b';' | b'<'
        )
        || (pos >= 2
            && bytes[pos - 2] == b'-'
            && matches!(bytes[pos - 1], b'I' | b'L' | b'C' | b'f'));
    if !left_ok {
        return None;
    }
    let matched_prefix = PRIVATE_PATH_PREFIXES
        .iter()
        .find(|p| rest.starts_with(p))
        .map(|p| p.len())
        .or_else(|| {
            if rest.len() >= 10
                && rest[0].is_ascii_alphabetic()
                && rest[1] == b':'
                && (rest[2] == b'\\' || rest[2] == b'/')
                && starts_with_ignore_ascii_case(&rest[3..], b"users")
                && (rest[8] == b'\\' || rest[8] == b'/')
            {
                Some(9)
            } else {
                None
            }
        })?;
    let enclosing_quote = if pos > 0 && matches!(bytes[pos - 1], b'"' | b'\'' | b'`') {
        Some(bytes[pos - 1])
    } else {
        None
    };
    let mut i = pos + matched_prefix;
    if let Some(q) = enclosing_quote {
        while i < bytes.len() && bytes[i] != q && !matches!(bytes[i], b'\r' | b'\n') {
            i += 1;
        }
    } else {
        while i < bytes.len() && !is_path_end(bytes[i]) {
            i += 1;
        }
        // If followed by spaces and more path segments containing `/`, keep
        // consuming the path (handles unquoted `/Users/alice/My App/key.pem`).
        while i < bytes.len() && bytes[i] == b' ' {
            let mut j = i + 1;
            let mut saw_slash = false;
            while j < bytes.len() && !is_path_end(bytes[j]) {
                if bytes[j] == b'/' {
                    saw_slash = true;
                }
                j += 1;
            }
            if saw_slash {
                i = j;
            } else {
                break;
            }
        }
    }
    (i > pos + matched_prefix).then_some(i - pos)
}

/// Match bare email addresses (`local@domain.tld`).
fn match_email(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && is_email_local_byte(bytes[pos - 1]) {
        return None;
    }
    let mut i = pos;
    while i < bytes.len() && is_email_local_byte(bytes[i]) {
        i += 1;
    }
    if i == pos || i >= bytes.len() || bytes[i] != b'@' {
        return None;
    }
    let at = i;
    i += 1;
    let domain_start = i;
    let mut dot_pos = None;
    while i < bytes.len() && is_email_domain_byte(bytes[i]) {
        if bytes[i] == b'.' {
            dot_pos = Some(i);
        }
        i += 1;
    }
    let last_dot = dot_pos?;
    let tld_len = i - (last_dot + 1);
    if at - pos >= 1
        && last_dot > domain_start
        && tld_len >= 2
        && bytes[last_dot + 1..i]
            .iter()
            .all(|b| b.is_ascii_alphabetic())
    {
        Some(i - pos)
    } else {
        None
    }
}

/// Match bare standalone 64-char hex secret. Only known Tix entity prefixes
/// (`plan-`, `bug-`, `finding-`) are exempted — NOT arbitrary `-`/`_` prefixes
/// like `key-<64hex>` or `nsec_<64hex>` (V3-S1).
fn match_bare_64_hex(bytes: &[u8], pos: usize) -> Option<usize> {
    if pos > 0 && bytes[pos - 1].is_ascii_alphanumeric() {
        return None;
    }
    if pos > 0 && bytes[pos - 1] == b'-' {
        let before = &bytes[..pos];
        if before.ends_with(b"plan-") || before.ends_with(b"bug-") || before.ends_with(b"finding-")
        {
            return None;
        }
    }
    if pos + 64 > bytes.len() {
        return None;
    }
    if !bytes[pos..pos + 64].iter().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let right_ok = pos + 64 == bytes.len() || !bytes[pos + 64].is_ascii_alphanumeric();
    right_ok.then_some(64)
}

/// Exhaustive inline secret and private-path redactor shared across every
/// field of Agent Doctor output (summary, title, description, structured IDs,
/// advisories, and signature normalization).
pub fn redact_text(raw: &str, max_chars: usize) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if cleaned.to_ascii_lowercase().contains("-----begin ") {
        return REDACTED.to_owned();
    }
    let bytes = cleaned.as_bytes();
    let mut out = String::with_capacity(cleaned.len().min(max_chars));
    let mut i = 0usize;
    while i < bytes.len() {
        // 1. Sensitive HTTP headers (Authorization, Proxy-Authorization, X-Api-Key, Cookie, Set-Cookie)
        if let Some((keep, total)) = match_sensitive_header(bytes, i) {
            out.push_str(&cleaned[i..i + keep]);
            push_redacted_marker(&mut out);
            i += total;
            continue;
        }
        // 2. Standalone Bearer / Basic / Nostr <credential>
        if let Some((keep, total)) = match_standalone_auth_scheme(bytes, i) {
            out.push_str(&cleaned[i..i + keep]);
            push_redacted_marker(&mut out);
            i += total;
            continue;
        }
        // 3. URL with credentials (`scheme://user:pass@host`) — handles `/` and `@` in passwords
        if bytes[i..].starts_with(b"://")
            && let Some(cred_len) = match_url_userinfo(bytes, i + 3)
        {
            out.push_str("://");
            push_redacted_marker(&mut out);
            i += 3 + cred_len;
            continue;
        }
        // 4. Sensitive key/value pairs (env vars, JSON, query params, `--token x`, `password = x`)
        if let Some((keep, total)) = match_sensitive_kv(bytes, i) {
            out.push_str(&cleaned[i..i + keep]);
            push_redacted_marker(&mut out);
            i += total;
            continue;
        }
        // 5. Token prefixes (no left boundary: catches `run-ghp_...`, `task_nsec1...`, `0x<64hex>`)
        if let Some(len) = match_token_prefix(bytes, i) {
            push_redacted_marker(&mut out);
            i += len;
            continue;
        }
        // 6. JWTs (`eyJ...`)
        if let Some(len) = match_jwt(bytes, i) {
            push_redacted_marker(&mut out);
            i += len;
            continue;
        }
        // 7. Bare 64-hex secret
        if let Some(len) = match_bare_64_hex(bytes, i) {
            push_redacted_marker(&mut out);
            i += len;
            continue;
        }
        // 8. Private local paths (`file:///Users/`, `/var/folders/`, backticks, `-I`, quoted spaces)
        if let Some(len) = match_private_path(bytes, i) {
            push_redacted_marker(&mut out);
            i += len;
            continue;
        }
        // 9. Email addresses
        if let Some(len) = match_email(bytes, i) {
            push_redacted_marker(&mut out);
            i += len;
            continue;
        }
        // Safe character advance (UTF-8 aware).
        let ch = cleaned[i..].chars().next().expect("valid utf8 boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    if out.chars().count() > max_chars {
        out.chars().take(max_chars).collect()
    } else {
        out
    }
}

/// Returns `true` if `raw` contains any secret, credential, private path, or
/// email recognized by [`redact_text`].
pub fn contains_secret_or_private_path(raw: &str) -> bool {
    redact_text(raw, raw.len().saturating_add(64)).contains(REDACTED)
}

/// Sanitize a structured identifier (`task_id`, `run_id`, `workflow_version`,
/// `claim_generation`, `receipt_id`, `component`, `code`) through the shared
/// redactor FIRST so tokens like `run-ghp_...`, `task_nsec1...`, `job-sk-ant-...`
/// can never leak through identifier fields (B6, V2-B1).
pub fn sanitize_structured_id(raw: &str, max_len: usize) -> String {
    if contains_secret_or_private_path(raw) {
        return REDACTED.to_owned();
    }
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "unknown".into()
    } else {
        cleaned
    }
}

pub fn sanitize_worktree_label(path: &str) -> String {
    let scrubbed = redact_text(path, 256);
    if scrubbed.starts_with(REDACTED) || scrubbed.contains(REDACTED) {
        let leaf = path.rsplit('/').next().unwrap_or("worktree");
        let safe_leaf = sanitize_structured_id(leaf, 64);
        format!("<redacted>/{safe_leaf}")
    } else {
        scrubbed
    }
}

// ---------------------------------------------------------------------------
// Core data model
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerKind {
    HourlyTimer,
    AllTicketsBlockedOrStalled,
    ReadyTicketsNotIngested,
    BrokenSessionOrCredentials,
    WedgedLease,
    OrphanedWorktree,
    StalledReviewQueue,
    StalledMergeQueue,
    StalledReleaseQueue,
    LostTicketNoReceipt,
    UncertainWriteUnreconciled,
    JournalHeldOperations,
    CaptureRetentionAnomaly,
    HarnessReadinessFailure,
    OrchestratorDaemonUnhealthy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalFailureReason {
    AiProviderAuthOrQuota,
    #[serde(rename = "github_auth_failed")]
    GitHubAuthFailed,
    #[serde(rename = "github_outage")]
    GitHubOutage,
    CloudflareOutage,
    OriginNetworkOutage,
    MissingOperatorSecret,
    HostResourceExhausted,
    HumanHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HarnessBugReason {
    HookProtocolFailure,
    InvalidHarnessSchemaOutput,
    PathPolicyFalseDenial,
    LostTicketMissingReceipt,
    ReviewerHarnessVersionOrModelMismatch,
    ReplayIdempotencyViolation,
    LeanOntologyDrift,
    RepeatedDeterministicCrash,
    OrchestratorStuckNoProgress,
    WedgedLeaseUnrecovered,
    StalledQueueSlaBreach,
    OrphanedWorktreeLeak,
    UncertainWriteStuck,
}

impl HarnessBugReason {
    pub fn reason_code(self) -> &'static str {
        FailureClass::HarnessBug(self).reason_code()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Deserialize, Serialize)]
#[serde(tag = "class", content = "reason", rename_all = "snake_case")]
pub enum FailureClass {
    ExternalFailure(ExternalFailureReason),
    HarnessBug(HarnessBugReason),
}

impl FailureClass {
    pub fn is_external(self) -> bool {
        matches!(self, Self::ExternalFailure(_))
    }

    pub fn is_harness_bug(self) -> bool {
        matches!(self, Self::HarnessBug(_))
    }

    pub fn reason_code(self) -> &'static str {
        match self {
            Self::ExternalFailure(r) => match r {
                ExternalFailureReason::AiProviderAuthOrQuota => "ai_provider_auth_or_quota",
                ExternalFailureReason::GitHubAuthFailed => "github_auth_failed",
                ExternalFailureReason::GitHubOutage => "github_outage",
                ExternalFailureReason::CloudflareOutage => "cloudflare_outage",
                ExternalFailureReason::OriginNetworkOutage => "origin_network_outage",
                ExternalFailureReason::MissingOperatorSecret => "missing_operator_secret",
                ExternalFailureReason::HostResourceExhausted => "host_resource_exhausted",
                ExternalFailureReason::HumanHold => "human_hold",
            },
            Self::HarnessBug(r) => match r {
                HarnessBugReason::HookProtocolFailure => "hook_protocol_failure",
                HarnessBugReason::InvalidHarnessSchemaOutput => "invalid_harness_schema_output",
                HarnessBugReason::PathPolicyFalseDenial => "path_policy_false_denial",
                HarnessBugReason::LostTicketMissingReceipt => "lost_ticket_missing_receipt",
                HarnessBugReason::ReviewerHarnessVersionOrModelMismatch => {
                    "reviewer_harness_version_or_model_mismatch"
                }
                HarnessBugReason::ReplayIdempotencyViolation => "replay_idempotency_violation",
                HarnessBugReason::LeanOntologyDrift => "lean_ontology_drift",
                HarnessBugReason::RepeatedDeterministicCrash => "repeated_deterministic_crash",
                HarnessBugReason::OrchestratorStuckNoProgress => "orchestrator_stuck_no_progress",
                HarnessBugReason::WedgedLeaseUnrecovered => "wedged_lease_unrecovered",
                HarnessBugReason::StalledQueueSlaBreach => "stalled_queue_sla_breach",
                HarnessBugReason::OrphanedWorktreeLeak => "orphaned_worktree_leak",
                HarnessBugReason::UncertainWriteStuck => "uncertain_write_stuck",
            },
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct LeaseObservation {
    pub task_id: String,
    #[serde(default)]
    pub slot_id: Option<String>,
    #[serde(default)]
    pub claim_generation: Option<String>,
    #[serde(default)]
    pub lease_expires_at: Option<u64>,
    #[serde(default)]
    pub owner_host: Option<String>,
    #[serde(default)]
    pub owner_pid_alive: bool,
    #[serde(default)]
    pub dwell_secs: u64,
    /// Timestamp when worker exit was first observed (V2-S4: grace runs from
    /// exit time, NOT from last heartbeat).
    #[serde(default)]
    pub exited_at: Option<u64>,
    #[serde(default)]
    pub reconcile_grace_secs: Option<u64>,
    #[serde(default)]
    pub uncertain_write: bool,
    #[serde(default)]
    pub human_blocked: bool,
    #[serde(default)]
    pub worker_exited_without_receipt: bool,
    #[serde(default)]
    pub receipt_ids: Vec<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct WorktreeObservation {
    pub path: String,
    #[serde(default)]
    pub branch: Option<String>,
    #[serde(default)]
    pub is_registered_worktree: bool,
    #[serde(default)]
    pub bound_to_live_slot: bool,
    #[serde(default)]
    pub owner_pid_alive: bool,
    #[serde(default)]
    pub is_dirty: bool,
    #[serde(default)]
    pub has_ignored_files: bool,
    #[serde(default)]
    pub unpushed_commits: u64,
    #[serde(default)]
    pub age_secs: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct QueueHealthObservation {
    #[serde(default)]
    pub total_open: u64,
    #[serde(default)]
    pub ready_count: u64,
    #[serde(default)]
    pub blocked_count: u64,
    #[serde(default)]
    pub claimed_count: u64,
    #[serde(default)]
    pub awaiting_review_count: u64,
    #[serde(default)]
    pub accepted_count: u64,
    #[serde(default)]
    pub held_count: u64,
    #[serde(default)]
    pub release_pending_count: u64,
    #[serde(default)]
    pub max_blocked_dwell_secs: u64,
    #[serde(default)]
    pub max_ready_dwell_secs: u64,
    #[serde(default)]
    pub max_review_dwell_secs: u64,
    #[serde(default)]
    pub max_merge_dwell_secs: u64,
    #[serde(default)]
    pub max_release_dwell_secs: u64,
    #[serde(default)]
    pub orchestrator_ingested_ready: bool,
    #[serde(default)]
    pub human_hold_active: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct SymptomSignal {
    pub component: String,
    pub code: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub http_status: Option<u16>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub claim_generation: Option<String>,
    #[serde(default)]
    pub workflow_version: Option<String>,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub receipt_ids: Vec<String>,
    #[serde(default)]
    pub exit_code: Option<i32>,
    #[serde(default)]
    pub repeat_count: u32,
    #[serde(default)]
    pub dwell_secs: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub struct JournalObservation {
    #[serde(default)]
    pub pending_effects: u64,
    #[serde(default)]
    pub held_effects: u64,
    #[serde(default)]
    pub pending_deliveries: u64,
    #[serde(default)]
    pub held_deliveries: u64,
    #[serde(default)]
    pub retention_gap_count: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorInput {
    #[serde(default)]
    pub observed_at: u64,
    #[serde(default)]
    pub hourly_due: bool,
    #[serde(default = "default_dwell_sla")]
    pub dwell_sla_secs: u64,
    #[serde(default = "default_max_recovery")]
    pub max_recovery_attempts: u32,
    #[serde(default)]
    pub consecutive_external_failures: u32,
    #[serde(default = "default_true")]
    pub orchestrator_daemon_healthy: bool,
    #[serde(default = "default_true")]
    pub session_valid: bool,
    #[serde(default = "default_true")]
    pub credentials_valid: bool,
    #[serde(default = "default_true")]
    pub keychain_unlocked: bool,
    #[serde(default = "default_min_orphan_age")]
    pub min_orphan_age_secs: u64,
    #[serde(default)]
    pub run_id: Option<String>,
    #[serde(default)]
    pub workflow_version: Option<String>,
    #[serde(default)]
    pub queue: QueueHealthObservation,
    #[serde(default)]
    pub leases: Vec<LeaseObservation>,
    #[serde(default)]
    pub worktrees: Vec<WorktreeObservation>,
    #[serde(default)]
    pub journal: JournalObservation,
    #[serde(default)]
    pub symptoms: Vec<SymptomSignal>,
    #[serde(default)]
    pub fallback_presets: Vec<String>,
}

impl Default for DoctorInput {
    fn default() -> Self {
        Self {
            observed_at: 0,
            hourly_due: false,
            dwell_sla_secs: DEFAULT_DWELL_SLA_SECS,
            max_recovery_attempts: 3,
            consecutive_external_failures: 0,
            orchestrator_daemon_healthy: true,
            session_valid: true,
            credentials_valid: true,
            keychain_unlocked: true,
            min_orphan_age_secs: DEFAULT_MIN_ORPHAN_AGE_SECS,
            run_id: None,
            workflow_version: None,
            queue: QueueHealthObservation::default(),
            leases: Vec::new(),
            worktrees: Vec::new(),
            journal: JournalObservation::default(),
            symptoms: Vec::new(),
            fallback_presets: Vec::new(),
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_dwell_sla() -> u64 {
    DEFAULT_DWELL_SLA_SECS
}

fn default_max_recovery() -> u32 {
    3
}

fn default_min_orphan_age() -> u64 {
    DEFAULT_MIN_ORPHAN_AGE_SECS
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SafeRecoveryAction {
    NoOpHealthy,
    LogAndBackoff {
        reason: ExternalFailureReason,
        backoff_secs: u64,
        fallback_preset: Option<String>,
        operator_alert: bool,
        message: String,
    },
    AdviseOrchestratorReconcile {
        task_id: Option<String>,
        reason: String,
    },
    AdviseReceiptReconciliation {
        task_id: String,
        claim_generation: Option<String>,
        reason: String,
    },
    PruneSafeOrphanWorktree {
        path: String,
        branch: Option<String>,
    },
    FileHarnessBugProposal {
        error_signature: String,
        reason: HarnessBugReason,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct ClassifiedFinding {
    pub trigger: TriggerKind,
    pub classification: FailureClass,
    pub component: String,
    pub code: String,
    pub summary: String,
    pub error_signature: String,
    pub task_ids: Vec<String>,
    pub claim_generation: Option<String>,
    pub workflow_version: Option<String>,
    pub run_id: Option<String>,
    pub receipt_ids: Vec<String>,
    pub exit_code: Option<i32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct HarnessBugProposalDraft {
    pub error_signature: String,
    pub idempotency_key: String,
    pub title: String,
    /// Uses normalized summary template (so `retry 7` and `retry 8` match
    /// identically — V2-S3) plus redacted AAF section 3.7 reproduction evidence
    /// (`workflow_version`, `run_id`, `claim_generation`, `receipt_ids`,
    /// `exit_code` — V2-S6).
    pub description: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence_note: String,
    pub reason: HarnessBugReason,
    pub component: String,
    pub task_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct DoctorReport {
    pub observed_at: u64,
    pub healthy: bool,
    pub triggers: Vec<TriggerKind>,
    pub findings: Vec<ClassifiedFinding>,
    pub external_count: usize,
    pub harness_bug_count: usize,
    pub backoff_secs: Option<u64>,
    pub actions: Vec<SafeRecoveryAction>,
    pub bug_proposals: Vec<HarnessBugProposalDraft>,
    pub summary: String,
}

pub fn backoff_for_attempt(attempt: u32) -> u64 {
    let idx = (attempt as usize).min(BACKOFF_SECS.len() - 1);
    BACKOFF_SECS[idx]
}

pub fn idempotency_key_for_epoch(error_signature: &str, recurrence_epoch: u64) -> String {
    if recurrence_epoch == 0 {
        format!("agent-doctor-{}", &error_signature[..32])
    } else {
        format!(
            "agent-doctor-{}-r{recurrence_epoch}",
            &error_signature[..24]
        )
    }
}

fn is_uuid_like(token: &str) -> bool {
    let parts: Vec<&str> = token.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8usize, 4, 4, 4, 12])
            .all(|(p, len)| p.len() == len && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_hex_id_like(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | ']' | '['));
    if trimmed.is_empty() {
        return false;
    }
    if let Some(hex_part) = trimmed.strip_prefix("0x")
        && !hex_part.is_empty()
        && hex_part.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return true;
    }
    if trimmed.len() >= 8 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    if trimmed.contains('-') && (4..=40).contains(&trimmed.len()) {
        let parts: Vec<&str> = trimmed.split('-').collect();
        let all_hex = parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_hexdigit()));
        let has_digit = trimmed.bytes().any(|b| b.is_ascii_digit());
        if all_hex && has_digit {
            return true;
        }
    }
    false
}

fn is_iso_timestamp_like(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 19
        && bytes[0..4].iter().all(|b| b.is_ascii_digit())
        && bytes[4] == b'-'
        && bytes[5..7].iter().all(|b| b.is_ascii_digit())
        && bytes[7] == b'-'
        && bytes[8..10].iter().all(|b| b.is_ascii_digit())
        && matches!(bytes[10], b't' | b'T')
}

fn is_duration_token(token: &str) -> bool {
    let trimmed = token.trim_matches(|c: char| matches!(c, ',' | ';' | ')' | '(' | ':'));
    let num = if let Some(n) = trimmed.strip_suffix("ms") {
        n
    } else if let Some(n) = trimmed.strip_suffix('s') {
        n
    } else if let Some(n) = trimmed.strip_suffix('m') {
        n
    } else {
        return false;
    };
    let parts: Vec<&str> = num.split('.').collect();
    matches!(parts.len(), 1 | 2)
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn is_ratio_counter(token: &str) -> bool {
    token.split_once('/').is_some_and(|(a, b)| {
        !a.is_empty()
            && !b.is_empty()
            && a.bytes().all(|c| c.is_ascii_digit())
            && b.bytes().all(|c| c.is_ascii_digit())
    })
}

fn is_paren_ratio(token: &str) -> bool {
    if let Some(inner) = token.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        is_ratio_counter(inner)
    } else {
        false
    }
}

fn is_temp_path(token: &str) -> bool {
    let cleaned = token.trim_matches(|c: char| matches!(c, '"' | '\'' | '`' | ',' | ';' | ')'));
    cleaned.starts_with("/tmp/")
        || cleaned.starts_with("/private/tmp/")
        || cleaned.starts_with("/var/folders/")
}

fn is_loopback_or_ipv4_port(token: &str) -> bool {
    let cleaned = token.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('));
    if let Some((host, port)) = cleaned.rsplit_once(':')
        && !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
    {
        if host == "localhost" {
            return true;
        }
        let octets: Vec<&str> = host.split('.').collect();
        return octets.len() == 4
            && octets
                .iter()
                .all(|o| !o.is_empty() && o.len() <= 3 && o.bytes().all(|b| b.is_ascii_digit()));
    }
    false
}

/// Normalize volatile runtime values over the **entire** redacted string
/// (no 32-word cap!) while preserving `HTTP \d{3}`, `HTTP/1.1 \d{3}`,
/// `status \d{3}`, `status: \d{3}`, `status code \d{3}`, `exit code \d+`,
/// `exit code: \d+`, `exited with code \d+`, `signal \d+`, and `line \d+`
/// (V2-S3, V3-S5, V4-N1).
pub fn normalize_symptom_for_signature(raw: &str) -> String {
    let scrubbed = redact_text(raw, 2048).to_ascii_lowercase();
    let mut tokens: Vec<String> = Vec::new();
    let mut prev_kw: Option<&str> = None;
    let mut prev_prev_kw: Option<&str> = None;
    for word in scrubbed.split_whitespace() {
        let stripped = word.trim_matches(|c: char| matches!(c, ',' | ';'));
        let unbracketed = stripped
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(stripped);
        if stripped.starts_with("pid=")
            || stripped.starts_with("ts=")
            || stripped.starts_with("at=")
            || stripped.starts_with("gen=")
            || stripped.starts_with("generation=")
            || stripped.starts_with("run=")
        {
            prev_prev_kw = prev_kw;
            prev_kw = None;
            continue;
        }
        if let Some((k, v)) = stripped.split_once('=') {
            match k {
                "retry" | "attempt" | "retries" | "attempts" | "port" => {
                    tokens.push(format!("{k}=<num>"));
                    prev_prev_kw = prev_kw;
                    prev_kw = None;
                    continue;
                }
                _ if is_temp_path(v) => {
                    tokens.push(format!("{k}=<tmp>"));
                    prev_prev_kw = prev_kw;
                    prev_kw = None;
                    continue;
                }
                "id" | "req" | "request" | "request_id" | "trace" | "trace_id" | "nonce" => {
                    tokens.push(if k == "id" {
                        "id=<id>".to_owned()
                    } else {
                        "<kv>".to_owned()
                    });
                    prev_prev_kw = prev_kw;
                    prev_kw = None;
                    continue;
                }
                _ => {}
            }
        }
        // Preserve HTTP codes, `HTTP/1.1 404`, `status 404`, `status: 404`,
        // `status code 404`, `exit code 137`, `exit code: 137`,
        // `exited with code 137`, `signal 9`, `line 99`.
        let num_clean = stripped.trim_end_matches([')', '.']);
        let preserve_num = num_clean.bytes().all(|b| b.is_ascii_digit())
            && !num_clean.is_empty()
            && ((prev_kw == Some("http") && num_clean.len() == 3)
                || (prev_kw.is_some_and(|k| k.starts_with("http/")) && num_clean.len() == 3)
                || (matches!(prev_kw, Some("status" | "status:")) && num_clean.len() == 3)
                || (prev_prev_kw == Some("status")
                    && prev_kw == Some("code")
                    && num_clean.len() == 3)
                || (prev_kw == Some("line"))
                || (prev_kw == Some("signal"))
                || (matches!(prev_prev_kw, Some("exit" | "with"))
                    && matches!(prev_kw, Some("code" | "code:"))));
        if preserve_num {
            tokens.push(num_clean.to_owned());
            prev_prev_kw = prev_kw;
            prev_kw = None;
            continue;
        }
        // `(pid 123)` or `pid 123`
        if (prev_kw == Some("pid") || prev_kw == Some("(pid"))
            && stripped
                .trim_end_matches(')')
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            tokens.push(if stripped.ends_with(')') {
                "<num>)".to_owned()
            } else {
                "<num>".to_owned()
            });
            prev_prev_kw = prev_kw;
            prev_kw = None;
            continue;
        }
        // `exhausted (4)` vs `exhausted (5)`
        if prev_kw == Some("exhausted")
            && stripped.starts_with('(')
            && stripped.ends_with(')')
            && stripped[1..stripped.len() - 1]
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            tokens.push("(<num>)".to_owned());
            prev_prev_kw = prev_kw;
            prev_kw = None;
            continue;
        }
        if matches!(
            prev_kw,
            Some("retry" | "attempt" | "(attempt" | "retries" | "attempts")
        ) {
            let ratio_inner = stripped.strip_suffix(')').unwrap_or(stripped);
            if is_ratio_counter(ratio_inner) {
                tokens.push(if stripped.ends_with(')') {
                    "<num>/<num>)".to_owned()
                } else {
                    "<num>/<num>".to_owned()
                });
                prev_prev_kw = prev_kw;
                prev_kw = None;
                continue;
            }
            let hash_clean = stripped.trim_end_matches(':');
            if let Some(rest) = hash_clean.strip_prefix('#')
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
            {
                tokens.push(if stripped.ends_with(':') {
                    "#<num>:".to_owned()
                } else {
                    "#<num>".to_owned()
                });
                prev_prev_kw = prev_kw;
                prev_kw = None;
                continue;
            }
            if stripped.bytes().all(|b| b.is_ascii_digit()) && !stripped.is_empty() {
                tokens.push("<num>".to_owned());
                prev_prev_kw = prev_kw;
                prev_kw = None;
                continue;
            }
        }
        if is_iso_timestamp_like(unbracketed) {
            tokens.push("<ts>".to_owned());
        } else if is_temp_path(stripped) {
            tokens.push("<tmp>".to_owned());
        } else if is_loopback_or_ipv4_port(stripped) {
            let host = stripped
                .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('))
                .rsplit_once(':')
                .map_or("host", |(h, _)| h);
            tokens.push(format!("{host}:<port>"));
        } else if is_paren_ratio(stripped) {
            tokens.push("(<num>/<num>)".to_owned());
        } else if is_uuid_like(stripped) {
            tokens.push("<uuid>".to_owned());
        } else if is_duration_token(stripped) {
            tokens.push("<dur>".to_owned());
        } else if is_hex_id_like(stripped) {
            tokens.push("<hex>".to_owned());
        } else if stripped.bytes().all(|b| b.is_ascii_digit()) && !stripped.is_empty() {
            tokens.push("<num>".to_owned());
        } else if stripped == "[redacted]" {
            tokens.push(REDACTED.to_owned());
        } else {
            tokens.push(stripped.to_owned());
        }
        prev_prev_kw = prev_kw;
        prev_kw = Some(stripped);
    }
    tokens.join(" ")
}

pub fn compute_error_signature(
    classification: FailureClass,
    component: &str,
    code: &str,
    symptom: &str,
) -> String {
    compute_error_signature_scoped(classification, component, code, symptom, None)
}

pub fn compute_error_signature_scoped(
    classification: FailureClass,
    component: &str,
    code: &str,
    symptom: &str,
    scope_id: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tix-agent-doctor-sig-v3\0");
    hasher.update(classification.reason_code().as_bytes());
    hasher.update(b"\0");
    hasher.update(component.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(code.trim().to_ascii_lowercase().as_bytes());
    hasher.update(b"\0");
    hasher.update(normalize_symptom_for_signature(symptom).as_bytes());
    if let Some(scope) = scope_id {
        hasher.update(b"\0scope:");
        hasher.update(scope.trim().to_ascii_lowercase().as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn is_ai_provider_component(comp: &str) -> bool {
    matches!(
        comp,
        "claude"
            | "claude-code"
            | "claude_code"
            | "anthropic"
            | "anthropic_api"
            | "anthropic-api"
            | "openai"
            | "openai_api"
            | "openai-api"
            | "codex"
            | "codex-cli"
            | "codex_cli"
            | "gemini"
            | "agy"
            | "antigravity"
            | "opencode"
            | "openrouter"
            | "bedrock"
            | "vertex"
            | "ai_provider"
            | "model_provider"
            | "llm"
            | "provider"
    )
}

fn is_github_component(comp: &str) -> bool {
    matches!(
        comp,
        "github"
            | "github_api"
            | "github-api"
            | "github_actions"
            | "github-actions"
            | "gh"
            | "git_remote"
    )
}

fn is_cloudflare_component(comp: &str) -> bool {
    matches!(comp, "cloudflare" | "cf" | "workerd" | "tix_edge")
}

/// Strict binary classification (`ExternalFailure` vs `HarnessBug`) using
/// exact structured codes and `(component, http_status)` pairs (S1, V2-S2, V2-N4).
pub fn classify_symptom(sig: &SymptomSignal) -> FailureClass {
    let code = sig.code.trim().to_ascii_lowercase();
    let comp = sig.component.trim().to_ascii_lowercase();

    // 1. Exact harness-bug codes checked FIRST.
    match code.as_str() {
        "hook_protocol_error"
        | "hook_protocol_failure"
        | "protocol_error"
        | "protocol_failure"
        | "hook_error"
        | "hook_failed" => {
            return FailureClass::HarnessBug(HarnessBugReason::HookProtocolFailure);
        }
        "invalid_json"
        | "invalid_harness_output"
        | "invalid_harness_schema_output"
        | "schema_mismatch"
        | "invalid_schema" => {
            return FailureClass::HarnessBug(HarnessBugReason::InvalidHarnessSchemaOutput);
        }
        "path_policy_denial"
        | "path_policy_false_denial"
        | "path_policy_error"
        | "path_policy_violation" => {
            return FailureClass::HarnessBug(HarnessBugReason::PathPolicyFalseDenial);
        }
        "lost_ticket" | "lost_ticket_no_receipt" | "missing_receipt" => {
            return FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt);
        }
        "version_banner_mismatch"
        | "model_mismatch"
        | "model_check_failed"
        | "reviewer_model_mismatch"
        | "harness_version_mismatch" => {
            return FailureClass::HarnessBug(
                HarnessBugReason::ReviewerHarnessVersionOrModelMismatch,
            );
        }
        "replay_violation" | "idempotency_violation" | "replay_mismatch" => {
            return FailureClass::HarnessBug(HarnessBugReason::ReplayIdempotencyViolation);
        }
        "ontology_drift" | "lean_drift" | "lean_ontology_drift" => {
            return FailureClass::HarnessBug(HarnessBugReason::LeanOntologyDrift);
        }
        "panic" | "crash" | "deterministic_crash" | "repeated_crash" => {
            return FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
        }
        "claim_unauthorized"
        | "commit_author_mismatch"
        | "no_room_in_slot"
        | "fleet_ledger_corrupt"
        | "capture_retention_gap" => {
            return FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress);
        }
        _ => {}
    }

    // V2-S2 / V3-S4: Local daemon connection_refused and lease token_expired are
    // internal harness bugs, NOT origin/provider outages.
    if matches!(
        comp.as_str(),
        "agentd" | "tix-agentd" | "orchestrator" | "fleet_orchestrator" | "daemon"
    ) && code == "connection_refused"
    {
        return FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress);
    }
    if matches!(comp.as_str(), "lease" | "handoff" | "worker") && code == "token_expired" {
        return FailureClass::HarnessBug(HarnessBugReason::WedgedLeaseUnrecovered);
    }

    // 2. Component-specific external codes (`timeout`, `rate_limit_exceeded`, `insufficient_quota`).
    if is_ai_provider_component(&comp)
        && matches!(
            code.as_str(),
            "timeout"
                | "rate_limit_exceeded"
                | "insufficient_quota"
                | "authentication_error"
                | "invalid_api_key"
                | "server_error"
                | "overloaded"
                | "overloaded_error"
        )
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota);
    }
    if is_cloudflare_component(&comp) && code == "timeout" {
        return FailureClass::ExternalFailure(ExternalFailureReason::CloudflareOutage);
    }
    if comp == "origin" && code == "timeout" {
        return FailureClass::ExternalFailure(ExternalFailureReason::OriginNetworkOutage);
    }
    if is_github_component(&comp)
        && matches!(
            code.as_str(),
            "timeout" | "rate_limit_exceeded" | "secondary_rate_limit"
        )
    {
        return FailureClass::ExternalFailure(ExternalFailureReason::GitHubOutage);
    }
    if is_github_component(&comp) && matches!(code.as_str(), "auth_failed" | "bad_credentials") {
        return FailureClass::ExternalFailure(ExternalFailureReason::GitHubAuthFailed);
    }

    // 3. Exact external-failure codes.
    match code.as_str() {
        "human_hold" | "human_blocked" | "human_hold_active" | "awaiting_operator" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::HumanHold);
        }
        "rate_limit"
        | "rate_limited"
        | "rate_limit_exceeded"
        | "quota_exceeded"
        | "insufficient_quota"
        | "billing_error"
        | "billing_exhausted"
        | "oidc_expired"
        | "chatgpt_auth"
        | "claude_auth"
        | "claude_auth_expired"
        | "token_expired"
        | "credentials_invalid"
        | "login_required"
        | "provider_auth_failed"
        | "provider_quota_exceeded"
        | "overloaded"
        | "overloaded_error" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota);
        }
        "missing_secret"
        | "missing_operator_secret"
        | "keychain_locked"
        | "session_unavailable"
        | "operator_secret_missing"
        | "secret_not_configured" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::MissingOperatorSecret);
        }
        "github_auth_failed" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::GitHubAuthFailed);
        }
        "github_outage" | "github_timeout" | "github_unavailable" | "github_rate_limit" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::GitHubOutage);
        }
        "cloudflare_outage" | "cloudflare_timeout" | "cloudflare_unavailable" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::CloudflareOutage);
        }
        "dns_error"
        | "dns_failure"
        | "connection_refused"
        | "network_outage"
        | "upstream_unavailable"
        | "origin_unreachable"
        | "origin_timeout" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::OriginNetworkOutage);
        }
        "disk_full"
        | "enospc"
        | "oom"
        | "oom_killed"
        | "out_of_memory"
        | "docker_unavailable"
        | "podman_unavailable"
        | "host_resource_exhausted" => {
            return FailureClass::ExternalFailure(ExternalFailureReason::HostResourceExhausted);
        }
        _ => {}
    }

    // 4. Exact `(component, http_status)` classification.
    if let Some(status) = sig.http_status {
        if is_ai_provider_component(&comp)
            && matches!(status, 401 | 403 | 408 | 429 | 500 | 502 | 503 | 504 | 529)
        {
            return FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota);
        }
        if is_github_component(&comp) {
            if matches!(status, 401 | 403) {
                return FailureClass::ExternalFailure(ExternalFailureReason::GitHubAuthFailed);
            }
            if matches!(status, 408 | 429 | 500 | 502 | 503 | 504) {
                return FailureClass::ExternalFailure(ExternalFailureReason::GitHubOutage);
            }
        }
        if is_cloudflare_component(&comp)
            && (matches!(status, 429 | 500 | 502 | 503 | 504) || (520..=530).contains(&status))
        {
            return FailureClass::ExternalFailure(ExternalFailureReason::CloudflareOutage);
        }
        if matches!(status, 502..=504) {
            return FailureClass::ExternalFailure(ExternalFailureReason::OriginNetworkOutage);
        }
    }

    // 5. Repeat crashes or default orchestrator stuck.
    if sig.repeat_count >= 2 {
        return FailureClass::HarnessBug(HarnessBugReason::RepeatedDeterministicCrash);
    }
    FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
}

fn trigger_for_symptom(sig: &SymptomSignal, class: FailureClass) -> TriggerKind {
    match class {
        FailureClass::ExternalFailure(
            ExternalFailureReason::AiProviderAuthOrQuota
            | ExternalFailureReason::GitHubAuthFailed
            | ExternalFailureReason::MissingOperatorSecret,
        ) => TriggerKind::BrokenSessionOrCredentials,
        FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt) => {
            TriggerKind::LostTicketNoReceipt
        }
        FailureClass::HarnessBug(HarnessBugReason::ReviewerHarnessVersionOrModelMismatch) => {
            TriggerKind::HarnessReadinessFailure
        }
        _ => {
            let code = sig.code.to_ascii_lowercase();
            if code == "capture_retention_gap" {
                TriggerKind::CaptureRetentionAnomaly
            } else if code.contains("review") {
                TriggerKind::StalledReviewQueue
            } else if code.contains("merge") || code.contains("integrator") {
                TriggerKind::StalledMergeQueue
            } else if code.contains("release") {
                TriggerKind::StalledReleaseQueue
            } else if code.contains("worktree") {
                TriggerKind::OrphanedWorktree
            } else if code.contains("lease") {
                TriggerKind::WedgedLease
            } else if code.contains("daemon") || code.contains("orchestrator") {
                TriggerKind::OrchestratorDaemonUnhealthy
            } else {
                TriggerKind::HarnessReadinessFailure
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn push_finding(
    findings: &mut Vec<ClassifiedFinding>,
    triggers: &mut BTreeSet<TriggerKind>,
    trigger: TriggerKind,
    classification: FailureClass,
    component: &str,
    code: &str,
    summary: &str,
    signature_scope: Option<&str>,
    task_ids: Vec<String>,
    claim_generation: Option<String>,
    workflow_version: Option<String>,
    run_id: Option<String>,
    receipt_ids: Vec<String>,
    exit_code: Option<i32>,
) {
    triggers.insert(trigger);
    let safe_component = sanitize_structured_id(component, 64);
    let safe_code = sanitize_structured_id(code, 64);
    let safe_summary = redact_text(summary, 512);
    let safe_scope = signature_scope.map(|s| sanitize_structured_id(s, 128));
    let error_signature = compute_error_signature_scoped(
        classification,
        &safe_component,
        &safe_code,
        &safe_summary,
        safe_scope.as_deref(),
    );
    let safe_tasks: Vec<String> = task_ids
        .into_iter()
        .take(16)
        .map(|id| sanitize_structured_id(&id, 128))
        .collect();
    let safe_receipts: Vec<String> = receipt_ids
        .into_iter()
        .take(16)
        .map(|id| sanitize_structured_id(&id, 128))
        .collect();
    findings.push(ClassifiedFinding {
        trigger,
        classification,
        component: safe_component,
        code: safe_code,
        summary: safe_summary,
        error_signature,
        task_ids: safe_tasks,
        claim_generation: claim_generation.map(|g| sanitize_structured_id(&g, 128)),
        workflow_version: workflow_version.map(|v| sanitize_structured_id(&v, 64)),
        run_id: run_id.map(|r| sanitize_structured_id(&r, 128)),
        receipt_ids: safe_receipts,
        exit_code,
    });
}

#[derive(Default)]
struct ExternalBlockers {
    /// True ONLY for a queue-wide human hold (`queue.human_hold_active`), NOT
    /// an individual slot's `human_blocked` signal (S2 remainder).
    queue_human_hold: bool,
    provider_or_secret: Option<ExternalFailureReason>,
    github_blocker: Option<ExternalFailureReason>,
    origin_or_cf_outage: Option<ExternalFailureReason>,
    host_resources: bool,
}

impl ExternalBlockers {
    fn record_symptom(&mut self, reason: ExternalFailureReason) {
        match reason {
            // Individual slot human_blocked signals are scoped to that slot.
            ExternalFailureReason::HumanHold => {}
            ExternalFailureReason::AiProviderAuthOrQuota
            | ExternalFailureReason::MissingOperatorSecret => {
                self.provider_or_secret.get_or_insert(reason);
            }
            ExternalFailureReason::GitHubOutage | ExternalFailureReason::GitHubAuthFailed => {
                self.github_blocker.get_or_insert(reason);
            }
            ExternalFailureReason::CloudflareOutage
            | ExternalFailureReason::OriginNetworkOutage => {
                self.origin_or_cf_outage.get_or_insert(reason);
            }
            ExternalFailureReason::HostResourceExhausted => self.host_resources = true,
        }
    }
}

/// Deterministic read-first diagnosis, strict binary classification, scoped
/// external attribution, safe recovery planning, and redacted,
/// normalized-template proposal generation (`AAF-06`).
pub fn diagnose(input: &DoctorInput) -> DoctorReport {
    let mut triggers = BTreeSet::new();
    let mut findings = Vec::new();
    let mut actions = Vec::new();
    let mut ext = ExternalBlockers::default();
    let sla = input.dwell_sla_secs.max(1);

    if input.hourly_due {
        triggers.insert(TriggerKind::HourlyTimer);
    }
    if input.queue.human_hold_active {
        ext.queue_human_hold = true;
    }

    for sig in &input.symptoms {
        // V2-N3: Enforce dwell SLA on `role_queue_pending` when dwell is supplied.
        if sig.code.eq_ignore_ascii_case("role_queue_pending")
            && sig.dwell_secs.is_some_and(|d| d < sla)
        {
            continue;
        }
        let class = classify_symptom(sig);
        if let FailureClass::ExternalFailure(r) = class {
            ext.record_symptom(r);
        }
        let trigger = trigger_for_symptom(sig, class);
        let scope = if matches!(
            class,
            FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt)
        ) {
            sig.task_id.as_deref()
        } else {
            None
        };
        let task_ids = sig.task_id.clone().into_iter().collect();
        push_finding(
            &mut findings,
            &mut triggers,
            trigger,
            class,
            &sig.component,
            &sig.code,
            &sig.message,
            scope,
            task_ids,
            sig.claim_generation.clone(),
            sig.workflow_version
                .clone()
                .or_else(|| input.workflow_version.clone()),
            sig.run_id.clone().or_else(|| input.run_id.clone()),
            sig.receipt_ids.clone(),
            sig.exit_code,
        );
    }

    if !input.keychain_unlocked {
        ext.record_symptom(ExternalFailureReason::MissingOperatorSecret);
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::BrokenSessionOrCredentials,
            FailureClass::ExternalFailure(ExternalFailureReason::MissingOperatorSecret),
            "keychain",
            "keychain_locked",
            "Signing keychain is locked or unavailable; operator unlock required.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if !input.credentials_valid {
        ext.record_symptom(ExternalFailureReason::AiProviderAuthOrQuota);
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::BrokenSessionOrCredentials,
            FailureClass::ExternalFailure(ExternalFailureReason::AiProviderAuthOrQuota),
            "credentials",
            "credentials_invalid",
            "Provider or signing credentials are expired or invalid.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if !input.session_valid {
        ext.record_symptom(ExternalFailureReason::MissingOperatorSecret);
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::BrokenSessionOrCredentials,
            FailureClass::ExternalFailure(ExternalFailureReason::MissingOperatorSecret),
            "signing_session",
            "session_unavailable",
            "Signing session is missing or expired; operator relaunch required.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if input.queue.human_hold_active {
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::AllTicketsBlockedOrStalled,
            FailureClass::ExternalFailure(ExternalFailureReason::HumanHold),
            "queue",
            "human_hold_active",
            "Queue progression paused by explicit human hold or condition gate.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if !input.orchestrator_daemon_healthy {
        let class = if ext.host_resources {
            FailureClass::ExternalFailure(ExternalFailureReason::HostResourceExhausted)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::OrchestratorDaemonUnhealthy,
            class,
            "agentd",
            "daemon_unhealthy",
            "Fleet Orchestrator daemon failed health probe.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }

    let q = &input.queue;
    if q.total_open > 0
        && q.ready_count == 0
        && q.claimed_count == 0
        && q.blocked_count == q.total_open
        && !q.human_hold_active
        && q.max_blocked_dwell_secs >= sla
    {
        let class = if let Some(origin_reason) = ext.origin_or_cf_outage {
            FailureClass::ExternalFailure(origin_reason)
        } else if ext.queue_human_hold {
            FailureClass::ExternalFailure(ExternalFailureReason::HumanHold)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::AllTicketsBlockedOrStalled,
            class,
            "queue",
            "all_tickets_blocked",
            "All open tickets are blocked with zero ready or claimed work beyond dwell SLA.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if q.ready_count > 0 && !q.orchestrator_ingested_ready && q.max_ready_dwell_secs >= sla {
        // S2 remainder: only a queue-wide hold or provider/secret blocker hides
        // `ready_not_ingested` — never a single human-blocked slot!
        let class = if ext.queue_human_hold {
            FailureClass::ExternalFailure(ExternalFailureReason::HumanHold)
        } else if let Some(reason) = ext.provider_or_secret {
            FailureClass::ExternalFailure(reason)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::OrchestratorStuckNoProgress)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::ReadyTicketsNotIngested,
            class,
            "orchestrator",
            "ready_not_ingested",
            "Ready tickets exceeded dwell SLA without orchestrator ingestion.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }

    if q.awaiting_review_count > 0 && q.max_review_dwell_secs >= sla {
        let class = if let Some(gh) = ext.github_blocker {
            FailureClass::ExternalFailure(gh)
        } else if let Some(reason) = ext.provider_or_secret {
            FailureClass::ExternalFailure(reason)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::StalledQueueSlaBreach)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::StalledReviewQueue,
            class,
            "reviewer",
            "stalled_review_queue",
            "Review queue exceeded dwell SLA.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if q.accepted_count > 0 && q.max_merge_dwell_secs >= sla {
        let class = if let Some(gh) = ext.github_blocker {
            FailureClass::ExternalFailure(gh)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::StalledQueueSlaBreach)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::StalledMergeQueue,
            class,
            "detached_integrator",
            "stalled_merge_queue",
            "Merge queue exceeded dwell SLA.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    if q.release_pending_count > 0 && q.max_release_dwell_secs >= sla {
        let class = if let Some(gh) = ext.github_blocker {
            FailureClass::ExternalFailure(gh)
        } else {
            FailureClass::HarnessBug(HarnessBugReason::StalledQueueSlaBreach)
        };
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::StalledReleaseQueue,
            class,
            "release_agent",
            "stalled_release_queue",
            "Release queue exceeded dwell SLA.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }

    for lease in &input.leases {
        if lease.human_blocked {
            push_finding(
                &mut findings,
                &mut triggers,
                TriggerKind::AllTicketsBlockedOrStalled,
                FailureClass::ExternalFailure(ExternalFailureReason::HumanHold),
                "lease",
                "human_blocked_lease",
                "Lease is parked behind a human hold.",
                Some(&lease.task_id),
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            continue;
        }
        if lease.uncertain_write {
            push_finding(
                &mut findings,
                &mut triggers,
                TriggerKind::UncertainWriteUnreconciled,
                FailureClass::HarnessBug(HarnessBugReason::UncertainWriteStuck),
                "receipts",
                "uncertain_write_unreconciled",
                "Uncertain write requires signed server receipt reconciliation before retry.",
                Some(&lease.task_id),
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            actions.push(SafeRecoveryAction::AdviseReceiptReconciliation {
                task_id: sanitize_structured_id(&lease.task_id, 128),
                claim_generation: lease
                    .claim_generation
                    .as_deref()
                    .map(|g| sanitize_structured_id(g, 128)),
                reason: "reconcile signed server receipt before retry".into(),
            });
            continue;
        }
        // V2-S4: Grace window runs from worker exit time (`exited_at`) when
        // known, falling back to `dwell_secs` only when `exited_at` is absent.
        let grace = lease
            .reconcile_grace_secs
            .unwrap_or(DEFAULT_RECONCILE_GRACE_SECS);
        let exit_elapsed = match lease.exited_at {
            Some(exited) => input.observed_at.saturating_sub(exited),
            None => lease.dwell_secs,
        };
        if lease.worker_exited_without_receipt
            && lease.receipt_ids.is_empty()
            && exit_elapsed >= grace
        {
            push_finding(
                &mut findings,
                &mut triggers,
                TriggerKind::LostTicketNoReceipt,
                FailureClass::HarnessBug(HarnessBugReason::LostTicketMissingReceipt),
                "handoff",
                "lost_ticket_no_receipt",
                "Worker exited without a durable handoff receipt.",
                Some(&lease.task_id),
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            continue;
        }
        let lease_live = lease
            .lease_expires_at
            .is_some_and(|exp| exp > input.observed_at)
            && lease.owner_pid_alive;
        if lease_live {
            continue;
        }
        let expired = lease
            .lease_expires_at
            .is_some_and(|exp| exp <= input.observed_at);
        if expired || (!lease.owner_pid_alive && lease.dwell_secs >= sla) {
            push_finding(
                &mut findings,
                &mut triggers,
                TriggerKind::WedgedLease,
                FailureClass::HarnessBug(HarnessBugReason::WedgedLeaseUnrecovered),
                "lease",
                "wedged_lease",
                "Expired or dead-PID lease has not been recovered by orchestrator.",
                Some(&lease.task_id),
                vec![lease.task_id.clone()],
                lease.claim_generation.clone(),
                input.workflow_version.clone(),
                input.run_id.clone(),
                lease.receipt_ids.clone(),
                lease.exit_code,
            );
            actions.push(SafeRecoveryAction::AdviseOrchestratorReconcile {
                task_id: Some(sanitize_structured_id(&lease.task_id, 128)),
                reason: "expired or dead-PID lease detected; orchestrator should reconcile".into(),
            });
        }
    }

    for wt in &input.worktrees {
        if wt.bound_to_live_slot || wt.owner_pid_alive || !wt.is_registered_worktree {
            continue;
        }
        // V2-S4: Enforce `min_orphan_age_secs` for ALL orphan worktrees (dirty
        // and clean alike) so freshly modified active directories aren't flagged.
        if wt.age_secs < input.min_orphan_age_secs {
            continue;
        }
        let preserved = wt.is_dirty || wt.has_ignored_files || wt.unpushed_commits > 0;
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::OrphanedWorktree,
            FailureClass::HarnessBug(HarnessBugReason::OrphanedWorktreeLeak),
            "worktree",
            if preserved {
                "orphaned_worktree_preserved"
            } else {
                "orphaned_worktree_clean"
            },
            if preserved {
                "Orphaned worktree has uncommitted, ignored, or unpushed work; preserved for inspection."
            } else {
                "Clean unpushed-free orphaned worktree eligible for safe removal."
            },
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
        if !preserved {
            actions.push(SafeRecoveryAction::PruneSafeOrphanWorktree {
                path: sanitize_worktree_label(&wt.path),
                branch: wt.branch.as_deref().map(|b| redact_text(b, 128)),
            });
        }
    }

    if input.journal.held_effects > 0 || input.journal.held_deliveries > 0 {
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::JournalHeldOperations,
            FailureClass::HarnessBug(HarnessBugReason::UncertainWriteStuck),
            "agent_journal",
            "journal_held_operations",
            "Agent journal contains held effects or deliveries pending reconciliation.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }
    // V2-N2: Emit a concrete finding whenever `retention_gap_count > 0`.
    if input.journal.retention_gap_count > 0 {
        push_finding(
            &mut findings,
            &mut triggers,
            TriggerKind::CaptureRetentionAnomaly,
            FailureClass::HarnessBug(HarnessBugReason::UncertainWriteStuck),
            "agent_journal",
            "capture_retention_gap",
            "Capture retention anomaly detected in journal inspection.",
            None,
            vec![],
            None,
            input.workflow_version.clone(),
            input.run_id.clone(),
            vec![],
            None,
        );
    }

    let mut deduped: Vec<ClassifiedFinding> = Vec::new();
    for f in findings {
        if let Some(existing) = deduped
            .iter_mut()
            .find(|e| e.error_signature == f.error_signature)
        {
            for tid in f.task_ids {
                if !existing.task_ids.contains(&tid) && existing.task_ids.len() < 16 {
                    existing.task_ids.push(tid);
                }
            }
            for rid in f.receipt_ids {
                if !existing.receipt_ids.contains(&rid) && existing.receipt_ids.len() < 16 {
                    existing.receipt_ids.push(rid);
                }
            }
        } else {
            deduped.push(f);
        }
    }

    let external_count = deduped
        .iter()
        .filter(|f| f.classification.is_external())
        .count();
    let harness_bug_count = deduped
        .iter()
        .filter(|f| f.classification.is_harness_bug())
        .count();

    let mut backoff_secs = None;
    let mut bug_proposals = Vec::new();
    let mut seen_proposals = BTreeSet::new();

    for f in &deduped {
        match f.classification {
            FailureClass::ExternalFailure(reason) => {
                let wait = backoff_for_attempt(input.consecutive_external_failures);
                backoff_secs = Some(backoff_secs.map_or(wait, |cur: u64| cur.max(wait)));
                let fallback_preset = match reason {
                    ExternalFailureReason::AiProviderAuthOrQuota => {
                        input.fallback_presets.first().cloned()
                    }
                    _ => None,
                };
                actions.push(SafeRecoveryAction::LogAndBackoff {
                    reason,
                    backoff_secs: wait,
                    fallback_preset,
                    operator_alert: input.consecutive_external_failures
                        >= input.max_recovery_attempts,
                    message: f.summary.clone(),
                });
            }
            FailureClass::HarnessBug(reason) => {
                if seen_proposals.insert(f.error_signature.clone()) {
                    let short_sig = &f.error_signature[..12];
                    let idempotency_key = idempotency_key_for_epoch(&f.error_signature, 0);
                    let title = format!(
                        "Agent Doctor: {} in {} ({short_sig})",
                        f.classification.reason_code(),
                        f.component
                    );
                    // V2-S3 / V3-B5: Keep the keyed proposal body strictly
                    // deterministic per `error_signature` (so replaying after
                    // local state loss with a newer `run_id`/`claim_generation`/
                    // `task_ids` never triggers a permanent HTTP 409). Dynamic
                    // per-occurrence sanitized evidence lives in `evidence_note`.
                    let normalized_summary = normalize_symptom_for_signature(&f.summary);
                    let mut desc_lines = vec![
                        format!(
                            "Classification: harness_bug ({})",
                            f.classification.reason_code()
                        ),
                        format!("Component: {}", f.component),
                        format!("Code: {}", f.code),
                        format!("Error signature: {}", f.error_signature),
                        format!("Summary: {normalized_summary}"),
                    ];
                    // Lease-scoped findings (`lost_ticket_no_receipt`,
                    // `uncertain_write_unreconciled`, `wedged_lease`) scope
                    // their signature to the single task ID, so including
                    // `Affected tasks` keeps the keyed body strictly stable.
                    if matches!(
                        f.code.as_str(),
                        "lost_ticket_no_receipt" | "uncertain_write_unreconciled" | "wedged_lease"
                    ) && !f.task_ids.is_empty()
                    {
                        desc_lines.push(format!("Affected tasks: {}", f.task_ids.join(", ")));
                    }
                    // V2-S6: Sanitized/redacted AAF section 3.7 reproduction evidence.
                    let mut ev_lines = Vec::new();
                    if !f.task_ids.is_empty() {
                        ev_lines.push(format!("Affected tasks: {}", f.task_ids.join(", ")));
                    }
                    if let Some(ref claim_gen) = f.claim_generation {
                        ev_lines.push(format!("Claim generation: {claim_gen}"));
                    }
                    if let Some(ref ver) = f.workflow_version {
                        ev_lines.push(format!("Workflow version: {ver}"));
                    }
                    if let Some(ref run_id) = f.run_id {
                        ev_lines.push(format!("Run ID: {run_id}"));
                    }
                    if !f.receipt_ids.is_empty() {
                        ev_lines.push(format!("Receipts: {}", f.receipt_ids.join(", ")));
                    }
                    if let Some(code) = f.exit_code {
                        ev_lines.push(format!("Exit code: {code}"));
                    }
                    let description = desc_lines.join("\n");
                    let evidence_note = ev_lines.join("\n");

                    actions.push(SafeRecoveryAction::FileHarnessBugProposal {
                        error_signature: f.error_signature.clone(),
                        reason,
                    });
                    bug_proposals.push(HarnessBugProposalDraft {
                        error_signature: f.error_signature.clone(),
                        idempotency_key,
                        title,
                        description,
                        evidence_note,
                        reason,
                        component: f.component.clone(),
                        task_ids: f.task_ids.clone(),
                    });
                }
            }
        }
    }

    let healthy = deduped.is_empty();
    if actions.is_empty() {
        actions.push(SafeRecoveryAction::NoOpHealthy);
    }

    let summary = if healthy {
        "healthy: no stuck-state triggers detected".to_owned()
    } else {
        format!(
            "unhealthy: {external_count} external failure(s), {harness_bug_count} harness bug(s), {} action(s)",
            actions.len()
        )
    };

    DoctorReport {
        observed_at: input.observed_at,
        healthy,
        triggers: triggers.into_iter().collect(),
        findings: deduped,
        external_count,
        harness_bug_count,
        backoff_secs,
        actions,
        bug_proposals,
        summary,
    }
}
