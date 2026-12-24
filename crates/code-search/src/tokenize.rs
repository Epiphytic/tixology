//! Deterministic identifier, path, and URL tokenization shared by CLI and server.

/// Split an identifier, filename, or path into lowercase searchable tokens.
///
/// Handles `camelCase`, `PascalCase`, acronyms (`HTTP2`, `HTMLParser`),
/// `snake_case`, `kebab-case`, `::`, `/`, `.`, and whitespace.
pub fn split_identifier(input: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    for segment in input.split(|c: char| !c.is_alphanumeric()) {
        if segment.is_empty() {
            continue;
        }
        let chars: Vec<char> = segment.chars().collect();
        let mut start = 0;
        for i in 1..chars.len() {
            let prev = chars[i - 1];
            let curr = chars[i];
            let next_is_lower = chars.get(i + 1).is_some_and(|c| c.is_lowercase());
            let boundary = (curr.is_uppercase() && (prev.is_lowercase() || prev.is_ascii_digit()))
                || (curr.is_uppercase() && prev.is_uppercase() && next_is_lower)
                || (curr.is_ascii_digit() && !prev.is_ascii_digit())
                || (!curr.is_ascii_digit() && prev.is_ascii_digit());
            if boundary {
                let part: String = chars[start..i].iter().collect();
                if !part.is_empty() {
                    tokens.push(part.to_lowercase());
                }
                start = i;
            }
        }
        let tail: String = chars[start..].iter().collect();
        if !tail.is_empty() {
            tokens.push(tail.to_lowercase());
        }
    }
    tokens
}

/// Produce a space-joined string of lowercase tokens from an identifier or path.
pub fn tokenize_text(input: &str) -> String {
    split_identifier(input).join(" ")
}

/// Return true if any identifier/path token in `text` matches `query` (exact or >=3-char prefix).
///
/// Runs without heap allocation on ASCII inputs so ranking stays fast across large repositories.
pub fn text_has_token_match(text: &str, query: &str) -> bool {
    if text.is_empty() || query.is_empty() {
        return false;
    }
    let q_bytes = query.as_bytes();
    let allow_prefix = q_bytes.len() >= 3;
    if text.is_ascii() && query.is_ascii() {
        let bytes = text.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            while i < bytes.len() && !bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            let seg_start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let seg = &bytes[seg_start..i];
            let mut start = 0;
            for j in 1..seg.len() {
                let prev = seg[j - 1];
                let curr = seg[j];
                let next_is_lower = seg.get(j + 1).is_some_and(u8::is_ascii_lowercase);
                let boundary = (curr.is_ascii_uppercase()
                    && (prev.is_ascii_lowercase() || prev.is_ascii_digit()))
                    || (curr.is_ascii_uppercase() && prev.is_ascii_uppercase() && next_is_lower)
                    || (curr.is_ascii_digit() && !prev.is_ascii_digit())
                    || (!curr.is_ascii_digit() && prev.is_ascii_digit());
                if boundary {
                    if ascii_token_matches(&seg[start..j], q_bytes, allow_prefix) {
                        return true;
                    }
                    start = j;
                }
            }
            if ascii_token_matches(&seg[start..], q_bytes, allow_prefix) {
                return true;
            }
        }
        return false;
    }
    split_identifier(text)
        .iter()
        .any(|t| t == query || (allow_prefix && t.starts_with(query)))
}

#[inline]
fn ascii_token_matches(token: &[u8], query: &[u8], allow_prefix: bool) -> bool {
    if token.len() == query.len() {
        token.eq_ignore_ascii_case(query)
    } else {
        allow_prefix
            && token.len() > query.len()
            && token[..query.len()].eq_ignore_ascii_case(query)
    }
}

/// Validate a repository-relative path (no leading slash, traversal, backslashes, or controls).
pub fn is_valid_repo_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 512
        || path.starts_with('/')
        || path.contains(['\\', ':'])
        || path.chars().any(char::is_control)
    {
        return false;
    }
    path.split('/').all(|seg| {
        !seg.is_empty() && seg != "." && seg != ".." && !seg.eq_ignore_ascii_case(".git")
    })
}

/// Extract a repository-relative path from a GitHub blob URL, angle-bracketed IRI, or path literal.
pub fn extract_repo_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '<' || c == '>');
    let candidate = if let Some(rest) = trimmed.strip_prefix("https://github.com/") {
        let mut parts = rest.splitn(4, '/');
        let _owner = parts.next()?;
        let _repo = parts.next()?;
        if parts.next()? != "blob" {
            return None;
        }
        let after_blob = parts.next()?;
        let (_revision, path_and_frag) = after_blob.split_once('/')?;
        path_and_frag
            .split(['#', '?'])
            .next()
            .filter(|s| !s.is_empty())?
    } else if trimmed.contains("://") || trimmed.starts_with("urn:") {
        return None;
    } else {
        trimmed.split(['#', '?']).next().filter(|s| !s.is_empty())?
    };
    let normalized = candidate.strip_prefix("./").unwrap_or(candidate);
    if !is_valid_repo_path(normalized) {
        return None;
    }
    // Reject bare words that do not look like paths or filenames with extensions.
    if !normalized.contains('/') && !normalized.contains('.') {
        return None;
    }
    Some(normalized.to_owned())
}

/// Extract the local name portion of an IRI (after `#`, `:`, or `/`).
pub fn iri_local_name(iri: &str) -> &str {
    iri.trim_matches(|c| c == '<' || c == '>')
        .rsplit(['#', '/', ':'])
        .next()
        .unwrap_or(iri)
}

/// Return true if a query token is a common stopword skipped in soft-AND fallback.
pub fn is_stopword(token: &str) -> bool {
    matches!(
        token,
        "a" | "an"
            | "and"
            | "are"
            | "as"
            | "at"
            | "be"
            | "by"
            | "for"
            | "from"
            | "in"
            | "is"
            | "it"
            | "of"
            | "on"
            | "or"
            | "that"
            | "the"
            | "this"
            | "to"
            | "with"
    )
}
