//! Token-efficient compact text and JSON formatting shared by CLI and WASM UI.

use std::fmt::Write as _;

use crate::rank::SearchResponse;

const MAX_LINE_BYTES: usize = 240;

#[derive(Debug, Clone, Copy, Default)]
pub struct FormatOptions {
    pub json: bool,
    pub excerpt: bool,
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_owned();
    }
    let end = s.floor_char_boundary(max_bytes.saturating_sub(1));
    format!("{}…", s[..end].trim_end())
}

/// Render a search response as compact one-line-per-hit text (~20-35 tokens per hit).
pub fn render_text(response: &SearchResponse, options: FormatOptions) -> String {
    if options.json {
        return render_json(response);
    }
    if response.results.is_empty() {
        return match &response.reason {
            Some(reason) => format!("No matches ({reason}).\n"),
            None => "No matches.\n".to_owned(),
        };
    }
    let mut out = String::new();
    for hit in &response.results {
        let mut line = format!(
            "{}:{} [{}:{}] {}",
            hit.path,
            hit.line,
            hit.language.as_str(),
            hit.kind.as_str(),
            hit.signature
        );
        if !hit.capabilities.is_empty() && line.len() + 24 < MAX_LINE_BYTES {
            let _ = write!(line, "  @{}", hit.capabilities[0]);
        } else if !hit.files.is_empty() && line.len() + 24 < MAX_LINE_BYTES {
            let _ = write!(line, "  -> {}", hit.files[0]);
        } else if !hit.doc.is_empty() && line.len() + 24 < MAX_LINE_BYTES {
            let _ = write!(line, "  # {}", hit.doc);
        }
        line = truncate_utf8(&line, MAX_LINE_BYTES);
        out.push_str(&line);
        out.push('\n');
        if options.excerpt
            && let Some(excerpt) = &hit.excerpt
        {
            for ex_line in excerpt.lines().take(8) {
                out.push_str("  ");
                out.push_str(ex_line);
                out.push('\n');
            }
        }
    }
    out
}

/// Render a search response as compact JSON.
pub fn render_json(response: &SearchResponse) -> String {
    serde_json::to_string(response).unwrap_or_else(|_| "{}".into())
}
