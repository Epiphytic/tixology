//! Pure-Rust extractors for Rust, Python, JS/TS, Shell, SQL, Markdown, and Turtle ontology files.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::tokenize::{extract_repo_path, iri_local_name, tokenize_text};

const MAX_SIG_CHARS: usize = 140;
const MAX_DOC_CHARS: usize = 160;
const MAX_CAPS_PER_RECORD: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    Rust,
    Python,
    JavaScript,
    Shell,
    Sql,
    Markdown,
    Ontology,
}

impl Language {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Python => "python",
            Self::JavaScript => "javascript",
            Self::Shell => "shell",
            Self::Sql => "sql",
            Self::Markdown => "markdown",
            Self::Ontology => "ontology",
        }
    }

    pub fn from_path(path: &str) -> Option<Self> {
        let (_, ext) = path.rsplit_once('.')?;
        match ext.to_ascii_lowercase().as_str() {
            "rs" => Some(Self::Rust),
            "py" => Some(Self::Python),
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => Some(Self::JavaScript),
            "sh" | "bash" | "zsh" => Some(Self::Shell),
            "sql" => Some(Self::Sql),
            "md" => Some(Self::Markdown),
            "ttl" => Some(Self::Ontology),
            _ => None,
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "rust" | "rs" => Some(Self::Rust),
            "python" | "py" => Some(Self::Python),
            "javascript" | "typescript" | "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => {
                Some(Self::JavaScript)
            }
            "shell" | "sh" | "bash" | "zsh" => Some(Self::Shell),
            "sql" => Some(Self::Sql),
            "markdown" | "md" => Some(Self::Markdown),
            "ontology" | "ttl" | "turtle" | "rdf" => Some(Self::Ontology),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Function,
    Method,
    Struct,
    Enum,
    Trait,
    TypeAlias,
    Const,
    Static,
    Macro,
    Module,
    Class,
    Heading,
    Capability,
    Decision,
    PullRequest,
    Change,
    File,
}

impl RecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Function => "fn",
            Self::Method => "method",
            Self::Struct => "struct",
            Self::Enum => "enum",
            Self::Trait => "trait",
            Self::TypeAlias => "type",
            Self::Const => "const",
            Self::Static => "static",
            Self::Macro => "macro",
            Self::Module => "mod",
            Self::Class => "class",
            Self::Heading => "heading",
            Self::Capability => "capability",
            Self::Decision => "decision",
            Self::PullRequest => "pr",
            Self::Change => "change",
            Self::File => "file",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchRecord {
    pub path: String,
    pub language: Language,
    pub kind: RecordKind,
    pub name: String,
    pub qualified_name: String,
    pub line: usize,
    pub end_line: usize,
    pub signature: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub doc: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

fn clip(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match collapsed.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}…", collapsed[..idx].trim_end()),
        None => collapsed,
    }
}

fn first_sentence(text: &str, max_chars: usize) -> String {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let cutoff = collapsed
        .find(". ")
        .map(|pos| pos + 1)
        .unwrap_or(collapsed.len());
    clip(&collapsed[..cutoff], max_chars)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Extract searchable records (including a `File` record) from a repository file.
pub fn extract_file(path: &str, content: &str) -> Vec<SearchRecord> {
    let Some(language) = Language::from_path(path) else {
        return Vec::new();
    };
    let mut records = match language {
        Language::Rust => extract_rust(path, content),
        Language::Python => extract_python(path, content),
        Language::JavaScript => extract_javascript(path, content),
        Language::Shell => extract_shell(path, content),
        Language::Sql => extract_sql(path, content),
        Language::Markdown => extract_markdown(path, content),
        Language::Ontology => extract_ontology(path, content),
    };
    // Add a compact file record so filename/path queries always return a clean anchor.
    let doc = first_line_file_doc(language, content);
    let end_line = content.lines().count().max(1);
    records.push(SearchRecord {
        path: path.to_owned(),
        language,
        kind: RecordKind::File,
        name: basename(path).to_owned(),
        qualified_name: path.to_owned(),
        line: 1,
        end_line,
        signature: path.to_owned(),
        doc,
        capabilities: Vec::new(),
        files: Vec::new(),
    });
    records
}

fn first_line_file_doc(language: Language, content: &str) -> String {
    match language {
        Language::Rust => {
            for line in content.lines().take(12) {
                let t = line.trim();
                if let Some(doc) = t.strip_prefix("//!").or_else(|| t.strip_prefix("///")) {
                    let s = doc.trim();
                    if !s.is_empty() {
                        return first_sentence(s, MAX_DOC_CHARS);
                    }
                } else if !t.is_empty() && !t.starts_with("//") {
                    break;
                }
            }
        }
        Language::Python => {
            for line in content.lines().take(12) {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(rest) = t.strip_prefix("\"\"\"").or_else(|| t.strip_prefix("'''")) {
                    let clean = rest
                        .trim_end_matches("\"\"\"")
                        .trim_end_matches("'''")
                        .trim();
                    if !clean.is_empty() {
                        return first_sentence(clean, MAX_DOC_CHARS);
                    }
                }
                break;
            }
        }
        Language::JavaScript => {
            for line in content.lines().take(12) {
                let t = line.trim();
                if let Some(doc) = t
                    .strip_prefix("//")
                    .or_else(|| t.strip_prefix("/**"))
                    .or_else(|| t.strip_prefix("/*"))
                {
                    let clean = doc.trim_end_matches("*/").trim_start_matches('*').trim();
                    if !clean.is_empty() {
                        return first_sentence(clean, MAX_DOC_CHARS);
                    }
                } else if !t.is_empty() {
                    break;
                }
            }
        }
        Language::Shell => {
            for line in content.lines().take(12) {
                let t = line.trim();
                if t.starts_with("#!") {
                    continue;
                }
                if let Some(doc) = t.strip_prefix('#') {
                    let s = doc.trim();
                    if !s.is_empty() {
                        return first_sentence(s, MAX_DOC_CHARS);
                    }
                } else if !t.is_empty() {
                    break;
                }
            }
        }
        Language::Sql => {
            for line in content.lines().take(12) {
                let t = line.trim();
                if let Some(doc) = t.strip_prefix("--") {
                    let s = doc.trim();
                    if !s.is_empty() {
                        return first_sentence(s, MAX_DOC_CHARS);
                    }
                } else if !t.is_empty() {
                    break;
                }
            }
        }
        Language::Markdown => {
            for line in content.lines().take(10) {
                let t = line.trim();
                if let Some(h) = t.strip_prefix('#') {
                    let clean = h.trim_start_matches('#').trim();
                    if !clean.is_empty() {
                        return clip(clean, MAX_DOC_CHARS);
                    }
                }
            }
        }
        Language::Ontology => {}
    }
    String::new()
}

/// Extract Rust symbols (`fn`, `struct`, `enum`, `trait`, `type`, `const`, `mod`, `impl` methods).
pub fn extract_rust(path: &str, content: &str) -> Vec<SearchRecord> {
    let lines: Vec<&str> = content.lines().collect();
    let mut records = Vec::new();
    let mut brace_depth: usize = 0;
    let mut impl_stack: Vec<(usize, String)> = Vec::new();
    let mut pending_doc: Vec<String> = Vec::new();
    let mut in_block_comment = false;

    let mut i = 0;
    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim();

        if in_block_comment {
            if let Some(pos) = trimmed.find("*/") {
                in_block_comment = false;
                let rest = trimmed[pos + 2..].trim();
                let delta = brace_delta(rest);
                update_braces(&mut brace_depth, &mut impl_stack, delta);
            }
            i += 1;
            continue;
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            i += 1;
            continue;
        }
        if let Some(doc) = trimmed.strip_prefix("///") {
            let text = doc.trim();
            if !text.is_empty() {
                pending_doc.push(text.to_owned());
            }
            i += 1;
            continue;
        }
        if trimmed.starts_with("//") || trimmed.starts_with("#[") || trimmed.starts_with("#![") {
            if trimmed.starts_with("//") {
                // Plain comment breaks doc attachment if blank, otherwise keep attrs.
            }
            i += 1;
            continue;
        }
        if trimmed.is_empty() {
            pending_doc.clear();
            i += 1;
            continue;
        }

        if is_rust_impl_start(trimmed) {
            let mut header_parts = vec![trimmed];
            let mut end_idx = i;
            let mut terminated = trimmed.contains('{') || trimmed.contains(';');
            if !terminated {
                for (offset, next_line) in lines[i + 1..].iter().take(7).enumerate() {
                    let nt = next_line.trim();
                    if nt.starts_with("//") || nt.is_empty() {
                        continue;
                    }
                    header_parts.push(nt);
                    end_idx = i + 1 + offset;
                    if nt.contains('{') || nt.contains(';') {
                        terminated = true;
                        break;
                    }
                }
            }
            if terminated {
                let header = header_parts.join(" ");
                if let Some(impl_target) = parse_rust_impl_target(&header) {
                    let mut delta = 0isize;
                    let mut saw_open = false;
                    for line in &lines[i..=end_idx] {
                        let d = brace_delta(line);
                        if line.contains('{') && d > 0 && !saw_open {
                            saw_open = true;
                            let open_depth = brace_depth + 1;
                            impl_stack.push((open_depth, impl_target.clone()));
                        }
                        delta += d;
                    }
                    update_braces(&mut brace_depth, &mut impl_stack, delta);
                    pending_doc.clear();
                    i = end_idx + 1;
                    continue;
                }
            }
        }

        if let Some((kind, name, sig_end_idx, sig)) = parse_rust_item(&lines, i) {
            let current_impl = impl_stack.last().map(|(_, target)| target.as_str());
            let (effective_kind, qualified_name) = if kind == RecordKind::Function
                && let Some(target) = current_impl
            {
                (RecordKind::Method, format!("{target}::{name}"))
            } else {
                (kind, name.clone())
            };
            let doc = if pending_doc.is_empty() {
                String::new()
            } else {
                first_sentence(&pending_doc.join(" "), MAX_DOC_CHARS)
            };
            pending_doc.clear();
            let line_no = i + 1;
            let end_line = find_rust_end_line(&lines, i, sig_end_idx);
            records.push(SearchRecord {
                path: path.to_owned(),
                language: Language::Rust,
                kind: effective_kind,
                name,
                qualified_name,
                line: line_no,
                end_line,
                signature: clip(&sig, MAX_SIG_CHARS),
                doc,
                capabilities: Vec::new(),
                files: Vec::new(),
            });
            for line in &lines[i..=sig_end_idx] {
                let delta = brace_delta(line);
                update_braces(&mut brace_depth, &mut impl_stack, delta);
            }
            i = sig_end_idx + 1;
            continue;
        }

        pending_doc.clear();
        let delta = brace_delta(trimmed);
        update_braces(&mut brace_depth, &mut impl_stack, delta);
        i += 1;
    }
    records
}

fn update_braces(depth: &mut usize, impl_stack: &mut Vec<(usize, String)>, delta: isize) {
    if delta >= 0 {
        *depth = depth.saturating_add(delta as usize);
    } else {
        *depth = depth.saturating_sub((-delta) as usize);
        while impl_stack.last().is_some_and(|(d, _)| *depth < *d) {
            impl_stack.pop();
        }
    }
}

fn brace_delta(line: &str) -> isize {
    let mut delta: isize = 0;
    let mut in_str = false;
    let mut escape = false;
    let chars: Vec<char> = line.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        if in_str {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_str = false;
            }
        } else if ch == '/' && chars.get(i + 1) == Some(&'/') {
            break;
        } else if ch == '"' {
            in_str = true;
        } else if ch == '\'' && chars.get(i + 2) == Some(&'\'') {
            i += 2;
        } else if ch == '\'' && chars.get(i + 1) == Some(&'\\') && chars.get(i + 3) == Some(&'\'') {
            i += 3;
        } else if ch == '{' {
            delta += 1;
        } else if ch == '}' {
            delta -= 1;
        }
        i += 1;
    }
    delta
}

fn strip_rust_visibility(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("pub(") {
            if let Some(end) = rest.find(')') {
                s = &rest[end + 1..];
                continue;
            }
            return s;
        }
        if let Some(rest) = s.strip_prefix("pub ") {
            s = rest;
            continue;
        }
        break;
    }
    s
}

fn strip_rust_prefixes(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("pub(") {
            if let Some(end) = rest.find(')') {
                s = &rest[end + 1..];
                continue;
            }
            return s;
        }
        let mut matched = false;
        for kw in ["pub ", "async ", "unsafe ", "const ", "default "] {
            if let Some(rest) = s.strip_prefix(kw) {
                s = rest;
                matched = true;
                break;
            }
        }
        if !matched {
            if let Some(rest) = s.strip_prefix("extern \"")
                && let Some(end) = rest.find('"')
            {
                s = &rest[end + 1..];
                continue;
            }
            break;
        }
    }
    s
}

fn parse_ident_prefix(s: &str) -> Option<&str> {
    let end = s
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .unwrap_or(s.len());
    let ident = &s[..end];
    if ident.is_empty()
        || !ident
            .chars()
            .next()
            .is_some_and(|c| c.is_alphabetic() || c == '_')
    {
        return None;
    }
    Some(ident)
}

fn is_rust_impl_start(trimmed: &str) -> bool {
    let Some(rest) = trimmed
        .strip_prefix("unsafe ")
        .unwrap_or(trimmed)
        .strip_prefix("impl")
    else {
        return false;
    };
    rest.chars()
        .next()
        .is_some_and(|c| c.is_whitespace() || c == '<')
}

fn parse_rust_impl_target(trimmed: &str) -> Option<String> {
    let rest = trimmed
        .strip_prefix("unsafe ")
        .unwrap_or(trimmed)
        .strip_prefix("impl")?;
    let next = rest.chars().next()?;
    if !next.is_whitespace() && next != '<' {
        return None;
    }
    if !trimmed.contains('{') {
        return None;
    }
    let header = trimmed.split('{').next()?.trim();
    let target_part = if let Some((_, after_for)) = header.rsplit_once(" for ") {
        after_for.trim()
    } else {
        let mut after_impl = header
            .strip_prefix("unsafe ")
            .unwrap_or(header)
            .strip_prefix("impl")?
            .trim();
        if after_impl.starts_with('<') {
            after_impl = skip_angle_brackets(after_impl)?;
        }
        after_impl.trim()
    };
    let bare = target_part.split(['<', ' ', '{']).next()?.trim();
    let name = bare.rsplit("::").next()?.trim();
    parse_ident_prefix(name).map(str::to_owned)
}

fn skip_angle_brackets(s: &str) -> Option<&str> {
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '<' => depth += 1,
            '>' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some(&s[idx + 1..]);
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_rust_item(lines: &[&str], start: usize) -> Option<(RecordKind, String, usize, String)> {
    let trimmed = lines[start].trim();
    let stripped = strip_rust_prefixes(trimmed);
    let (kind, rest) = if let Some(r) = stripped.strip_prefix("fn ") {
        (RecordKind::Function, r)
    } else if let Some(r) = stripped.strip_prefix("struct ") {
        (RecordKind::Struct, r)
    } else if let Some(r) = stripped.strip_prefix("enum ") {
        (RecordKind::Enum, r)
    } else if let Some(r) = stripped.strip_prefix("trait ") {
        (RecordKind::Trait, r)
    } else if let Some(r) = stripped.strip_prefix("type ") {
        (RecordKind::TypeAlias, r)
    } else if let Some(r) = stripped.strip_prefix("mod ") {
        (RecordKind::Module, r)
    } else if let Some(r) = stripped.strip_prefix("macro_rules!") {
        (RecordKind::Macro, r)
    } else if let Some(r) = stripped.strip_prefix("static ") {
        let after = r.strip_prefix("mut ").unwrap_or(r);
        (RecordKind::Static, after)
    } else if let Some(after) = strip_rust_visibility(trimmed)
        .trim_start()
        .strip_prefix("const ")
    {
        if let Some(after_fn) = after.strip_prefix("fn ") {
            (RecordKind::Function, after_fn)
        } else {
            (RecordKind::Const, after)
        }
    } else {
        return None;
    };
    let name = parse_ident_prefix(rest.trim_start())?;
    let mut sig_parts = Vec::new();
    let mut end_idx = start;
    for (offset, line) in lines[start..].iter().take(6).enumerate() {
        let t = line.trim();
        end_idx = start + offset;
        let cut = t
            .split(" where ")
            .next()
            .unwrap_or(t)
            .split('{')
            .next()
            .unwrap_or(t)
            .trim_end_matches(';');
        sig_parts.push(cut.trim());
        if t.contains('{')
            || t.contains(';')
            || matches!(kind, RecordKind::Const | RecordKind::Static)
        {
            break;
        }
    }
    let sig = sig_parts.join(" ");
    Some((kind, name.to_owned(), end_idx, sig))
}

fn find_rust_end_line(lines: &[&str], start: usize, sig_end: usize) -> usize {
    let mut depth: isize = 0;
    let mut saw_open = false;
    for (idx, line) in lines[start..].iter().enumerate() {
        let d = brace_delta(line);
        if line.contains('{') && d > 0 {
            saw_open = true;
        }
        depth += d;
        if saw_open && depth <= 0 {
            return start + idx + 1;
        }
        if !saw_open && start + idx >= sig_end && line.contains(';') {
            return start + idx + 1;
        }
    }
    sig_end + 1
}

/// Extract Python classes, functions, and methods with signatures and docstrings.
pub fn extract_python(path: &str, content: &str) -> Vec<SearchRecord> {
    let lines: Vec<&str> = content.lines().collect();
    let mut records = Vec::new();
    let mut scope_stack: Vec<(usize, String)> = Vec::new();

    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('@') {
            i += 1;
            continue;
        }
        let indent = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        while scope_stack.last().is_some_and(|(d, _)| indent <= *d) {
            scope_stack.pop();
        }
        let (kind, rest) = if let Some(r) = trimmed.strip_prefix("class ") {
            (RecordKind::Class, r)
        } else if let Some(r) = trimmed.strip_prefix("async def ") {
            (RecordKind::Function, r)
        } else if let Some(r) = trimmed.strip_prefix("def ") {
            (RecordKind::Function, r)
        } else {
            i += 1;
            continue;
        };
        let Some(name) = parse_ident_prefix(rest.trim_start()) else {
            i += 1;
            continue;
        };
        let mut sig_parts = Vec::new();
        let mut sig_end = i;
        for (offset, sl) in lines[i..].iter().take(6).enumerate() {
            let st = sl.trim();
            sig_end = i + offset;
            sig_parts.push(st);
            if st.ends_with(':') || st.contains("):") {
                break;
            }
        }
        let sig = clip(
            sig_parts.join(" ").trim_end_matches(':').trim_end(),
            MAX_SIG_CHARS,
        );
        let parent_class = scope_stack.last().map(|(_, cls)| cls.as_str());
        let (effective_kind, qualified_name) = if kind == RecordKind::Function
            && let Some(cls) = parent_class
        {
            (RecordKind::Method, format!("{cls}.{name}"))
        } else {
            (kind, name.to_owned())
        };
        let doc = extract_python_docstring(&lines, sig_end + 1);
        let end_line = find_python_end_line(&lines, sig_end + 1, indent);
        records.push(SearchRecord {
            path: path.to_owned(),
            language: Language::Python,
            kind: effective_kind,
            name: name.to_owned(),
            qualified_name,
            line: i + 1,
            end_line,
            signature: sig,
            doc,
            capabilities: Vec::new(),
            files: Vec::new(),
        });
        if kind == RecordKind::Class {
            scope_stack.push((indent, name.to_owned()));
        }
        i = sig_end + 1;
    }
    records
}

fn extract_python_docstring(lines: &[&str], start: usize) -> String {
    let Some(line) = lines.get(start) else {
        return String::new();
    };
    let trimmed = line.trim();
    for quote in ["\"\"\"", "'''"] {
        if let Some(after) = trimmed.strip_prefix(quote) {
            let body = if let Some(end) = after.find(quote) {
                &after[..end]
            } else {
                after
            };
            return first_sentence(body, MAX_DOC_CHARS);
        }
    }
    String::new()
}

fn find_python_end_line(lines: &[&str], body_start: usize, base_indent: usize) -> usize {
    let mut last_nonempty = body_start.max(1);
    for (offset, line) in lines.iter().enumerate().skip(body_start) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if indent <= base_indent {
            break;
        }
        last_nonempty = offset + 1;
    }
    last_nonempty
}

fn extract_javascript_or_ts_decl(trimmed: &str) -> Option<(RecordKind, &str, bool)> {
    let mut s = trimmed;
    let is_exported = if let Some(rest) = s.strip_prefix("export ") {
        s = rest.trim_start();
        true
    } else {
        false
    };
    if let Some(rest) = s.strip_prefix("default ") {
        s = rest.trim_start();
    }
    if let Some(rest) = s.strip_prefix("declare ") {
        s = rest.trim_start();
    }
    if let Some(rest) = s.strip_prefix("async ") {
        if let Some(after_fn) = rest.trim_start().strip_prefix("function") {
            let after_star = after_fn
                .trim_start()
                .strip_prefix('*')
                .unwrap_or(after_fn)
                .trim_start();
            if after_fn.starts_with(|c: char| c.is_whitespace() || c == '*')
                && let Some(name) = parse_ident_prefix(after_star)
            {
                return Some((RecordKind::Function, name, false));
            }
        }
        return None;
    }
    if let Some(after_fn) = s.strip_prefix("function")
        && after_fn.starts_with(|c: char| c.is_whitespace() || c == '*')
    {
        let after_star = after_fn
            .trim_start()
            .strip_prefix('*')
            .unwrap_or(after_fn)
            .trim_start();
        if let Some(name) = parse_ident_prefix(after_star) {
            return Some((RecordKind::Function, name, false));
        }
        return None;
    }
    if let Some(rest) = s.strip_prefix("abstract ") {
        s = rest.trim_start();
    }
    if let Some(rest) = s.strip_prefix("class ") {
        return parse_ident_prefix(rest.trim_start()).map(|name| (RecordKind::Class, name, true));
    }
    if let Some(rest) = s.strip_prefix("interface ") {
        return parse_ident_prefix(rest.trim_start()).map(|name| (RecordKind::Trait, name, false));
    }
    if let Some(rest) = s.strip_prefix("type ") {
        return parse_ident_prefix(rest.trim_start())
            .map(|name| (RecordKind::TypeAlias, name, false));
    }
    if let Some(rest) = s.strip_prefix("enum ") {
        return parse_ident_prefix(rest.trim_start()).map(|name| (RecordKind::Enum, name, false));
    }
    if let Some(rest) = s
        .strip_prefix("const ")
        .or_else(|| s.strip_prefix("let "))
        .or_else(|| s.strip_prefix("var "))
    {
        let rest = rest.trim_start();
        let name = parse_ident_prefix(rest)?;
        let after_name = &rest[name.len()..];
        let (_, rhs) = after_name.split_once('=')?;
        let rhs = rhs.trim_start();
        let rhs_no_async = rhs
            .strip_prefix("async ")
            .map(str::trim_start)
            .unwrap_or(rhs);
        let is_fn_expr = rhs_no_async.starts_with("function")
            && rhs_no_async
                .strip_prefix("function")
                .is_some_and(|r| r.is_empty() || r.starts_with(['(', ' ', '*']));
        let is_arrow = if let Some((params, _)) = rhs_no_async.split_once("=>") {
            let p = params.trim();
            (p.starts_with('(') && p.ends_with(')'))
                || parse_ident_prefix(p).is_some_and(|id| id == p)
        } else {
            rhs_no_async.starts_with('(') && rhs_no_async.ends_with(',')
        };
        if is_fn_expr || is_arrow {
            return Some((RecordKind::Function, name, false));
        }
        if is_exported && s.starts_with("const ") {
            return Some((RecordKind::Const, name, false));
        }
    }
    None
}

fn parse_js_class_method(trimmed: &str) -> Option<&str> {
    let mut s = trimmed;
    loop {
        let mut matched = false;
        for kw in [
            "public ",
            "private ",
            "protected ",
            "static ",
            "readonly ",
            "async ",
            "override ",
            "abstract ",
            "get ",
            "set ",
        ] {
            if let Some(rest) = s.strip_prefix(kw) {
                s = rest.trim_start();
                matched = true;
                break;
            }
        }
        if !matched {
            break;
        }
    }
    s = s.strip_prefix('*').unwrap_or(s).trim_start();
    let name = parse_ident_prefix(s)?;
    if matches!(
        name,
        "if" | "for"
            | "while"
            | "switch"
            | "catch"
            | "return"
            | "super"
            | "new"
            | "typeof"
            | "await"
            | "throw"
            | "delete"
            | "void"
            | "yield"
            | "function"
            | "class"
            | "export"
            | "import"
            | "const"
            | "let"
            | "var"
    ) {
        return None;
    }
    let after = s[name.len()..].trim_start();
    if after.starts_with('(') || after.starts_with('<') {
        Some(name)
    } else {
        None
    }
}

/// Extract JavaScript/TypeScript functions, arrow functions, classes, methods, interfaces, types, and enums.
pub fn extract_javascript(path: &str, content: &str) -> Vec<SearchRecord> {
    let lines: Vec<&str> = content.lines().collect();
    let mut records = Vec::new();
    let mut brace_depth: usize = 0;
    let mut class_stack: Vec<(usize, String)> = Vec::new();
    let mut pending_doc: Vec<String> = Vec::new();
    let mut in_block_comment = false;

    for (idx, raw) in lines.iter().enumerate() {
        let trimmed = raw.trim();
        if in_block_comment {
            if let Some(pos) = trimmed.find("*/") {
                in_block_comment = false;
                let rest = trimmed[pos + 2..].trim();
                let delta = brace_delta(rest);
                update_braces(&mut brace_depth, &mut class_stack, delta);
            }
            continue;
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            continue;
        }
        if let Some(doc) = trimmed.strip_prefix("//") {
            let text = doc.trim();
            if !text.is_empty() {
                pending_doc.push(text.to_owned());
            }
            continue;
        }
        if trimmed.is_empty() {
            pending_doc.clear();
            continue;
        }

        let current_class = class_stack
            .last()
            .filter(|(depth, _)| *depth == brace_depth)
            .map(|(_, name)| name.clone());
        let delta = brace_delta(trimmed);

        if let Some((kind, name, is_class)) = extract_javascript_or_ts_decl(trimmed) {
            let doc = if pending_doc.is_empty() {
                String::new()
            } else {
                first_sentence(&pending_doc.join(" "), MAX_DOC_CHARS)
            };
            pending_doc.clear();
            let sig = clip(
                trimmed
                    .split('{')
                    .next()
                    .unwrap_or(trimmed)
                    .trim_end_matches(';'),
                MAX_SIG_CHARS,
            );
            records.push(SearchRecord {
                path: path.to_owned(),
                language: Language::JavaScript,
                kind,
                name: name.to_owned(),
                qualified_name: name.to_owned(),
                line: idx + 1,
                end_line: find_rust_end_line(&lines, idx, idx),
                signature: sig,
                doc,
                capabilities: Vec::new(),
                files: Vec::new(),
            });
            if is_class && delta > 0 {
                class_stack.push((brace_depth + 1, name.to_owned()));
            }
            update_braces(&mut brace_depth, &mut class_stack, delta);
            continue;
        }

        if let Some(cls) = current_class
            && let Some(method_name) = parse_js_class_method(trimmed)
        {
            let doc = if pending_doc.is_empty() {
                String::new()
            } else {
                first_sentence(&pending_doc.join(" "), MAX_DOC_CHARS)
            };
            pending_doc.clear();
            let sig = clip(
                trimmed
                    .split('{')
                    .next()
                    .unwrap_or(trimmed)
                    .trim_end_matches(';'),
                MAX_SIG_CHARS,
            );
            records.push(SearchRecord {
                path: path.to_owned(),
                language: Language::JavaScript,
                kind: RecordKind::Method,
                name: method_name.to_owned(),
                qualified_name: format!("{cls}.{method_name}"),
                line: idx + 1,
                end_line: find_rust_end_line(&lines, idx, idx),
                signature: sig,
                doc,
                capabilities: Vec::new(),
                files: Vec::new(),
            });
            update_braces(&mut brace_depth, &mut class_stack, delta);
            continue;
        }

        pending_doc.clear();
        update_braces(&mut brace_depth, &mut class_stack, delta);
    }
    records
}

fn parse_shell_function_name(trimmed: &str) -> Option<&str> {
    if let Some(rest) = trimmed.strip_prefix("function ") {
        let rest = rest.trim_start();
        let end = rest
            .find(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
            .unwrap_or(rest.len());
        let name = &rest[..end];
        if !name.is_empty()
            && name
                .chars()
                .next()
                .is_some_and(|c| c.is_alphabetic() || c == '_')
        {
            return Some(name);
        }
        return None;
    }
    let end = trimmed
        .find(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
        .unwrap_or(trimmed.len());
    if end == 0 {
        return None;
    }
    let name = &trimmed[..end];
    if !name
        .chars()
        .next()
        .is_some_and(|c| c.is_alphabetic() || c == '_')
    {
        return None;
    }
    let rest = trimmed[end..].trim_start();
    let after_parens = rest.strip_prefix("()")?;
    let tail = after_parens.trim_start();
    if tail.is_empty() || tail.starts_with('{') || tail.starts_with('(') {
        Some(name)
    } else {
        None
    }
}

/// Extract shell function definitions (`name() {` and `function name`).
pub fn extract_shell(path: &str, content: &str) -> Vec<SearchRecord> {
    let mut records = Vec::new();
    let mut pending_doc: Vec<String> = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            pending_doc.clear();
            continue;
        }
        if trimmed.starts_with("#!") {
            continue;
        }
        if let Some(doc) = trimmed.strip_prefix('#') {
            let text = doc.trim();
            if !text.is_empty() {
                pending_doc.push(text.to_owned());
            }
            continue;
        }
        if let Some(name) = parse_shell_function_name(trimmed) {
            let doc = if pending_doc.is_empty() {
                String::new()
            } else {
                first_sentence(&pending_doc.join(" "), MAX_DOC_CHARS)
            };
            records.push(SearchRecord {
                path: path.to_owned(),
                language: Language::Shell,
                kind: RecordKind::Function,
                name: name.to_owned(),
                qualified_name: name.to_owned(),
                line: idx + 1,
                end_line: idx + 1,
                signature: clip(trimmed.trim_end_matches('{').trim_end(), MAX_SIG_CHARS),
                doc,
                capabilities: Vec::new(),
                files: Vec::new(),
            });
        }
        pending_doc.clear();
    }
    records
}

fn unquote_sql_ident(raw: &str) -> &str {
    let trimmed = raw.trim().trim_end_matches(['(', ';', ',']);
    trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| trimmed.strip_prefix('`').and_then(|s| s.strip_suffix('`')))
        .or_else(|| trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')))
        .unwrap_or(trimmed)
}

fn parse_sql_create(trimmed: &str) -> Option<(RecordKind, String)> {
    let mut tokens = trimmed.split_whitespace().peekable();
    if !tokens.next()?.eq_ignore_ascii_case("CREATE") {
        return None;
    }
    // Optional modifiers before the object keyword.
    let mut object_kind = None;
    for tok in tokens.by_ref() {
        if tok.eq_ignore_ascii_case("OR")
            || tok.eq_ignore_ascii_case("REPLACE")
            || tok.eq_ignore_ascii_case("TEMP")
            || tok.eq_ignore_ascii_case("TEMPORARY")
            || tok.eq_ignore_ascii_case("VIRTUAL")
            || tok.eq_ignore_ascii_case("UNIQUE")
        {
            continue;
        }
        object_kind = if tok.eq_ignore_ascii_case("TABLE") {
            Some(RecordKind::Struct)
        } else if tok.eq_ignore_ascii_case("INDEX") {
            Some(RecordKind::Const)
        } else if tok.eq_ignore_ascii_case("VIEW") {
            Some(RecordKind::TypeAlias)
        } else if tok.eq_ignore_ascii_case("TRIGGER") {
            Some(RecordKind::Function)
        } else {
            None
        };
        break;
    }
    let kind = object_kind?;
    let mut name_tok = tokens.next()?;
    if name_tok.eq_ignore_ascii_case("IF") {
        if !tokens.next()?.eq_ignore_ascii_case("NOT")
            || !tokens.next()?.eq_ignore_ascii_case("EXISTS")
        {
            return None;
        }
        name_tok = tokens.next()?;
    }
    let clean = name_tok.split('(').next().unwrap_or(name_tok);
    let clean = clean.trim_end_matches(';');
    if clean.is_empty() {
        return None;
    }
    let qualified = clean
        .split('.')
        .map(unquote_sql_ident)
        .collect::<Vec<_>>()
        .join(".");
    if qualified.is_empty() {
        return None;
    }
    Some((kind, qualified))
}

/// Extract SQL `CREATE TABLE/INDEX/VIEW/TRIGGER` declarations.
pub fn extract_sql(path: &str, content: &str) -> Vec<SearchRecord> {
    let mut records = Vec::new();
    let mut pending_doc: Vec<String> = Vec::new();
    let mut in_block_comment = false;

    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if in_block_comment {
            if trimmed.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if trimmed.starts_with("/*") && !trimmed.contains("*/") {
            in_block_comment = true;
            continue;
        }
        if trimmed.is_empty() {
            pending_doc.clear();
            continue;
        }
        if let Some(doc) = trimmed.strip_prefix("--") {
            let text = doc.trim();
            if !text.is_empty() {
                pending_doc.push(text.to_owned());
            }
            continue;
        }
        if let Some((kind, qualified)) = parse_sql_create(trimmed) {
            let local = qualified
                .rsplit('.')
                .next()
                .unwrap_or(&qualified)
                .to_owned();
            let doc = if pending_doc.is_empty() {
                String::new()
            } else {
                first_sentence(&pending_doc.join(" "), MAX_DOC_CHARS)
            };
            records.push(SearchRecord {
                path: path.to_owned(),
                language: Language::Sql,
                kind,
                name: local,
                qualified_name: qualified,
                line: idx + 1,
                end_line: idx + 1,
                signature: clip(trimmed.trim_end_matches(';'), MAX_SIG_CHARS),
                doc,
                capabilities: Vec::new(),
                files: Vec::new(),
            });
        }
        pending_doc.clear();
    }
    records
}

/// Extract Markdown headings with hierarchy and first-line prose summaries.
pub fn extract_markdown(path: &str, content: &str) -> Vec<SearchRecord> {
    let lines: Vec<&str> = content.lines().collect();
    let mut records = Vec::new();
    let mut headings: Vec<(usize, String)> = Vec::new();
    let mut in_fence = false;

    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || !trimmed.starts_with('#') {
            continue;
        }
        let level = trimmed.bytes().take_while(|b| *b == b'#').count();
        if level == 0 || level > 6 {
            continue;
        }
        let rest = &trimmed[level..];
        if !rest.starts_with(' ') && !rest.starts_with('\t') {
            continue;
        }
        let title = rest.trim().trim_end_matches('#').trim();
        if title.is_empty() {
            continue;
        }
        while headings.last().is_some_and(|(lvl, _)| *lvl >= level) {
            headings.pop();
        }
        headings.push((level, title.to_owned()));
        let qualified_name = headings
            .iter()
            .map(|(_, t)| t.as_str())
            .collect::<Vec<_>>()
            .join(" > ");
        let doc = lines
            .iter()
            .skip(idx + 1)
            .map(|l| l.trim())
            .find(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("```"))
            .map(|l| first_sentence(l, MAX_DOC_CHARS))
            .unwrap_or_default();
        records.push(SearchRecord {
            path: path.to_owned(),
            language: Language::Markdown,
            kind: RecordKind::Heading,
            name: title.to_owned(),
            qualified_name,
            line: idx + 1,
            end_line: idx + 1,
            signature: clip(trimmed, MAX_SIG_CHARS),
            doc,
            capabilities: Vec::new(),
            files: Vec::new(),
        });
    }
    records
}

#[derive(Default)]
struct OntologyEntry {
    line: usize,
    kind: Option<RecordKind>,
    label: Option<String>,
    comment: Option<String>,
    files: BTreeSet<String>,
}

/// Extract repository ontology capabilities, decisions, PRs, changes, and file links.
pub fn extract_ontology(path: &str, content: &str) -> Vec<SearchRecord> {
    let mut entries: BTreeMap<String, OntologyEntry> = BTreeMap::new();
    let mut current_subject: Option<String> = None;
    let mut current_pred: Option<String> = None;

    let lines: Vec<&str> = content.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("@prefix")
            || trimmed.starts_with("@base")
        {
            continue;
        }
        let mut cursor = trimmed;
        // Start of a new subject block when unindented or no active subject.
        if current_subject.is_none() || (!line.starts_with([' ', '\t']) && !cursor.starts_with(';'))
        {
            if let Some((subj, rest)) = take_turtle_term(cursor)
                && !subj.starts_with("_:")
            {
                current_subject = Some(subj.to_owned());
                current_pred = None;
                entries
                    .entry(subj.to_owned())
                    .or_insert_with(|| OntologyEntry {
                        line: idx + 1,
                        ..Default::default()
                    });
                cursor = rest.trim_start();
            } else {
                continue;
            }
        }
        let Some(subject) = current_subject.clone() else {
            continue;
        };
        while !cursor.is_empty() {
            if cursor.starts_with('#') {
                break;
            }
            if cursor == "." {
                current_subject = None;
                current_pred = None;
                break;
            }
            if let Some(rest) = cursor.strip_prefix(';') {
                current_pred = None;
                cursor = rest.trim_start();
                continue;
            }
            if let Some(rest) = cursor.strip_prefix(',') {
                cursor = rest.trim_start();
                continue;
            }
            if current_pred.is_none() {
                if let Some((pred, rest)) = take_turtle_term(cursor) {
                    current_pred = Some(pred.to_owned());
                    cursor = rest.trim_start();
                    continue;
                }
                break;
            }
            let pred = current_pred.as_deref().unwrap_or_default();
            let (obj, rest) = if let Some((lit, r)) = take_turtle_literal(cursor) {
                (lit, r)
            } else if let Some((term, r)) = take_turtle_term(cursor) {
                (term.to_owned(), r)
            } else {
                break;
            };
            let entry = entries
                .entry(subject.clone())
                .or_insert_with(|| OntologyEntry {
                    line: idx + 1,
                    ..Default::default()
                });
            record_ontology_triple(entry, pred, &obj);
            cursor = rest.trim_start();
        }
    }

    let mut records = Vec::new();
    for (subject, entry) in entries {
        let Some(kind) = entry.kind else {
            continue;
        };
        let local = iri_local_name(&subject);
        let label = entry.label.unwrap_or_else(|| tokenize_text(local));
        let signature = clip(&format!("{local} — {label}"), MAX_SIG_CHARS);
        let files: Vec<String> = entry.files.into_iter().collect();
        records.push(SearchRecord {
            path: path.to_owned(),
            language: Language::Ontology,
            kind,
            name: label,
            qualified_name: subject,
            line: entry.line,
            end_line: entry.line,
            signature,
            doc: entry.comment.unwrap_or_default(),
            capabilities: Vec::new(),
            files,
        });
    }
    records
}

fn record_ontology_triple(entry: &mut OntologyEntry, pred: &str, obj: &str) {
    let pred_local = iri_local_name(pred);
    match pred_local {
        "a" | "type" => {
            entry.kind = match iri_local_name(obj) {
                "Capability" => Some(RecordKind::Capability),
                "Decision" => Some(RecordKind::Decision),
                "PullRequest" => Some(RecordKind::PullRequest),
                "Change" | "Commit" => Some(RecordKind::Change),
                _ => entry.kind,
            };
        }
        "label" if entry.label.is_none() => {
            entry.label = Some(clip(obj, MAX_SIG_CHARS));
        }
        "comment" if entry.comment.is_none() => {
            entry.comment = Some(first_sentence(obj, MAX_DOC_CHARS));
        }
        "implementedBy" | "verifiedBy" | "evidence" | "file" | "physicalPath" => {
            if let Some(repo_path) = extract_repo_path(obj) {
                entry.files.insert(repo_path);
            }
        }
        _ => {}
    }
}

fn take_turtle_term(s: &str) -> Option<(&str, &str)> {
    let s = s.trim_start();
    if let Some(rest) = s.strip_prefix('<') {
        let end = rest.find('>')?;
        return Some((&s[..=end + 1], &rest[end + 1..]));
    }
    let end = s
        .find(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '.'))
        .unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let term = &s[..end];
    // Handle trailing dot attached to a prefixed name only when followed by whitespace/end.
    if term.contains(':') || term == "a" || term.starts_with("_:") {
        Some((term, &s[end..]))
    } else {
        None
    }
}

fn take_turtle_literal(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start();
    if let Some(after) = s.strip_prefix("\"\"\"") {
        let end = after.find("\"\"\"")?;
        return Some((unescape_turtle(&after[..end]), &after[end + 3..]));
    }
    let after = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = after.char_indices();
    let mut escaped = false;
    for (idx, ch) in &mut chars {
        if escaped {
            out.push(match ch {
                'n' => ' ',
                'r' => ' ',
                't' => ' ',
                other => other,
            });
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            let mut rest = &after[idx + 1..];
            if let Some(lang) = rest.strip_prefix('@') {
                let len = lang
                    .find(|c: char| c.is_whitespace() || matches!(c, ';' | ',' | '.'))
                    .unwrap_or(lang.len());
                rest = &lang[len..];
            } else if let Some(dt) = rest.strip_prefix("^^")
                && let Some((_, after_dt)) = take_turtle_term(dt)
            {
                rest = after_dt;
            }
            return Some((out, rest));
        } else {
            out.push(ch);
        }
    }
    None
}

fn unescape_turtle(s: &str) -> String {
    s.replace("\\\"", "\"")
        .replace("\\n", " ")
        .replace("\\t", " ")
        .replace("\\\\", "\\")
}

/// Attach ontology capability labels to code records whose files match `implementedBy`/`verifiedBy`.
pub fn attach_capability_links(records: &mut [SearchRecord]) {
    let mut file_to_caps: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for rec in records.iter() {
        if rec.language == Language::Ontology && rec.kind == RecordKind::Capability {
            let local = iri_local_name(&rec.qualified_name);
            let label = if !local.is_empty() { local } else { &rec.name };
            for file in &rec.files {
                file_to_caps
                    .entry(file.clone())
                    .or_default()
                    .insert(label.to_owned());
            }
        }
    }
    if file_to_caps.is_empty() {
        return;
    }
    for rec in records.iter_mut() {
        if rec.language != Language::Ontology
            && let Some(caps) = file_to_caps.get(&rec.path)
        {
            rec.capabilities = caps.iter().take(MAX_CAPS_PER_RECORD).cloned().collect();
        }
    }
}

/// Return true if a path belongs to test/fixture/history code rather than primary implementation.
pub fn is_test_or_history_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.starts_with("docs/ontology/history/")
        || lower.starts_with("qa/")
        || lower.contains("/tests/")
        || lower.contains("/fixtures/")
        || lower.ends_with("_tests.rs")
        || lower.ends_with("_test.rs")
        || basename(&lower).starts_with("test_")
}
