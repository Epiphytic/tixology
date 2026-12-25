//! Pure-Rust, WASM-compatible plugin `schema.json` validator and bounded
//! regex subset matcher. Rejects unsupported schema keywords and unsupported
//! pattern syntax at registration time so validation never fails open.

use std::cmp::Ordering;

use serde_json::{Map, Value};
use tixology_config_core::ConfigDiagnostic;

use crate::error::{PluginError, PluginErrorKind};

const METADATA_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "$comment",
    "default",
];

const SUPPORTED_KEYWORDS: &[&str] = &[
    "type",
    "properties",
    "required",
    "additionalProperties",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "pattern",
    "enum",
];

const MAX_PATTERN_LEN: usize = 512;
const MAX_MATCH_STEPS: usize = 100_000;

/// Validates a plugin configuration JSON Schema at registration time, rejecting
/// any unsupported keyword, invalid constraint type, or unsupported pattern syntax.
pub fn validate_plugin_schema(schema: &Value) -> Result<(), PluginError> {
    let Some(obj) = schema.as_object() else {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "invalid_plugin_schema",
            "plugin schema must be a JSON object",
        ));
    };
    if let Some(t) = obj.get("type")
        && t.as_str() != Some("object")
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "invalid_plugin_schema",
            "plugin schema root type must be 'object'",
        ));
    }
    validate_schema_node(obj, true)
}

fn validate_schema_node(obj: &Map<String, Value>, is_root: bool) -> Result<(), PluginError> {
    for key in obj.keys() {
        if METADATA_KEYWORDS.contains(&key.as_str()) {
            continue;
        }
        if !SUPPORTED_KEYWORDS.contains(&key.as_str()) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "unsupported_plugin_schema_keyword",
                "plugin schema contains an unsupported validation keyword",
            ));
        }
    }

    if is_root
        && obj.keys().any(|k| {
            matches!(
                k.as_str(),
                "minLength" | "maxLength" | "minimum" | "maximum" | "pattern" | "enum"
            )
        })
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "unsupported_plugin_schema_keyword",
            "root object plugin schema only supports type, properties, required, and additionalProperties",
        ));
    }

    if let Some(ty) = obj.get("type") {
        match ty.as_str() {
            Some("string" | "integer" | "number" | "boolean" | "array" | "object" | "null") => {}
            _ => {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidManifest,
                    "invalid_plugin_schema",
                    "plugin schema 'type' must be a supported JSON type name",
                ));
            }
        }
    }

    if let Some(req) = obj.get("required") {
        let Some(arr) = req.as_array() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                "plugin schema 'required' must be an array of strings",
            ));
        };
        if arr.iter().any(|v| v.as_str().is_none()) {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                "plugin schema 'required' entries must be strings",
            ));
        }
    }

    if let Some(ap) = obj.get("additionalProperties")
        && !ap.is_boolean()
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "unsupported_plugin_schema_keyword",
            "plugin schema 'additionalProperties' only supports boolean values",
        ));
    }

    for kw in ["minLength", "maxLength"] {
        if let Some(v) = obj.get(kw)
            && v.as_u64().is_none()
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                format!("plugin schema '{kw}' must be a non-negative integer"),
            ));
        }
    }

    for kw in ["minimum", "maximum"] {
        if let Some(v) = obj.get(kw)
            && !v.as_f64().is_some_and(f64::is_finite)
        {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                format!("plugin schema '{kw}' must be a finite number"),
            ));
        }
    }

    if let Some(pat) = obj.get("pattern") {
        let Some(pat_str) = pat.as_str() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                "plugin schema 'pattern' must be a string",
            ));
        };
        compile_pattern(pat_str).map_err(|msg| {
            PluginError::new(
                PluginErrorKind::InvalidManifest,
                "unsupported_plugin_schema_keyword",
                msg,
            )
        })?;
    }

    if let Some(en) = obj.get("enum")
        && en.as_array().is_none_or(|a| a.is_empty())
    {
        return Err(PluginError::new(
            PluginErrorKind::InvalidManifest,
            "invalid_plugin_schema",
            "plugin schema 'enum' must be a non-empty array",
        ));
    }

    if let Some(props) = obj.get("properties") {
        let Some(props_obj) = props.as_object() else {
            return Err(PluginError::new(
                PluginErrorKind::InvalidManifest,
                "invalid_plugin_schema",
                "plugin schema 'properties' must be an object",
            ));
        };
        for prop_val in props_obj.values() {
            let Some(prop_obj) = prop_val.as_object() else {
                return Err(PluginError::new(
                    PluginErrorKind::InvalidManifest,
                    "invalid_plugin_schema",
                    "plugin schema property definition must be an object",
                ));
            };
            validate_schema_node(prop_obj, false)?;
        }
    }

    Ok(())
}

/// Validates a JSON object against a previously validated plugin `schema.json`.
pub fn validate_object_against_schema(
    base_path: &str,
    obj: &Map<String, Value>,
    schema: &Value,
    out: &mut Vec<ConfigDiagnostic>,
) {
    let Some(schema_obj) = schema.as_object() else {
        return;
    };
    if let Some(required) = schema_obj.get("required").and_then(Value::as_array) {
        for req in required.iter().filter_map(Value::as_str) {
            if !obj.contains_key(req) {
                out.push(ConfigDiagnostic::error(
                    "missing_required_config_key",
                    format!("{base_path}.{req}"),
                    "config key is required by plugin schema.json",
                ));
            }
        }
    }
    let properties = schema_obj.get("properties").and_then(Value::as_object);
    let forbid_additional = schema_obj
        .get("additionalProperties")
        .and_then(Value::as_bool)
        == Some(false);
    if forbid_additional {
        for (idx, key) in obj.keys().enumerate() {
            let allowed = properties.is_some_and(|props| props.contains_key(key));
            if !allowed {
                out.push(ConfigDiagnostic::error(
                    "unknown_plugin_config_key",
                    format!("{base_path}.<redacted[{idx}]>"),
                    "unexpected config key rejected by plugin schema.json",
                ));
            }
        }
    }
    if let Some(props) = properties {
        for (key, value) in obj {
            let Some(prop_schema) = props.get(key).and_then(Value::as_object) else {
                continue;
            };
            let path = format!("{base_path}.{key}");
            validate_value_against_schema(&path, value, prop_schema, out);
        }
    }
}

fn validate_value_against_schema(
    path: &str,
    value: &Value,
    prop_schema: &Map<String, Value>,
    out: &mut Vec<ConfigDiagnostic>,
) {
    if let Some(expected_type) = prop_schema.get("type").and_then(Value::as_str)
        && !json_matches_type(value, expected_type)
    {
        out.push(ConfigDiagnostic::error(
            "invalid_plugin_config_type",
            path,
            format!("config value must have JSON type '{expected_type}'"),
        ));
        return;
    }

    if let Some(allowed) = prop_schema.get("enum").and_then(Value::as_array)
        && !allowed.contains(value)
    {
        out.push(ConfigDiagnostic::error(
            "invalid_plugin_config_value",
            path,
            "config value is not in allowed enum values",
        ));
    }

    if let Some(s) = value.as_str() {
        let len = s.chars().count() as u64;
        if let Some(min_len) = prop_schema.get("minLength").and_then(Value::as_u64)
            && len < min_len
        {
            out.push(ConfigDiagnostic::error(
                "invalid_plugin_config_value",
                path,
                format!("config string length must be at least {min_len}"),
            ));
        }
        if let Some(max_len) = prop_schema.get("maxLength").and_then(Value::as_u64)
            && len > max_len
        {
            out.push(ConfigDiagnostic::error(
                "invalid_plugin_config_value",
                path,
                format!("config string length must be at most {max_len}"),
            ));
        }
        if let Some(pat_str) = prop_schema.get("pattern").and_then(Value::as_str) {
            match compile_pattern(pat_str) {
                Ok(pat) => {
                    if !pat.is_match(s) {
                        out.push(ConfigDiagnostic::error(
                            "invalid_plugin_config_value",
                            path,
                            "config string does not match schema pattern",
                        ));
                    }
                }
                Err(_) => {
                    out.push(ConfigDiagnostic::error(
                        "unsupported_plugin_schema_keyword",
                        path,
                        "plugin schema pattern is not supported",
                    ));
                }
            }
        }
    }

    if value.is_number() {
        if let Some(min_val) = prop_schema.get("minimum")
            && compare_json_numbers(value, min_val) == Some(Ordering::Less)
        {
            out.push(ConfigDiagnostic::error(
                "invalid_plugin_config_value",
                path,
                "config number is below schema minimum",
            ));
        }
        if let Some(max_val) = prop_schema.get("maximum")
            && compare_json_numbers(value, max_val) == Some(Ordering::Greater)
        {
            out.push(ConfigDiagnostic::error(
                "invalid_plugin_config_value",
                path,
                "config number exceeds schema maximum",
            ));
        }
    }

    if let Some(obj) = value.as_object()
        && (prop_schema.contains_key("properties")
            || prop_schema.contains_key("required")
            || prop_schema.contains_key("additionalProperties"))
    {
        validate_object_against_schema(path, obj, &Value::Object(prop_schema.clone()), out);
    }
}

fn compare_json_numbers(lhs: &Value, rhs: &Value) -> Option<Ordering> {
    if let (Some(a), Some(b)) = (lhs.as_i64(), rhs.as_i64()) {
        return Some(a.cmp(&b));
    }
    if let (Some(a), Some(b)) = (lhs.as_u64(), rhs.as_u64()) {
        return Some(a.cmp(&b));
    }
    let a = lhs.as_f64()?;
    let b = rhs.as_f64()?;
    a.partial_cmp(&b)
}

fn json_matches_type(value: &Value, expected: &str) -> bool {
    match expected {
        "string" => value.is_string(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Minimal zero-dependency pure-Rust regex subset compiler & matcher
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum ClassItem {
    Single(char),
    Range(char, char),
    Digit,
    Word,
    Space,
    NotDigit,
    NotWord,
    NotSpace,
}

#[derive(Debug, Clone)]
enum Atom {
    Literal(char),
    Any,
    Digit,
    Word,
    Space,
    NotDigit,
    NotWord,
    NotSpace,
    Class {
        negated: bool,
        items: Vec<ClassItem>,
    },
    Group(Expr),
    AnchorStart,
    AnchorEnd,
}

#[derive(Debug, Clone)]
struct Piece {
    atom: Atom,
    min: usize,
    max: Option<usize>,
}

#[derive(Debug, Clone)]
struct Expr {
    branches: Vec<Vec<Piece>>,
}

struct CompiledPattern {
    expr: Expr,
}

impl CompiledPattern {
    fn is_match(&self, input: &str) -> bool {
        let chars: Vec<char> = input.chars().collect();
        let starts_anchored = self
            .expr
            .branches
            .iter()
            .all(|b| matches!(b.first().map(|p| &p.atom), Some(Atom::AnchorStart)));
        let start_positions = if starts_anchored {
            0..=0
        } else {
            0..=chars.len()
        };
        let mut steps = 0usize;
        for start in start_positions {
            if match_expr(&self.expr, &chars, start, &mut steps).is_some() {
                return true;
            }
            if steps >= MAX_MATCH_STEPS {
                return false;
            }
        }
        false
    }
}

fn is_literal_class_escape(c: char) -> bool {
    matches!(
        c,
        '.' | '/'
            | '\\'
            | '-'
            | '+'
            | '?'
            | '*'
            | '^'
            | '$'
            | '('
            | ')'
            | '['
            | ']'
            | '{'
            | '}'
            | '|'
    )
}

fn match_expr(expr: &Expr, chars: &[char], pos: usize, steps: &mut usize) -> Option<usize> {
    match_expr_all(expr, chars, pos, steps).into_iter().next()
}

fn match_expr_all(expr: &Expr, chars: &[char], pos: usize, steps: &mut usize) -> Vec<usize> {
    let mut ends = Vec::new();
    for branch in &expr.branches {
        for end in match_seq_all(branch, chars, pos, steps) {
            if !ends.contains(&end) {
                ends.push(end);
            }
        }
        if *steps >= MAX_MATCH_STEPS {
            break;
        }
    }
    ends
}

fn match_seq_all(pieces: &[Piece], chars: &[char], pos: usize, steps: &mut usize) -> Vec<usize> {
    *steps += 1;
    if *steps >= MAX_MATCH_STEPS {
        return Vec::new();
    }
    let Some((first, rest)) = pieces.split_first() else {
        return vec![pos];
    };

    if matches!(first.atom, Atom::AnchorStart) {
        return if pos == 0 {
            match_seq_all(rest, chars, pos, steps)
        } else {
            Vec::new()
        };
    }
    if matches!(first.atom, Atom::AnchorEnd) {
        return if pos == chars.len() {
            match_seq_all(rest, chars, pos, steps)
        } else {
            Vec::new()
        };
    }

    // Track reachable positions after exactly `k` repetitions of `first.atom`.
    let limit = first.max.unwrap_or(usize::MAX);
    let mut all_candidates = Vec::new();
    if first.min == 0 {
        all_candidates.push(pos);
    }
    let mut frontier = vec![pos];
    let mut count = 0usize;
    while count < limit && !frontier.is_empty() {
        let mut next_frontier = Vec::new();
        for &cur in &frontier {
            for next in match_atom_all(&first.atom, chars, cur, steps) {
                if next == cur && count + 1 > first.min {
                    continue;
                }
                if !next_frontier.contains(&next) {
                    next_frontier.push(next);
                }
            }
            if *steps >= MAX_MATCH_STEPS {
                return Vec::new();
            }
        }
        count += 1;
        if count >= first.min {
            for &p in &next_frontier {
                if !all_candidates.contains(&p) {
                    all_candidates.push(p);
                }
            }
        }
        frontier = next_frontier;
    }

    let mut out = Vec::new();
    for &candidate in all_candidates.iter().rev() {
        for end in match_seq_all(rest, chars, candidate, steps) {
            if !out.contains(&end) {
                out.push(end);
            }
        }
        if *steps >= MAX_MATCH_STEPS {
            return Vec::new();
        }
    }
    out
}

fn match_atom_all(atom: &Atom, chars: &[char], pos: usize, steps: &mut usize) -> Vec<usize> {
    match atom {
        Atom::Group(expr) => match_expr_all(expr, chars, pos, steps),
        Atom::AnchorStart => {
            *steps += 1;
            if pos == 0 { vec![pos] } else { Vec::new() }
        }
        Atom::AnchorEnd => {
            *steps += 1;
            if pos == chars.len() {
                vec![pos]
            } else {
                Vec::new()
            }
        }
        other => {
            *steps += 1;
            if *steps >= MAX_MATCH_STEPS {
                return Vec::new();
            }
            let Some(&ch) = chars.get(pos) else {
                return Vec::new();
            };
            let ok = match other {
                Atom::Literal(c) => ch == *c,
                Atom::Any => ch != '\n',
                Atom::Digit => ch.is_ascii_digit(),
                Atom::Word => ch.is_ascii_alphanumeric() || ch == '_',
                Atom::Space => ch.is_whitespace(),
                Atom::NotDigit => !ch.is_ascii_digit(),
                Atom::NotWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
                Atom::NotSpace => !ch.is_whitespace(),
                Atom::Class { negated, items } => {
                    let hit = items.iter().any(|item| match item {
                        ClassItem::Single(c) => ch == *c,
                        ClassItem::Range(a, b) => (*a..=*b).contains(&ch),
                        ClassItem::Digit => ch.is_ascii_digit(),
                        ClassItem::Word => ch.is_ascii_alphanumeric() || ch == '_',
                        ClassItem::Space => ch.is_whitespace(),
                        ClassItem::NotDigit => !ch.is_ascii_digit(),
                        ClassItem::NotWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
                        ClassItem::NotSpace => !ch.is_whitespace(),
                    });
                    if *negated { !hit } else { hit }
                }
                Atom::Group(_) | Atom::AnchorStart | Atom::AnchorEnd => unreachable!(),
            };
            if ok { vec![pos + 1] } else { Vec::new() }
        }
    }
}

struct Parser<'a> {
    chars: Vec<char>,
    pos: usize,
    _src: &'a str,
}

fn compile_pattern(pattern: &str) -> Result<CompiledPattern, String> {
    if pattern.len() > MAX_PATTERN_LEN {
        return Err("plugin schema pattern exceeds maximum length".to_owned());
    }
    let mut parser = Parser {
        chars: pattern.chars().collect(),
        pos: 0,
        _src: pattern,
    };
    let expr = parser.parse_expr(false)?;
    if parser.pos != parser.chars.len() {
        return Err("plugin schema pattern contains unexpected trailing syntax".to_owned());
    }
    Ok(CompiledPattern { expr })
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.chars.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<char> {
        let ch = self.chars.get(self.pos).copied()?;
        self.pos += 1;
        Some(ch)
    }

    fn parse_expr(&mut self, in_group: bool) -> Result<Expr, String> {
        let mut branches = Vec::new();
        branches.push(self.parse_branch(in_group)?);
        while self.peek() == Some('|') {
            self.bump();
            branches.push(self.parse_branch(in_group)?);
        }
        Ok(Expr { branches })
    }

    fn parse_branch(&mut self, in_group: bool) -> Result<Vec<Piece>, String> {
        let mut pieces = Vec::new();
        while let Some(ch) = self.peek() {
            if ch == '|' || (in_group && ch == ')') {
                break;
            }
            if ch == ')' {
                return Err("plugin schema pattern has unmatched ')'".to_owned());
            }
            let atom = self.parse_atom()?;
            let (min, max) = self.parse_quantifier(&atom)?;
            pieces.push(Piece { atom, min, max });
        }
        Ok(pieces)
    }

    fn parse_atom(&mut self) -> Result<Atom, String> {
        let ch = self
            .bump()
            .ok_or_else(|| "unexpected end of pattern".to_owned())?;
        match ch {
            '^' => Ok(Atom::AnchorStart),
            '$' => Ok(Atom::AnchorEnd),
            '.' => Ok(Atom::Any),
            '[' => self.parse_class(),
            '(' => {
                if self.peek() == Some('?') {
                    self.bump();
                    if self.bump() != Some(':') {
                        return Err(
                            "plugin schema pattern uses unsupported group extension".to_owned()
                        );
                    }
                }
                let inner = self.parse_expr(true)?;
                if self.bump() != Some(')') {
                    return Err("plugin schema pattern has unclosed '('".to_owned());
                }
                Ok(Atom::Group(inner))
            }
            '\\' => self.parse_escape(),
            '*' | '+' | '?' | '{' => {
                Err("plugin schema pattern has dangling quantifier".to_owned())
            }
            other => Ok(Atom::Literal(other)),
        }
    }

    fn parse_escape(&mut self) -> Result<Atom, String> {
        let esc = self
            .bump()
            .ok_or_else(|| "plugin schema pattern ends with dangling backslash".to_owned())?;
        match esc {
            'd' => Ok(Atom::Digit),
            'w' => Ok(Atom::Word),
            's' => Ok(Atom::Space),
            'D' => Ok(Atom::NotDigit),
            'W' => Ok(Atom::NotWord),
            'S' => Ok(Atom::NotSpace),
            '1'..='9' => Err("plugin schema pattern backreferences are not supported".to_owned()),
            '.' | '/' | '\\' | '-' | '+' | '?' | '*' | '^' | '$' | '(' | ')' | '[' | ']' | '{'
            | '}' | '|' => Ok(Atom::Literal(esc)),
            _ => Err("plugin schema pattern uses unsupported escape sequence".to_owned()),
        }
    }

    fn parse_class(&mut self) -> Result<Atom, String> {
        let negated = if self.peek() == Some('^') {
            self.bump();
            true
        } else {
            false
        };
        let mut items = Vec::new();
        while let Some(ch) = self.bump() {
            if ch == ']' {
                if items.is_empty() {
                    return Err("plugin schema pattern contains empty character class".to_owned());
                }
                return Ok(Atom::Class { negated, items });
            }
            let first = if ch == '\\' {
                match self.bump() {
                    Some('d') => {
                        items.push(ClassItem::Digit);
                        continue;
                    }
                    Some('w') => {
                        items.push(ClassItem::Word);
                        continue;
                    }
                    Some('s') => {
                        items.push(ClassItem::Space);
                        continue;
                    }
                    Some('D') => {
                        items.push(ClassItem::NotDigit);
                        continue;
                    }
                    Some('W') => {
                        items.push(ClassItem::NotWord);
                        continue;
                    }
                    Some('S') => {
                        items.push(ClassItem::NotSpace);
                        continue;
                    }
                    Some(c)
                        if matches!(
                            c,
                            '.' | '/'
                                | '\\'
                                | '-'
                                | '+'
                                | '?'
                                | '*'
                                | '^'
                                | '$'
                                | '('
                                | ')'
                                | '['
                                | ']'
                                | '{'
                                | '}'
                                | '|'
                        ) =>
                    {
                        c
                    }
                    _ => {
                        return Err(
                            "plugin schema pattern uses unsupported class escape".to_owned()
                        );
                    }
                }
            } else {
                ch
            };
            if self.peek() == Some('-') && self.chars.get(self.pos + 1) != Some(&']') {
                self.bump();
                let Some(end_raw) = self.bump() else {
                    return Err("plugin schema pattern has unclosed range".to_owned());
                };
                let end = if end_raw == '\\' {
                    match self.bump() {
                        Some(c) if is_literal_class_escape(c) => c,
                        _ => {
                            return Err(
                                "plugin schema pattern uses unsupported escape in character class range"
                                    .to_owned(),
                            );
                        }
                    }
                } else {
                    end_raw
                };
                if first > end {
                    return Err("plugin schema pattern has reversed character range".to_owned());
                }
                items.push(ClassItem::Range(first, end));
            } else {
                items.push(ClassItem::Single(first));
            }
        }
        Err("plugin schema pattern has unclosed '['".to_owned())
    }

    fn parse_quantifier(&mut self, atom: &Atom) -> Result<(usize, Option<usize>), String> {
        let Some(next) = self.peek() else {
            return Ok((1, Some(1)));
        };
        if matches!(atom, Atom::AnchorStart | Atom::AnchorEnd)
            && matches!(next, '*' | '+' | '?' | '{')
        {
            return Err("plugin schema pattern cannot quantify anchor".to_owned());
        }
        let q = match next {
            '*' => {
                self.bump();
                (0, None)
            }
            '+' => {
                self.bump();
                (1, None)
            }
            '?' => {
                self.bump();
                (0, Some(1))
            }
            '{' => {
                self.bump();
                let min = self.parse_number()?;
                match self.bump() {
                    Some('}') => (min, Some(min)),
                    Some(',') => {
                        if self.peek() == Some('}') {
                            self.bump();
                            (min, None)
                        } else {
                            let max = self.parse_number()?;
                            if self.bump() != Some('}') || max < min {
                                return Err(
                                    "plugin schema pattern has invalid brace quantifier".to_owned()
                                );
                            }
                            (min, Some(max))
                        }
                    }
                    _ => {
                        return Err("plugin schema pattern has invalid brace quantifier".to_owned());
                    }
                }
            }
            _ => return Ok((1, Some(1))),
        };
        if self.peek() == Some('?') {
            return Err("plugin schema pattern lazy quantifiers are not supported".to_owned());
        }
        Ok(q)
    }

    fn parse_number(&mut self) -> Result<usize, String> {
        let start = self.pos;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
        }
        if self.pos == start {
            return Err("plugin schema pattern expected quantifier integer".to_owned());
        }
        let s: String = self.chars[start..self.pos].iter().collect();
        s.parse::<usize>()
            .map_err(|_| "plugin schema pattern quantifier overflow".to_owned())
    }
}
