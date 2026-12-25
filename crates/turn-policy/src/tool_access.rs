//! Externalized harness-driven tool access classification and shell parsing.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use tixology_config_core::HarnessMapping;

use crate::execution_brief::{is_lower_hex_32, is_lower_hex_40, is_lower_hex_64};

pub const ACK_PREFIX: &str = "printf '%s\\n' 'tix-policy-ack:";
pub const ACK_SUFFIX: &str = "'";

pub const COMMIT_DIFF_ARGS: &[&str] = &[
    "--literal-pathspecs",
    "--no-replace-objects",
    "show",
    "--format=",
    "--no-ext-diff",
    "--no-textconv",
    "--no-renames",
    "--no-notes",
    "--no-show-signature",
    "--no-color",
    "--diff-merges=first-parent",
];

const ALL_PATH_KEYS: &[&str] = &[
    "file_path",
    "notebook_path",
    "Path",
    "AbsolutePath",
    "TargetFile",
    "SearchPath",
    "SearchDirectory",
    "DirectoryPath",
    "path",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessKind {
    Read,
    Edit,
    Test,
    Commit,
}

impl AccessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Edit => "edit",
            Self::Test => "test",
            Self::Commit => "commit",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolAccess {
    pub kind: AccessKind,
    pub paths: BTreeSet<String>,
    pub unknown: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawToolAccess {
    pub kind: AccessKind,
    pub paths: Vec<String>,
    pub unknown: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    #[serde(default)]
    pub workdir_invalid: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolInvocation {
    pub name: String,
    pub args: Map<String, Value>,
    pub tool_use_id: Option<String>,
    pub is_shell: bool,
    pub command: Option<String>,
    pub workdir: Option<String>,
}

/// Match `printf '%s\n' 'tix-policy-ack:<32 lowercase hex>'` exactly.
pub fn parse_ack_token(command: &str) -> Option<&str> {
    let rest = command.strip_prefix(ACK_PREFIX)?;
    let token = rest.strip_suffix(ACK_SUFFIX)?;
    if is_lower_hex_32(token) {
        Some(token)
    } else {
        None
    }
}

/// Extract target paths from a literal `apply_patch` body.
pub fn patch_paths(text: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty()
        || lines[0] != "*** Begin Patch"
        || lines[lines.len() - 1] != "*** End Patch"
    {
        return Vec::new();
    }
    const HEADERS: &[&str] = &[
        "*** Add File: ",
        "*** Delete File: ",
        "*** Update File: ",
        "*** Move to: ",
    ];
    let mut out = Vec::new();
    for line in lines {
        for header in HEADERS {
            if let Some(rest) = line.strip_prefix(header) {
                out.push(rest.to_string());
            }
        }
    }
    out
}

/// Parse only simple literal shell commands. Rejects expansions, redirects,
/// comments, process substitution, and compound statements.
pub fn shell_words(command: &str) -> Vec<String> {
    let mut quote: Option<char> = None;
    for ch in command.chars() {
        if let Some(q) = quote {
            if ch == q {
                quote = None;
            } else if q == '"' && matches!(ch, '$' | '`' | '!' | '\\') {
                return Vec::new();
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
        } else if matches!(
            ch,
            '\n' | '\r'
                | ';'
                | '|'
                | '&'
                | '<'
                | '>'
                | '`'
                | '$'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | '*'
                | '?'
                | '~'
                | '!'
                | '\\'
                | '#'
        ) {
            return Vec::new();
        }
    }
    if quote.is_some() {
        return Vec::new();
    }
    let mut words = Vec::new();
    let mut current = String::new();
    let mut in_word = false;
    let mut active_quote: Option<char> = None;
    for ch in command.chars() {
        if let Some(q) = active_quote {
            if ch == q {
                active_quote = None;
            } else {
                current.push(ch);
            }
        } else if ch == '\'' || ch == '"' {
            active_quote = Some(ch);
            in_word = true;
        } else if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            if in_word {
                words.push(std::mem::take(&mut current));
                in_word = false;
            }
        } else {
            current.push(ch);
            in_word = true;
        }
    }
    if in_word {
        words.push(current);
    }
    words
}

fn separate_paths(words: &[String]) -> (&[String], &[String]) {
    if let Some(index) = words.iter().position(|w| w == "--") {
        (&words[..index], &words[index + 1..])
    } else {
        (words, &[])
    }
}

fn literal_pathspecs(paths: &[String]) -> bool {
    paths.iter().all(|path| {
        !path.is_empty()
            && !path.starts_with(':')
            && !path.chars().any(|c| matches!(c, '*' | '?' | '[' | ']'))
    })
}

fn is_short_commit_flags(word: &str) -> bool {
    let Some(rest) = word.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b == b'q' || b == b's')
}

fn is_short_commit_msg_flag(word: &str) -> bool {
    let Some(rest) = word.strip_prefix('-') else {
        return false;
    };
    let Some(prefix) = rest.strip_suffix('m') else {
        return false;
    };
    prefix.bytes().all(|b| b == b'q' || b == b's')
}

fn commit_has_message(words: &[String]) -> bool {
    let mut message = false;
    let mut iter = words.iter();
    while let Some(word) = iter.next() {
        if matches!(
            word.as_str(),
            "--quiet" | "--no-gpg-sign" | "--signoff" | "--allow-empty" | "--allow-empty-message"
        ) || is_short_commit_flags(word)
        {
            continue;
        }
        if word == "--message" || is_short_commit_msg_flag(word) {
            match iter.next() {
                Some(val) if !val.starts_with('-') => message = true,
                _ => return false,
            }
        } else if word.starts_with("--message=") {
            message = true;
        } else {
            return false;
        }
    }
    message
}

fn is_git_read_option(operation: &str, word: &str) -> bool {
    match operation {
        "status" => matches!(
            word,
            "-s" | "-b"
                | "-sb"
                | "-bs"
                | "--short"
                | "--branch"
                | "--porcelain"
                | "--porcelain=v1"
                | "--porcelain=v2"
                | "-uno"
                | "--untracked-files=no"
        ),
        "diff" => {
            if matches!(
                word,
                "--cached"
                    | "--staged"
                    | "--stat"
                    | "--shortstat"
                    | "--name-only"
                    | "--name-status"
                    | "--check"
                    | "--no-renames"
                    | "--no-ext-diff"
                    | "--no-textconv"
                    | "--no-color"
                    | "--color=never"
                    | "-w"
                    | "--ignore-space-at-eol"
            ) {
                return true;
            }
            if let Some(rest) = word
                .strip_prefix("-U")
                .or_else(|| word.strip_prefix("--unified="))
            {
                return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
            }
            false
        }
        "log" => {
            if matches!(
                word,
                "--oneline"
                    | "--stat"
                    | "--name-only"
                    | "--name-status"
                    | "--graph"
                    | "--all"
                    | "--decorate"
                    | "--decorate=short"
                    | "--no-decorate"
                    | "--no-color"
                    | "--no-ext-diff"
                    | "--no-textconv"
                    | "--color=never"
                    | "--no-walk"
                    | "-n"
                    | "-p"
                    | "--patch"
            ) {
                return true;
            }
            if let Some(rest) = word.strip_prefix("-n").or_else(|| word.strip_prefix('-'))
                && !rest.is_empty()
                && rest.bytes().all(|b| b.is_ascii_digit())
            {
                return true;
            }
            if let Some(rest) = word.strip_prefix("--max-count=") {
                return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
            }
            word.starts_with("--format=") || word.starts_with("--pretty=")
        }
        _ => false,
    }
}

pub fn git_paths(words: &[String]) -> Option<(AccessKind, Vec<String>, bool)> {
    let (flags, paths) = separate_paths(words);
    if flags.len() == COMMIT_DIFF_ARGS.len() + 1
        && flags[..COMMIT_DIFF_ARGS.len()]
            .iter()
            .zip(COMMIT_DIFF_ARGS.iter())
            .all(|(a, b)| a == b)
        && (is_lower_hex_40(&flags[COMMIT_DIFF_ARGS.len()])
            || is_lower_hex_64(&flags[COMMIT_DIFF_ARGS.len()]))
        && !paths.is_empty()
    {
        return Some((AccessKind::Read, paths.to_vec(), false));
    }

    let mut trimmed = words;
    while let Some(first) = trimmed.first() {
        if first == "--no-pager" || first == "--no-optional-locks" {
            trimmed = &trimmed[1..];
        } else {
            break;
        }
    }
    let (operation, arguments) = trimmed.split_first()?;
    let (flags, paths) = separate_paths(arguments);
    if !literal_pathspecs(paths) {
        return None;
    }
    if operation == "add"
        && !paths.is_empty()
        && flags.iter().all(|f| f == "-v" || f == "--verbose")
    {
        return Some((AccessKind::Edit, paths.to_vec(), false));
    }
    if operation == "commit" && commit_has_message(arguments) {
        return Some((AccessKind::Commit, Vec::new(), false));
    }
    if matches!(operation.as_str(), "status" | "diff" | "log")
        && flags
            .iter()
            .all(|w| !w.starts_with('-') || is_git_read_option(operation, w))
    {
        return Some((AccessKind::Read, paths.to_vec(), paths.is_empty()));
    }
    None
}

fn is_ls_flag(word: &str) -> bool {
    let Some(rest) = word.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty()
        && rest.bytes().all(|b| {
            matches!(
                b,
                b'1' | b'a' | b'A' | b'd' | b'F' | b'h' | b'l' | b'r' | b't'
            )
        })
}

pub fn search_paths(words: &[String]) -> Option<(AccessKind, Vec<String>, bool)> {
    let (command, arguments) = words.split_first()?;
    let (before, after) = separate_paths(arguments);
    let paths: Vec<String> = if command == "ls" {
        if before.iter().any(|w| w.starts_with('-') && !is_ls_flag(w)) {
            return None;
        }
        let mut out: Vec<String> = before
            .iter()
            .filter(|w| !w.starts_with('-'))
            .cloned()
            .collect();
        out.extend(after.iter().cloned());
        out
    } else {
        let mut has_files = false;
        for word in before {
            if word.starts_with('-') {
                if !matches!(
                    word.as_str(),
                    "--files"
                        | "--hidden"
                        | "--line-number"
                        | "--no-heading"
                        | "--fixed-strings"
                        | "--ignore-case"
                        | "--case-sensitive"
                        | "-l"
                        | "-n"
                        | "-i"
                        | "-s"
                        | "-F"
                        | "-H"
                ) {
                    return None;
                }
                if word == "--files" {
                    has_files = true;
                }
            }
        }
        let mut out: Vec<String> = before
            .iter()
            .filter(|w| !w.starts_with('-'))
            .cloned()
            .collect();
        out.extend(after.iter().cloned());
        if !has_files {
            if out.is_empty() {
                Vec::new()
            } else {
                out.remove(0);
                out
            }
        } else {
            out
        }
    };
    let unknown = paths.is_empty();
    Some((AccessKind::Read, paths, unknown))
}

/// Classify a shell command string conservatively (fail-closed as unknown edit).
pub fn shell_access(command: &str) -> (AccessKind, Vec<String>, bool) {
    if let Some(rest) = command.strip_prefix("apply_patch <<'PATCH'\n") {
        let body = rest
            .strip_suffix("\nPATCH\n")
            .or_else(|| rest.strip_suffix("\nPATCH"));
        if let Some(patch_body) = body
            && !patch_body.contains("\nPATCH\n")
        {
            let paths = patch_paths(patch_body);
            if !paths.is_empty() {
                return (AccessKind::Edit, paths, false);
            }
        }
    }
    let words = shell_words(command);
    if words == ["pwd"] || words.first().is_some_and(|w| w == "true") {
        return (AccessKind::Read, Vec::new(), false);
    }
    if words.len() >= 2 && words[0] == "cargo" && matches!(words[1].as_str(), "build" | "test") {
        return (AccessKind::Test, Vec::new(), true);
    }
    if words.first().is_some_and(|w| w == "git")
        && let Some(access) = git_paths(&words[1..])
    {
        return access;
    }
    if words
        .first()
        .is_some_and(|w| matches!(w.as_str(), "ls" | "rg"))
        && let Some(access) = search_paths(&words)
    {
        return access;
    }
    if words.len() >= 2 && words[0] == "cat" {
        let slice = if words[1] == "--" {
            &words[2..]
        } else {
            &words[1..]
        };
        if !slice.is_empty() && slice.iter().all(|v| !v.starts_with('-')) {
            return (AccessKind::Read, slice.to_vec(), false);
        }
    }
    if words.len() == 4 && !words[3].starts_with('-') {
        let is_head_tail = matches!(words[0].as_str(), "head" | "tail")
            && words[1] == "-n"
            && !words[2].is_empty()
            && words[2].bytes().all(|b| b.is_ascii_digit());
        let is_sed = words[0] == "sed" && words[1] == "-n" && is_sed_range(&words[2]);
        if is_head_tail || is_sed {
            return (AccessKind::Read, vec![words[3].clone()], false);
        }
    }
    if words.len() == 4 && matches!(words[0].as_str(), "mv" | "cp") && words[1] == "--" {
        return (
            AccessKind::Edit,
            vec![words[2].clone(), words[3].clone()],
            false,
        );
    }
    if words.len() == 3 && words[0] == "rm" && words[1] == "--" {
        return (AccessKind::Edit, vec![words[2].clone()], false);
    }
    (AccessKind::Edit, Vec::new(), true)
}

fn is_sed_range(spec: &str) -> bool {
    let Some(range) = spec.strip_suffix('p') else {
        return false;
    };
    if let Some((start, end)) = range.split_once(',') {
        !start.is_empty()
            && start.bytes().all(|b| b.is_ascii_digit())
            && !end.is_empty()
            && end.bytes().all(|b| b.is_ascii_digit())
    } else {
        !range.is_empty() && range.bytes().all(|b| b.is_ascii_digit())
    }
}

/// Check if a parsed shell command is an explicit read-only `tix` invocation.
pub fn is_tix_read(words: &[String], binary: &str) -> bool {
    let Some(first) = words.first() else {
        return false;
    };
    if first != "tix" && first != binary {
        return false;
    }
    if words.len() == 3
        && matches!(words[1].as_str(), "read" | "status" | "comments")
        && !words[2].starts_with('-')
    {
        return true;
    }
    words.len() == 4
        && ((words[1] == "workflow" && words[2] == "status")
            || (words[1] == "request" && words[2] == "GET"))
}

/// Extract normalized tool call metadata from a hook event using the external harness mapping.
pub fn extract_tool_invocation(event: &Value, mapping: &HarnessMapping) -> Option<ToolInvocation> {
    let obj = event.as_object()?;
    let use_agy_call = mapping.hook_envelope_format == "agy"
        || (obj.get("toolCall").is_some_and(Value::is_object) && !obj.contains_key("tool_name"));

    let (name, args, tool_use_id) = if use_agy_call {
        let call = obj.get("toolCall").and_then(Value::as_object)?;
        let name = call.get("name")?.as_str()?.to_string();
        let args = call.get("args").and_then(Value::as_object)?.clone();
        let id = call
            .get("id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        (name, args, id)
    } else {
        let name = obj.get("tool_name")?.as_str()?.to_string();
        let args = match obj.get("tool_input") {
            Some(Value::Object(map)) => map.clone(),
            Some(Value::String(s)) if mapping.tools.patch_tools.contains(&name) => {
                let mut m = Map::new();
                m.insert("patch".to_string(), Value::String(s.clone()));
                m
            }
            _ => return None,
        };
        let id = obj
            .get("tool_use_id")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        (name, args, id)
    };

    let is_shell = mapping.tools.shell_tools.iter().any(|t| t == &name);
    let (command, workdir) = if is_shell {
        if use_agy_call && name == "run_command" {
            (
                args.get("CommandLine")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                args.get("Cwd")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            )
        } else {
            (
                args.get("command")
                    .or_else(|| args.get("cmd"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                args.get("workdir")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
            )
        }
    } else {
        (None, None)
    };

    Some(ToolInvocation {
        name,
        args,
        tool_use_id,
        is_shell,
        command,
        workdir,
    })
}

fn known_path_keys(mapping: &HarnessMapping) -> BTreeSet<&str> {
    let mut keys: BTreeSet<&str> = ALL_PATH_KEYS.iter().copied().collect();
    for v in mapping.tools.exact_read_keys.values() {
        keys.insert(v.as_str());
    }
    for v in mapping.tools.exact_edit_keys.values() {
        keys.insert(v.as_str());
    }
    for spec in mapping.tools.search_read_keys.values() {
        keys.insert(spec.path_key.as_str());
    }
    keys
}

/// Classify a host `PreToolUse` event using the externalized `HarnessMapping`.
/// Returns `None` for tools declared as having no repository access.
pub fn classify_tool_event(event: &Value, mapping: &HarnessMapping) -> Option<RawToolAccess> {
    let obj = event.as_object()?;
    let use_agy_call =
        obj.get("toolCall").is_some_and(Value::is_object) && !obj.contains_key("tool_name");

    let (tool, arguments): (Option<&str>, Option<Map<String, Value>>) = if use_agy_call {
        let call = obj.get("toolCall").and_then(Value::as_object)?;
        (
            call.get("name").and_then(Value::as_str),
            call.get("args").and_then(Value::as_object).cloned(),
        )
    } else {
        let tool = obj.get("tool_name").and_then(Value::as_str);
        let args = match obj.get("tool_input") {
            Some(Value::Object(map)) => Some(map.clone()),
            Some(Value::String(s))
                if tool.is_some_and(|t| {
                    mapping.tools.patch_tools.iter().any(|p| p == t) || t == "apply_patch"
                }) =>
            {
                let mut m = Map::new();
                m.insert("patch".to_string(), Value::String(s.clone()));
                Some(m)
            }
            _ => None,
        };
        (tool, args)
    };

    let (Some(tool), Some(args)) = (tool, arguments) else {
        return Some(RawToolAccess {
            kind: AccessKind::Edit,
            paths: Vec::new(),
            unknown: true,
            workdir: None,
            workdir_invalid: false,
        });
    };

    if mapping.tools.shell_tools.iter().any(|t| t == tool) {
        let cmd_str = if tool == "run_command" {
            args.get("CommandLine").and_then(Value::as_str)
        } else {
            args.get("command")
                .or_else(|| args.get("cmd"))
                .and_then(Value::as_str)
        };
        let (kind, paths, unknown) = match cmd_str {
            Some(cmd) => shell_access(cmd),
            None => (AccessKind::Edit, Vec::new(), true),
        };
        let workdir_val = if tool == "run_command" {
            args.get("Cwd")
        } else {
            args.get("workdir")
        };
        let (workdir, workdir_invalid) = match workdir_val {
            None | Some(Value::Null) => (None, false),
            Some(Value::String(s)) if s.is_empty() => (None, false),
            Some(Value::String(s)) => (Some(s.clone()), false),
            Some(_) => (None, true),
        };
        return Some(RawToolAccess {
            kind,
            paths,
            unknown,
            workdir,
            workdir_invalid,
        });
    }

    if mapping.tools.patch_tools.iter().any(|t| t == tool) {
        let patch_text = args
            .get("command")
            .or_else(|| args.get("patch"))
            .or_else(|| args.get("input"))
            .and_then(Value::as_str);
        let paths = patch_text.map(patch_paths).unwrap_or_default();
        let unknown = paths.is_empty();
        return Some(RawToolAccess {
            kind: AccessKind::Edit,
            paths,
            unknown,
            workdir: None,
            workdir_invalid: false,
        });
    }

    let all_keys = known_path_keys(mapping);

    if let Some(expected_key) = mapping.tools.exact_read_keys.get(tool) {
        if all_keys
            .iter()
            .any(|k| *k != expected_key.as_str() && args.contains_key(*k))
        {
            return Some(RawToolAccess {
                kind: AccessKind::Read,
                paths: Vec::new(),
                unknown: true,
                workdir: None,
                workdir_invalid: false,
            });
        }
        return match args.get(expected_key).and_then(Value::as_str) {
            Some(path) if !path.is_empty() => Some(RawToolAccess {
                kind: AccessKind::Read,
                paths: vec![path.to_string()],
                unknown: false,
                workdir: None,
                workdir_invalid: false,
            }),
            _ => Some(RawToolAccess {
                kind: AccessKind::Read,
                paths: Vec::new(),
                unknown: true,
                workdir: None,
                workdir_invalid: false,
            }),
        };
    }

    if let Some(expected_key) = mapping.tools.exact_edit_keys.get(tool) {
        if all_keys
            .iter()
            .any(|k| *k != expected_key.as_str() && args.contains_key(*k))
        {
            return Some(RawToolAccess {
                kind: AccessKind::Edit,
                paths: Vec::new(),
                unknown: true,
                workdir: None,
                workdir_invalid: false,
            });
        }
        return match args.get(expected_key).and_then(Value::as_str) {
            Some(path) if !path.is_empty() => Some(RawToolAccess {
                kind: AccessKind::Edit,
                paths: vec![path.to_string()],
                unknown: false,
                workdir: None,
                workdir_invalid: false,
            }),
            _ => Some(RawToolAccess {
                kind: AccessKind::Edit,
                paths: Vec::new(),
                unknown: true,
                workdir: None,
                workdir_invalid: false,
            }),
        };
    }

    if let Some(spec) = mapping.tools.search_read_keys.get(tool) {
        let expected_key = spec.path_key.as_str();
        if all_keys
            .iter()
            .any(|k| *k != expected_key && args.contains_key(*k))
        {
            return Some(RawToolAccess {
                kind: AccessKind::Read,
                paths: Vec::new(),
                unknown: true,
                workdir: None,
                workdir_invalid: false,
            });
        }
        let path = if !args.contains_key(expected_key) {
            if spec.optional {
                ".".to_string()
            } else {
                return Some(RawToolAccess {
                    kind: AccessKind::Read,
                    paths: Vec::new(),
                    unknown: true,
                    workdir: None,
                    workdir_invalid: false,
                });
            }
        } else {
            match args.get(expected_key).and_then(Value::as_str) {
                Some(p) => p.to_string(),
                None => {
                    return Some(RawToolAccess {
                        kind: AccessKind::Read,
                        paths: Vec::new(),
                        unknown: true,
                        workdir: None,
                        workdir_invalid: false,
                    });
                }
            }
        };
        return Some(RawToolAccess {
            kind: AccessKind::Read,
            paths: vec![path],
            unknown: true,
            workdir: None,
            workdir_invalid: false,
        });
    }

    if tool == "manage_task" {
        let action = args.get("Action").and_then(Value::as_str);
        let safe_action = matches!(action, Some("list" | "status" | "kill"));
        let safe_keys = args.keys().all(|k| k == "Action" || k == "TaskId");
        if safe_action && !args.contains_key("Input") && safe_keys {
            return None;
        }
        return Some(RawToolAccess {
            kind: AccessKind::Edit,
            paths: Vec::new(),
            unknown: true,
            workdir: None,
            workdir_invalid: false,
        });
    }

    if tool == "manage_subagents" {
        let action = args.get("Action").and_then(Value::as_str);
        let safe_action = matches!(action, Some("list" | "kill" | "kill_all"));
        let safe_keys = args.keys().all(|k| k == "Action" || k == "ConversationIds");
        if safe_action && safe_keys {
            return None;
        }
        return Some(RawToolAccess {
            kind: AccessKind::Edit,
            paths: Vec::new(),
            unknown: true,
            workdir: None,
            workdir_invalid: false,
        });
    }

    if mapping.tools.no_repository_access.iter().any(|t| t == tool) {
        return None;
    }

    Some(RawToolAccess {
        kind: AccessKind::Edit,
        paths: Vec::new(),
        unknown: true,
        workdir: None,
        workdir_invalid: false,
    })
}

/// Pure (WASM-safe) lexical path normalization returning paths relative to `root`.
/// Flags paths that escape `root`, point at `root` itself, contain NUL bytes, or are empty.
pub fn normalize_pure_paths(root: &str, paths: &[String]) -> (BTreeSet<String>, bool) {
    let mut collected = BTreeSet::new();
    let mut unknown = false;
    let root_segments: Vec<&str> =
        root.split('/')
            .filter(|s| !s.is_empty() && *s != ".")
            .fold(Vec::new(), |mut acc, part| {
                if part == ".." {
                    acc.pop();
                } else {
                    acc.push(part);
                }
                acc
            });
    for value in paths {
        if value.is_empty() || value.contains('\0') {
            unknown = true;
            continue;
        }
        let rel_stack: Vec<&str> = if value.starts_with('/') {
            let mut full = Vec::new();
            for part in value.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    full.pop();
                } else {
                    full.push(part);
                }
            }
            if root_segments.is_empty() {
                unknown = true;
                continue;
            }
            if !full.starts_with(&root_segments) {
                unknown = true;
                continue;
            }
            full[root_segments.len()..].to_vec()
        } else {
            let mut stack = Vec::new();
            let mut escaped = false;
            for part in value.split('/') {
                if part.is_empty() || part == "." {
                    continue;
                }
                if part == ".." {
                    if stack.pop().is_none() {
                        escaped = true;
                        break;
                    }
                } else {
                    stack.push(part);
                }
            }
            if escaped {
                unknown = true;
                continue;
            }
            stack
        };
        if rel_stack.is_empty() {
            unknown = true;
            continue;
        }
        collected.insert(rel_stack.join("/"));
    }
    (collected, unknown)
}
