use std::fmt;

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{self, MapAccess, SeqAccess, Visitor},
};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use super::CLOCK_TOLERANCE;
use crate::{Failure, validate_id};

const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Host {
    ClaudeCode,
    Codex,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Registration {
    pub project: String,
    pub task: String,
    pub generation: String,
    pub run_id: String,
    worktree_id: String,
    host: Host,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_run: Option<RunId>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(try_from = "String", into = "String")]
struct RunId(String);

impl TryFrom<String> for RunId {
    type Error = &'static str;

    fn try_from(id: String) -> Result<Self, Self::Error> {
        run_timestamp(&id)
            .map(|_| Self(id))
            .map_err(|_| "invalid run ID")
    }
}

impl From<RunId> for String {
    fn from(id: RunId) -> Self {
        id.0
    }
}

impl Registration {
    pub(super) fn validate(&self) -> Result<(), Failure> {
        if !lower_hex(&self.generation, 64) || !lower_hex(&self.worktree_id, 32) {
            return Err(Failure::bad_request("invalid generation or worktree ID"));
        }
        if self
            .parent_run
            .as_ref()
            .is_some_and(|id| id.0 == self.run_id)
        {
            return Err(Failure::bad_request("run cannot be its own parent"));
        }
        Ok(())
    }
}

pub(super) fn lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

// The timestamp in the lowercase, unhyphenated UUIDv7 ties the registration
// window to the ID itself. A purged ID cannot become fresh when its tombstone expires.
pub(super) fn run_timestamp(id: &str) -> Result<i64, Failure> {
    if !lower_hex(id, 32) || id.as_bytes()[12] != b'7' || !matches!(id.as_bytes()[16], b'8'..=b'b')
    {
        return Err(Failure::bad_request(
            "run ID must be an unhyphenated lowercase UUIDv7",
        ));
    }
    Ok(i64::from_str_radix(&id[..12], 16).map_err(|_| Failure::internal())? / 1000)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Batch {
    pub run_id: String,
    pub events: Vec<Event>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Event {
    pub event_id: String,
    pub observed_at: i64,
    #[serde(rename = "type")]
    pub kind: Kind,
    pub version: u16,
    payload: StrictValue,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub(super) enum Kind {
    RunStart,
    RunEnd,
    GitRefUpdate,
    GitCommand,
    CommandExecution,
    FileBatch,
    CoverageGap,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::RunStart => "run_start",
            Self::RunEnd => "run_end",
            Self::GitRefUpdate => "git_ref_update",
            Self::GitCommand => "git_command",
            Self::CommandExecution => "command_execution",
            Self::FileBatch => "file_batch",
            Self::CoverageGap => "coverage_gap",
        }
    }

    pub fn known(name: &str) -> bool {
        serde_json::from_value::<Self>(json!(name)).is_ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunEnd {
    outcome: Outcome,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Success,
    Failure,
    Interrupted,
    Unknown,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitRefUpdate {
    #[serde(rename = "ref")]
    reference: String,
    scope: Option<GitRefScope>,
    old: Option<String>,
    new: Option<String>,
    head: Option<String>,
    old_target: Option<String>,
    new_target: Option<String>,
    commit_time: Option<i64>,
    author_time: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum GitRefScope {
    Worktree,
    Repository,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GitCommand {
    operation: GitOperation,
    outcome: Outcome,
    elapsed_ms: u32,
    #[serde(rename = "ref")]
    reference: Option<String>,
    head: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandExecution {
    command: String,
    completed_at_ms: i64,
    #[serde(default, deserialize_with = "non_null")]
    exit_code: Option<u32>,
    #[serde(default, deserialize_with = "non_null")]
    signal: Option<u32>,
    #[serde(default, deserialize_with = "non_null")]
    duration_ms: Option<i64>,
}

fn non_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl CommandExecution {
    fn valid(self) -> bool {
        self.command.len() <= 1024
            && !self.command.trim().is_empty()
            && !self.command.chars().any(|c| {
                c.is_control()
                    || matches!(
                        c,
                        '\u{061c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2066}'..='\u{206f}'
                    )
            })
            && safe_time(self.completed_at_ms)
            && self.duration_ms.is_none_or(safe_time)
            && matches!(
                (self.exit_code, self.signal),
                (Some(_), None) | (None, Some(1..))
            )
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum GitOperation {
    Add,
    Branch,
    Checkout,
    CherryPick,
    Commit,
    Diff,
    Fetch,
    Log,
    Merge,
    Pull,
    Push,
    Rebase,
    Reset,
    Restore,
    Revert,
    RevParse,
    Show,
    Status,
    Switch,
    Tag,
    Other,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBatch {
    changes: Vec<FileChange>,
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum FileChange {
    Create {
        path: String,
    },
    Modify {
        path: String,
    },
    Delete {
        path: String,
    },
    Rename {
        path: Option<String>,
        destination: Option<String>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CoverageGap {
    count: u32,
    reason: GapReason,
    from: i64,
    to: i64,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum GapReason {
    Overflow,
    Unavailable,
    Unattributed,
    Excluded,
    Restarted,
}

impl Event {
    pub fn validate(&self) -> Result<(), Failure> {
        validate_id(&self.event_id)?;
        if self.version != 1 || !safe_time(self.observed_at) {
            return Err(Failure::bad_request(
                "unknown action version or invalid observed_at",
            ));
        }
        let payload = &self.payload.0;
        let valid =
            match self.kind {
                Kind::RunStart => serde_json::from_value::<Empty>(payload.clone()).is_ok(),
                Kind::RunEnd => serde_json::from_value::<RunEnd>(payload.clone())
                    .is_ok_and(|RunEnd { outcome: _outcome }| true),
                Kind::GitRefUpdate => serde_json::from_value::<GitRefUpdate>(payload.clone())
                    .is_ok_and(|update| {
                        git_ref(&update.reference)
                            && match update.scope {
                                None => true,
                                Some(GitRefScope::Worktree) => update.reference == "HEAD",
                                Some(GitRefScope::Repository) => {
                                    update.reference != "HEAD" && update.head.is_none()
                                }
                            }
                            && (update.old.is_some()
                                || update.new.is_some()
                                || update.old_target.is_some()
                                || update.new_target.is_some())
                            && [&update.old_target, &update.new_target]
                                .into_iter()
                                .flatten()
                                .all(|target| {
                                    update.reference == "HEAD"
                                        && target.starts_with("refs/heads/")
                                        && git_ref(target)
                                })
                            && [update.old, update.new, update.head]
                                .iter()
                                .all(|oid| valid_oid(oid.as_deref()))
                            && [update.commit_time, update.author_time]
                                .into_iter()
                                .flatten()
                                .all(safe_time)
                    }),
                Kind::GitCommand => serde_json::from_value::<GitCommand>(payload.clone())
                    .is_ok_and(|command| {
                        let GitCommand {
                            operation: _operation,
                            outcome: _outcome,
                            elapsed_ms: _elapsed_ms,
                            reference,
                            head,
                        } = command;
                        reference.as_deref().is_none_or(git_ref) && valid_oid(head.as_deref())
                    }),
                Kind::CommandExecution => {
                    serde_json::from_value(payload.clone()).is_ok_and(CommandExecution::valid)
                }
                Kind::FileBatch => {
                    serde_json::from_value::<FileBatch>(payload.clone()).is_ok_and(|batch| {
                        !batch.changes.is_empty()
                            && batch.changes.len() <= 128
                            && batch.changes.iter().all(|change| match change {
                                FileChange::Create { path }
                                | FileChange::Modify { path }
                                | FileChange::Delete { path } => relative_path(path),
                                FileChange::Rename { path, destination } => {
                                    (path.is_some() || destination.is_some())
                                        && [path, destination]
                                            .into_iter()
                                            .flatten()
                                            .all(|path| relative_path(path))
                                }
                            })
                    })
                }
                Kind::CoverageGap => serde_json::from_value::<CoverageGap>(payload.clone())
                    .is_ok_and(|gap| {
                        let CoverageGap {
                            count,
                            reason: _reason,
                            from,
                            to,
                        } = gap;
                        count > 0 && safe_time(from) && safe_time(to) && from <= to
                    }),
            };
        if !valid || !payload.is_object() {
            return Err(Failure::bad_request("invalid action payload"));
        }
        Ok(())
    }

    pub(super) fn check_completion_clock(&self, now: i64) -> Result<(), Failure> {
        if matches!(self.kind, Kind::CommandExecution) {
            let completed_at_ms = self.payload.0["completed_at_ms"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            let latest_ms = now.saturating_add(CLOCK_TOLERANCE).saturating_mul(1000);
            if completed_at_ms > latest_ms {
                return Err(Failure::bad_request(
                    "completed_at_ms is more than five minutes ahead of server time",
                ));
            }
        }
        Ok(())
    }

    pub fn payload_json(&self) -> Result<String, Failure> {
        canonical_json(&self.payload.0)
    }

    pub fn digest_and_bytes(&self, binding: &Value) -> Result<(String, i64), Failure> {
        let canonical = canonical_json(&json!({"binding":binding,"event":self}))?;
        // Charge the whole canonical client record and the fixed receipt/index metadata.
        let bytes = canonical.len() as i64 + 256;
        Ok((format!("{:x}", Sha256::digest(canonical)), bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_clock_uses_an_inclusive_saturating_millisecond_limit() {
        let mut event = Event {
            event_id: "command".into(),
            observed_at: 1,
            kind: Kind::CommandExecution,
            version: 1,
            payload: StrictValue(json!({"completed_at_ms": 301_000})),
        };
        assert!(event.check_completion_clock(1).is_ok());
        event.payload.0["completed_at_ms"] = json!(301_001);
        assert_eq!(event.check_completion_clock(1).unwrap_err().status, 400);

        event.payload.0["completed_at_ms"] = json!(MAX_SAFE_INTEGER);
        assert!(event.check_completion_clock(i64::MAX / 1000).is_ok());
        assert!(event.check_completion_clock(i64::MAX).is_ok());
    }
}

fn safe_time(value: i64) -> bool {
    (0..=MAX_SAFE_INTEGER).contains(&value)
}

fn valid_oid(value: Option<&str>) -> bool {
    value.is_none_or(|id| lower_hex(id, 40) || lower_hex(id, 64))
}

fn git_ref(value: &str) -> bool {
    if value == "HEAD" {
        return true;
    }
    let known_namespace = ["refs/heads/", "refs/tags/", "refs/remotes/", "refs/notes/"]
        .iter()
        .any(|prefix| value.starts_with(prefix));
    known_namespace
        && value.len() <= 1024
        && !value.ends_with('.')
        && !value.contains("..")
        && !value.contains("@{")
        && !value
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "~^:?*[\\".contains(c))
        && value
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
}

fn relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path
            .chars()
            .any(|c| c.is_control() || matches!(c, '\\' | ':'))
        && path.split('/').all(|part| {
            let lower = part.to_ascii_lowercase();
            !matches!(
                lower.as_str(),
                "" | "."
                    | ".."
                    | ".git"
                    | ".ssh"
                    | ".aws"
                    | ".gnupg"
                    | ".tixology"
                    | "target"
                    | "node_modules"
            ) && !lower.starts_with(".env")
                && ![".pem", ".key", ".p12", ".pfx"]
                    .iter()
                    .any(|suffix| lower.ends_with(suffix))
        })
}

// This schema admits only safe integers, booleans, null, Unicode strings and
// fixed ASCII member names. Sorting those members and using JSON string escaping
// implements RFC 8785 for every accepted value, independent of map features.
pub(super) fn canonical_json(value: &Value) -> Result<String, Failure> {
    fn write(value: &Value, output: &mut String) -> Result<(), Failure> {
        match value {
            Value::Object(members) => {
                let mut fields: Vec<_> = members.iter().collect();
                fields.sort_unstable_by_key(|(key, _)| *key);
                output.push('{');
                for (index, (key, member)) in fields.into_iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    output.push_str(&json!(key).to_string());
                    output.push(':');
                    write(member, output)?;
                }
                output.push('}');
            }
            Value::Array(values) => {
                output.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        output.push(',');
                    }
                    write(value, output)?;
                }
                output.push(']');
            }
            Value::Number(number)
                if number
                    .as_i64()
                    .is_none_or(|n| !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&n)) =>
            {
                return Err(Failure::bad_request("action number is not a safe integer"));
            }
            value => output.push_str(&value.to_string()),
        }
        Ok(())
    }
    let mut output = String::new();
    write(value, &mut output)?;
    Ok(output)
}

// Validate I-JSON member uniqueness before Value can collapse duplicate names.
#[derive(Serialize)]
#[serde(transparent)]
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("JSON with unique members and integer numbers")
            }
            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Self::Value, E> {
                Ok(StrictValue(json!(value)))
            }
            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                Ok(StrictValue(json!(value)))
            }
            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                Ok(StrictValue(json!(value)))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                Ok(StrictValue(json!(value)))
            }
            fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
                Ok(StrictValue(Value::Null))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictValue(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = Map::new();
                while let Some((key, StrictValue(value))) =
                    map.next_entry::<String, StrictValue>()?
                {
                    if values.insert(key, value).is_some() {
                        return Err(de::Error::custom("duplicate action payload field"));
                    }
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}
