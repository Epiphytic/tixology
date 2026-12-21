//! Authenticated human interaction framing for trusted HID controllers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::human_workspace::Binding;

mod journal;
#[cfg(test)]
mod tests;

pub use journal::{Entry, Journal, Key, MemoryJournal};

pub const VERSION: u64 = 1;
const MAX_FRAME: usize = 32 * 1024;
const MAX_DATA: usize = 24 * 1024;
pub const METHODS: &[&str] = &[
    "capabilities",
    "sync",
    "availability",
    "recommend",
    "checkin",
    "scope",
    "notifications",
    "capture",
    "claim",
    "update",
    "delegate",
    "decision_request",
    "confirm_checkin",
];

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    InvalidRequest,
    UnsupportedVersion,
    UnsupportedMethod,
    Unauthenticated,
    Forbidden,
    ConsentRequired,
    Conflict,
    Unavailable,
    OutcomeUnknown,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(
    tag = "method",
    content = "params",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Operation {
    Capabilities {},
    Sync {
        cursor: Option<String>,
    },
    Availability {},
    Recommend {
        limit: Option<u8>,
    },
    Checkin {
        text: String,
    },
    Scope {
        task: String,
    },
    Notifications {
        cursor: Option<String>,
    },
    Capture {
        title: String,
        text: Option<String>,
    },
    Claim {
        task: String,
        expected_version: u64,
    },
    Update {
        task: String,
        expected_version: u64,
        title: String,
    },
    Delegate {
        task: String,
        recipient: String,
        grant: String,
    },
    DecisionRequest {
        task: String,
        prompt: String,
    },
    ConfirmCheckin {
        preview: String,
    },
}

fn id(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= limit
        && !value
            .chars()
            .any(|character| character.is_control() && !matches!(character, '\n' | '\r' | '\t'))
}

fn version(value: u64) -> bool {
    (1..=9_007_199_254_740_991).contains(&value)
}

fn pubkey(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl Operation {
    fn valid(&self) -> bool {
        match self {
            Self::Capabilities {} | Self::Availability {} => true,
            Self::Sync { cursor } | Self::Notifications { cursor } => {
                cursor.as_ref().is_none_or(|cursor| {
                    (1..=512).contains(&cursor.len())
                        && cursor.bytes().all(|byte| byte.is_ascii_graphic())
                })
            }
            Self::Recommend { limit } => limit.is_none_or(|limit| (1..=50).contains(&limit)),
            Self::Checkin { text: value } => text(value, 8192),
            Self::Scope { task } => id(task),
            Self::Capture { title, text: body } => {
                text(title, 512) && body.as_ref().is_none_or(|body| text(body, 8192))
            }
            Self::Claim {
                task,
                expected_version,
            } => id(task) && version(*expected_version),
            Self::Update {
                task,
                expected_version,
                title,
            } => id(task) && version(*expected_version) && text(title, 512),
            Self::Delegate {
                task,
                recipient,
                grant,
            } => id(task) && pubkey(recipient) && id(grant),
            Self::DecisionRequest { task, prompt } => id(task) && text(prompt, 8192),
            Self::ConfirmCheckin { preview } => id(preview),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Self::Recommend { .. } | Self::Checkin { .. } => Kind::Suggestion,
            Self::Capture { .. }
            | Self::Claim { .. }
            | Self::Update { .. }
            | Self::Delegate { .. }
            | Self::DecisionRequest { .. }
            | Self::ConfirmCheckin { .. } => Kind::Accepted,
            Self::Capabilities {}
            | Self::Sync { .. }
            | Self::Availability {}
            | Self::Scope { .. }
            | Self::Notifications { .. } => Kind::Observation,
        }
    }
}

impl std::fmt::Debug for Operation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Operation")
            .field("kind", &self.kind())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Request {
    method: String,
    pub operation_id: String,
    pub operation: Operation,
}

impl Request {
    /// Canonical typed request digest for a use-once consent decision.
    /// The decision must also bind the authenticated authority and operation ID.
    pub fn intent_digest(&self) -> [u8; 32] {
        #[derive(Serialize)]
        struct Canonical<'a> {
            method: &'a str,
            params: BTreeMap<&'a str, &'a Value>,
        }
        let typed = serde_json::to_value(&self.operation).expect("typed operations serialize");
        let params = typed["params"]
            .as_object()
            .expect("typed params are an object")
            .iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(key, value)| (key.as_str(), value))
            .collect();
        let canonical = Canonical {
            method: typed["method"].as_str().expect("typed method"),
            params,
        };
        let mut hash = Sha256::new();
        hash.update(b"tix-hid-intent-v1\0");
        hash.update(serde_json::to_vec(&canonical).expect("typed operations serialize"));
        hash.finalize().into()
    }
}

#[derive(Debug)]
pub struct DecodeError {
    pub operation_id: Option<String>,
    pub code: Code,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Frame {
    version: u64,
    operation_id: String,
    method: String,
    params: Value,
}

pub fn decode(bytes: &[u8]) -> Result<Request, DecodeError> {
    let invalid = || DecodeError {
        operation_id: None,
        code: Code::InvalidRequest,
    };
    if bytes.len() > MAX_FRAME {
        return Err(invalid());
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    let safe_id = value["operation_id"]
        .as_str()
        .filter(|value| id(value))
        .map(str::to_owned);
    let error = |code| DecodeError {
        operation_id: safe_id.clone(),
        code,
    };
    let frame: Frame = serde_json::from_value(value).map_err(|_| error(Code::InvalidRequest))?;
    if safe_id.is_none() {
        return Err(error(Code::InvalidRequest));
    }
    if frame.version != VERSION {
        return Err(error(Code::UnsupportedVersion));
    }
    if !METHODS.contains(&frame.method.as_str()) {
        return Err(error(Code::UnsupportedMethod));
    }
    if frame
        .params
        .as_object()
        .is_none_or(|params| params.values().any(Value::is_null))
    {
        return Err(error(Code::InvalidRequest));
    }
    let operation: Operation =
        serde_json::from_value(json!({"method":frame.method,"params":frame.params}))
            .map_err(|_| error(Code::InvalidRequest))?;
    if !operation.valid() {
        return Err(error(Code::InvalidRequest));
    }
    Ok(Request {
        method: frame.method,
        operation_id: frame.operation_id,
        operation,
    })
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Observation,
    Suggestion,
    Accepted,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(untagged)]
pub enum Outcome {
    Success { result: ResultBody },
    Failure { error: ErrorBody },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResultBody {
    pub kind: Kind,
    pub data: Value,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ErrorBody {
    pub code: Code,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Response {
    pub version: u64,
    pub operation_id: Option<String>,
    #[serde(flatten)]
    pub outcome: Outcome,
}

fn failure(code: Code) -> Outcome {
    Outcome::Failure {
        error: ErrorBody { code },
    }
}

fn success(kind: Kind, data: Value) -> Outcome {
    Outcome::Success {
        result: ResultBody { kind, data },
    }
}

fn response(operation_id: Option<String>, outcome: Outcome) -> Response {
    Response {
        version: VERSION,
        operation_id,
        outcome,
    }
}

/// A retry lookup either proves the outcome of the exact prior operation or
/// preserves uncertainty. Permission failures do not prove a prior rejection.
pub enum Reconciliation {
    Unknown,
    Settled(Result<Value, Code>),
}

/// Trusted controller inputs. Authentication and human consent must happen
/// independently of frame fields, ticket text and model/completion output.
pub trait Adapter {
    /// Advertise only operations the adapter can route.
    fn supports(&self, _method: &str) -> bool {
        true
    }
    fn authorized(&mut self, binding: &Binding, operation: &Operation) -> bool;
    /// Consume an unexpired, independently collected confirmation tied to this
    /// exact intent and key. Called only after the effect slot is reserved.
    fn consented(
        &mut self,
        binding: &Binding,
        key: &Key,
        intent: &[u8; 32],
        operation: &Operation,
    ) -> bool;
    /// Return observations or suggestions without authority to mutate.
    fn observe(&mut self, binding: &Binding, operation: &Operation) -> Result<Value, Code>;
    /// Enforce current scoped authority at the effect and report uncertainty
    /// unless the exact operation's outcome is established.
    fn perform(
        &mut self,
        binding: &Binding,
        key: &Key,
        operation: &Operation,
    ) -> Result<Value, Code>;
    /// Reconcile a prior uncertain effect, without executing it again.
    fn reconcile(&mut self, binding: &Binding, key: &Key, operation: &Operation) -> Reconciliation;
}

/// Supply the exact binding only after the HID session is authenticated.
pub fn dispatch(
    raw: &[u8],
    authenticated: Option<&Binding>,
    adapter: &mut impl Adapter,
    journal: &mut impl Journal,
) -> Response {
    let request = match decode(raw) {
        Ok(request) => request,
        Err(error) => return response(error.operation_id, failure(error.code)),
    };
    let outcome = authenticated.map_or_else(
        || failure(Code::Unauthenticated),
        |binding| run(&request, binding, adapter, journal),
    );
    response(Some(request.operation_id), outcome)
}

fn run(
    request: &Request,
    binding: &Binding,
    adapter: &mut impl Adapter,
    journal: &mut impl Journal,
) -> Outcome {
    let operation = &request.operation;
    if !adapter.authorized(binding, operation) {
        return failure(Code::Forbidden);
    }
    if !adapter.supports(&request.method) {
        return failure(Code::UnsupportedMethod);
    }
    let key = Key::new(binding, &request.operation_id);
    if matches!(operation, Operation::Capabilities {}) {
        let methods: Vec<_> = METHODS
            .iter()
            .copied()
            .filter(|method| adapter.supports(method))
            .collect();
        return success(Kind::Observation, json!({"methods":methods}));
    }
    if operation.kind() != Kind::Accepted {
        return classify(adapter.observe(binding, operation), operation.kind(), false);
    }
    let intent = request.intent_digest();
    match journal.lookup(&key, &intent) {
        Ok(Entry::Settled(result)) => return result,
        Ok(Entry::Pending) => {
            let Reconciliation::Settled(proof) = adapter.reconcile(binding, &key, operation) else {
                return failure(Code::OutcomeUnknown);
            };
            let result = classify(proof, Kind::Accepted, true);
            return settle(journal, &key, &intent, result);
        }
        Ok(Entry::Missing) => {}
        Err(code) => return failure(code),
    }
    if let Err(code) = journal.reserve(&key, &intent) {
        return failure(code);
    }
    if !adapter.consented(binding, &key, &intent, operation) {
        return match journal.release_unused(&key, &intent) {
            Ok(()) => failure(Code::ConsentRequired),
            Err(_) => failure(Code::OutcomeUnknown),
        };
    }
    let result = classify(
        adapter.perform(binding, &key, operation),
        Kind::Accepted,
        true,
    );
    settle(journal, &key, &intent, result)
}

fn classify(result: Result<Value, Code>, kind: Kind, effect: bool) -> Outcome {
    match result {
        Ok(data)
            if data.is_object()
                && serde_json::to_vec(&data).is_ok_and(|bytes| bytes.len() <= MAX_DATA) =>
        {
            success(kind, data)
        }
        Err(code @ (Code::InvalidRequest | Code::Forbidden | Code::Conflict)) if effect => {
            failure(code)
        }
        Ok(_) | Err(_) if effect => failure(Code::OutcomeUnknown),
        Ok(_) => failure(Code::Unavailable),
        Err(code) => failure(code),
    }
}

fn settle(journal: &mut impl Journal, key: &Key, intent: &[u8; 32], result: Outcome) -> Outcome {
    if result == failure(Code::OutcomeUnknown) {
        return result;
    }
    if journal.settle(key, intent, &result).is_err() {
        return failure(Code::OutcomeUnknown);
    }
    result
}
