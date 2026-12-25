//! Session-scoped OpenCode V2 loopback controller matching
//! `integrations/agent-turn/scripts/opencode_adapter.py`.

use std::{
    collections::{BTreeSet, VecDeque},
    fmt,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::Mutex,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use tixology_plugin_sdk::{PluginError, PluginErrorKind};
use url::Url;

use crate::preflight::validate_opencode_server_url;

pub const EXIT_UNCONFIRMED: i32 = 78;
const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PAGES: usize = 8;

/// Secret wrapper that redacts its content in `Debug` and `Display` and never
/// implements `Serialize`.
#[derive(Clone, PartialEq, Eq)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenCodeError {
    RecoveryHold(String),
    UnconfirmedExit(String),
}

impl fmt::Display for OpenCodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RecoveryHold(msg) | Self::UnconfirmedExit(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for OpenCodeError {}

impl From<OpenCodeError> for PluginError {
    fn from(err: OpenCodeError) -> Self {
        match err {
            OpenCodeError::RecoveryHold(msg) => {
                PluginError::new(PluginErrorKind::Lifecycle, "opencode_recovery_hold", msg)
            }
            OpenCodeError::UnconfirmedExit(msg) => {
                PluginError::new(PluginErrorKind::Lifecycle, "opencode_unconfirmed_exit", msg)
            }
        }
    }
}

pub trait OpenCodeTransport {
    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<Option<Value>, OpenCodeError>;
}

/// Real HTTP/1.1 loopback transport strictly locked to `http://127.0.0.1:<port>`
/// with Basic auth (`opencode:<password>`) and a hard 2 MiB response cap.
pub struct LoopbackHttpTransport {
    url: Url,
    addr: SocketAddr,
    auth_header: RedactedSecret,
}

impl fmt::Debug for LoopbackHttpTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LoopbackHttpTransport")
            .field("addr", &self.addr)
            .field("auth_header", &self.auth_header)
            .finish()
    }
}

impl LoopbackHttpTransport {
    pub fn new(server_url: &str, password: RedactedSecret) -> Result<Self, OpenCodeError> {
        if password.expose().is_empty() {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode requires a non-empty loopback password".to_owned(),
            ));
        }
        let url = validate_opencode_server_url(server_url)
            .map_err(|e| OpenCodeError::RecoveryHold(e.message))?;
        let port = url.port().ok_or_else(|| {
            OpenCodeError::RecoveryHold("OpenCode server URL is missing a port".to_owned())
        })?;
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let token = STANDARD.encode(format!("opencode:{}", password.expose()));
        Ok(Self {
            url,
            addr,
            auth_header: RedactedSecret::new(format!("Basic {token}")),
        })
    }

    pub fn server_url(&self) -> &str {
        self.url.as_str()
    }
}

impl OpenCodeTransport for LoopbackHttpTransport {
    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        timeout: Duration,
    ) -> Result<Option<Value>, OpenCodeError> {
        if !path.starts_with('/') || path.contains('\r') || path.contains('\n') {
            return Err(OpenCodeError::RecoveryHold(
                "invalid OpenCode request path".to_owned(),
            ));
        }
        let timeout = timeout.max(Duration::from_millis(50));
        let deadline = Instant::now() + timeout;
        let remaining_or_err = || -> Result<Duration, OpenCodeError> {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(OpenCodeError::RecoveryHold(
                    "OpenCode HTTP request timed out".to_owned(),
                ));
            }
            Ok(rem)
        };
        let mut stream =
            TcpStream::connect_timeout(&self.addr, remaining_or_err()?).map_err(|_| {
                OpenCodeError::RecoveryHold("OpenCode loopback connection failed".to_owned())
            })?;
        let _ = stream.set_write_timeout(Some(remaining_or_err()?));

        let payload = match body {
            Some(v) => serde_json::to_vec(v).map_err(|_| {
                OpenCodeError::RecoveryHold("failed to encode OpenCode request body".to_owned())
            })?,
            None => Vec::new(),
        };
        let head = if body.is_some() {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                self.addr,
                self.auth_header.expose(),
                payload.len()
            )
        } else {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: {}\r\nConnection: close\r\n\r\n",
                self.addr,
                self.auth_header.expose(),
            )
        };
        let write_all_deadline = |s: &mut TcpStream, data: &[u8]| -> Result<(), OpenCodeError> {
            const WRITE_CHUNK: usize = 64 * 1024;
            let mut offset = 0usize;
            while offset < data.len() {
                let rem = remaining_or_err()?;
                let _ = s.set_write_timeout(Some(rem));
                let end = (offset + WRITE_CHUNK).min(data.len());
                match s.write(&data[offset..end]) {
                    Ok(0) => {
                        return Err(OpenCodeError::RecoveryHold(
                            "failed to send OpenCode HTTP request".to_owned(),
                        ));
                    }
                    Ok(n) => offset += n,
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => {
                        return Err(OpenCodeError::RecoveryHold(
                            "failed to send OpenCode HTTP request".to_owned(),
                        ));
                    }
                }
            }
            Ok(())
        };
        write_all_deadline(&mut stream, head.as_bytes())?;
        write_all_deadline(&mut stream, &payload)?;
        let _ = stream.set_write_timeout(Some(remaining_or_err()?));
        stream.flush().map_err(|_| {
            OpenCodeError::RecoveryHold("failed to send OpenCode HTTP request".to_owned())
        })?;

        let mut raw = Vec::new();
        let cap = MAX_RESPONSE_BYTES + 64 * 1024 + 1;
        let mut chunk = [0u8; 8192];
        loop {
            let rem = remaining_or_err()?;
            let _ = stream.set_read_timeout(Some(rem));
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    let take = n.min(cap.saturating_sub(raw.len()));
                    raw.extend_from_slice(&chunk[..take]);
                    if raw.len() >= cap {
                        return Err(OpenCodeError::RecoveryHold(
                            "OpenCode acknowledgment exceeded 2 MiB".to_owned(),
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    return Err(OpenCodeError::RecoveryHold(
                        "failed to read OpenCode HTTP response".to_owned(),
                    ));
                }
            }
        }

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                OpenCodeError::RecoveryHold("malformed OpenCode HTTP response".to_owned())
            })?;
        let header_text = std::str::from_utf8(&raw[..header_end]).map_err(|_| {
            OpenCodeError::RecoveryHold("non-UTF-8 OpenCode HTTP headers".to_owned())
        })?;
        let mut lines = header_text.split("\r\n");
        let status_line = lines.next().unwrap_or("");
        let status_code: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| {
                OpenCodeError::RecoveryHold("invalid OpenCode HTTP status line".to_owned())
            })?;
        if !matches!(status_code, 200 | 204) {
            return Err(OpenCodeError::RecoveryHold(format!(
                "OpenCode returned HTTP {status_code} for {path}"
            )));
        }

        let mut is_chunked = false;
        let mut content_length: Option<usize> = None;
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim().to_ascii_lowercase();
                if key == "transfer-encoding" && val.contains("chunked") {
                    is_chunked = true;
                } else if key == "content-length" {
                    content_length = val.parse().ok();
                }
            }
        }
        let body_raw = &raw[header_end + 4..];
        let decoded = if is_chunked {
            decode_chunked_body(body_raw)?
        } else if let Some(len) = content_length {
            if len > MAX_RESPONSE_BYTES || body_raw.len() < len {
                return Err(OpenCodeError::RecoveryHold(
                    "OpenCode response body length mismatch or exceeded 2 MiB".to_owned(),
                ));
            }
            body_raw[..len].to_vec()
        } else {
            body_raw.to_vec()
        };
        if decoded.len() > MAX_RESPONSE_BYTES {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode acknowledgment exceeded 2 MiB".to_owned(),
            ));
        }
        if decoded.is_empty() {
            return Ok(None);
        }
        let parsed: Value = serde_json::from_slice(&decoded).map_err(|_| {
            OpenCodeError::RecoveryHold("OpenCode returned invalid JSON body".to_owned())
        })?;
        Ok(Some(parsed))
    }
}

fn decode_chunked_body(mut input: &[u8]) -> Result<Vec<u8>, OpenCodeError> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err(OpenCodeError::RecoveryHold(
                "truncated chunked OpenCode response".to_owned(),
            ));
        };
        let size_line = std::str::from_utf8(&input[..pos])
            .map_err(|_| OpenCodeError::RecoveryHold("invalid chunk size encoding".to_owned()))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| OpenCodeError::RecoveryHold("invalid chunk size".to_owned()))?;
        input = &input[pos + 2..];
        if size == 0 {
            return Ok(out);
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BYTES || input.len() < size + 2 {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode chunked body exceeded 2 MiB or truncated".to_owned(),
            ));
        }
        out.extend_from_slice(&input[..size]);
        input = &input[size + 2..];
    }
}

fn is_valid_prefixed_id(value: &str, prefix: &str) -> bool {
    let Some(rest) = value.strip_prefix(prefix) else {
        return false;
    };
    (1..=80).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push_str(&format!("{b:02X}"));
        }
    }
    out
}

pub struct OpenCodeSession<T: OpenCodeTransport> {
    session: String,
    base: String,
    transport: T,
    timeout: Duration,
    stop: Option<String>,
    held: bool,
    idle: Option<String>,
    reset: Option<String>,
}

impl<T: OpenCodeTransport> OpenCodeSession<T> {
    pub fn new(
        session: impl Into<String>,
        transport: T,
        timeout: Duration,
    ) -> Result<Self, OpenCodeError> {
        let session = session.into();
        if !is_valid_prefixed_id(&session, "ses_") {
            return Err(OpenCodeError::RecoveryHold(
                "invalid OpenCode session identity".to_owned(),
            ));
        }
        let base = format!("/api/session/{session}");
        Ok(Self {
            session,
            base,
            transport,
            timeout,
            stop: None,
            held: false,
            idle: None,
            reset: None,
        })
    }

    pub fn session_id(&self) -> &str {
        &self.session
    }

    pub fn stop_id(&self) -> Option<&str> {
        self.stop.as_deref()
    }

    pub fn reset_id(&self) -> Option<&str> {
        self.reset.as_deref()
    }

    fn acknowledged_item(
        &mut self,
        route: &str,
        payload: &Value,
        kind: &str,
    ) -> Result<String, OpenCodeError> {
        let resp = self
            .transport
            .request(
                "POST",
                &format!("{}/{route}", self.base),
                Some(payload),
                self.timeout,
            )?
            .ok_or_else(|| OpenCodeError::RecoveryHold(format!("empty OpenCode {kind} receipt")))?;
        let reply = resp
            .get("data")
            .and_then(Value::as_object)
            .ok_or_else(|| OpenCodeError::RecoveryHold(format!("missing OpenCode {kind} data")))?;
        let item = reply.get("id").and_then(Value::as_str).ok_or_else(|| {
            OpenCodeError::RecoveryHold(format!("invalid OpenCode {kind} admission receipt"))
        })?;
        if reply.get("sessionID").and_then(Value::as_str) != Some(self.session.as_str())
            || reply.get("type").and_then(Value::as_str) != Some(kind)
            || !is_valid_prefixed_id(item, "msg_")
        {
            return Err(OpenCodeError::RecoveryHold(format!(
                "invalid OpenCode {kind} admission receipt"
            )));
        }
        Ok(item.to_owned())
    }

    pub fn messages(&mut self, timeout: Duration) -> Result<Vec<Value>, OpenCodeError> {
        let deadline = Instant::now() + timeout;
        let route = format!("{}/message?limit=100", self.base);
        let mut query = "&order=asc".to_owned();
        let mut seen = BTreeSet::new();
        let mut messages = Vec::new();
        for _ in 0..MAX_PAGES {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let remaining = deadline - now;
            let page = self
                .transport
                .request("GET", &format!("{route}{query}"), None, remaining)?
                .ok_or_else(|| {
                    OpenCodeError::RecoveryHold("empty OpenCode transcript page".to_owned())
                })?;
            let records = page.get("data").and_then(Value::as_array).ok_or_else(|| {
                OpenCodeError::RecoveryHold("invalid OpenCode transcript data".to_owned())
            })?;
            messages.extend(records.iter().cloned());
            let cursor = page
                .get("cursor")
                .and_then(|c| c.get("next"))
                .and_then(Value::as_str);
            if records.is_empty() || cursor.is_none() || cursor == Some("") {
                return Ok(messages);
            }
            let cursor_str = cursor.unwrap();
            if !seen.insert(cursor_str.to_owned()) {
                return Err(OpenCodeError::RecoveryHold(
                    "OpenCode transcript cursor failed to advance".to_owned(),
                ));
            }
            query = format!("&cursor={}", pct_encode(cursor_str));
        }
        Err(OpenCodeError::RecoveryHold(
            "OpenCode transcript exceeds the acknowledgment window".to_owned(),
        ))
    }

    fn verify_empty_inbox(&mut self) -> Result<(), OpenCodeError> {
        let resp = self
            .transport
            .request("GET", &format!("{}/inbox", self.base), None, self.timeout)?
            .ok_or_else(|| OpenCodeError::RecoveryHold("empty OpenCode inbox reply".to_owned()))?;
        let items = resp.get("data").and_then(Value::as_array).ok_or_else(|| {
            OpenCodeError::RecoveryHold("invalid OpenCode inbox reply".to_owned())
        })?;
        if !items.is_empty() {
            return Err(OpenCodeError::RecoveryHold(
                "another OpenCode operation is queued".to_owned(),
            ));
        }
        Ok(())
    }

    fn durable(
        &mut self,
        item: &str,
        completed: impl Fn(&Self, &[Value], usize) -> Result<bool, OpenCodeError>,
    ) -> Result<Vec<Value>, OpenCodeError> {
        let deadline = Instant::now() + self.timeout;
        self.transport.request(
            "POST",
            &format!("/api/experimental/session/{}/wait", self.session),
            Some(&json!({})),
            self.timeout,
        )?;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let messages = self.messages(remaining)?;
            for (idx, msg) in messages.iter().enumerate() {
                if msg.get("id").and_then(Value::as_str) == Some(item) {
                    if completed(self, &messages, idx)? {
                        return Ok(messages);
                    }
                    break;
                }
            }
            let sleep_for =
                Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now()));
            if !sleep_for.is_zero() {
                std::thread::sleep(sleep_for);
            }
        }
        Err(OpenCodeError::RecoveryHold(
            "OpenCode did not acknowledge the exact queued operation".to_owned(),
        ))
    }

    fn compaction_after_stop(
        &self,
        messages: &[Value],
        index: usize,
    ) -> Result<bool, OpenCodeError> {
        if index == 0
            || messages[index - 1].get("id").and_then(Value::as_str) != self.idle.as_deref()
        {
            return Err(OpenCodeError::RecoveryHold(
                "another operation intervened before the OpenCode compaction".to_owned(),
            ));
        }
        if messages[index + 1..]
            .iter()
            .any(|row| row.get("type").and_then(Value::as_str) != Some("idle"))
        {
            return Err(OpenCodeError::RecoveryHold(
                "another operation intervened after the OpenCode compaction".to_owned(),
            ));
        }
        completed_compaction(&messages[index])
    }

    pub fn prompt(&mut self, text: &str) -> Result<String, OpenCodeError> {
        if self.stop.is_some() || self.held {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode continuation is held until the exact Stop is compacted".to_owned(),
            ));
        }
        self.held = true;
        if let Some(reset_id) = self.reset.clone() {
            let messages = self.messages(self.timeout)?;
            let mut found = false;
            for (idx, row) in messages.iter().enumerate() {
                if row.get("id").and_then(Value::as_str) == Some(reset_id.as_str())
                    && self.compaction_after_stop(&messages, idx)?
                {
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(OpenCodeError::RecoveryHold(
                    "OpenCode compaction acknowledgment disappeared".to_owned(),
                ));
            }
            self.verify_empty_inbox()?;
        }
        let item = self.acknowledged_item("prompt", &json!({ "text": text }), "user")?;
        let messages = self.durable(&item, |_s, msgs, idx| completed_turn(msgs, idx))?;
        self.idle = messages
            .last()
            .and_then(|m| m.get("id"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        self.stop = Some(item.clone());
        self.held = false;
        self.reset = None;
        Ok(item)
    }

    pub fn compact(&mut self, acknowledged_stop: &str) -> Result<String, OpenCodeError> {
        if self.held || self.stop.as_deref() != Some(acknowledged_stop) {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode compaction requires the exact acknowledged Stop".to_owned(),
            ));
        }
        self.held = true;
        let item = self.acknowledged_item("compact", &json!({}), "compaction")?;
        self.durable(&item, |s, msgs, idx| s.compaction_after_stop(msgs, idx))?;
        self.verify_empty_inbox()?;
        self.stop = None;
        self.held = false;
        self.reset = Some(item.clone());
        Ok(item)
    }

    pub fn interrupt(&mut self) -> Result<(), OpenCodeError> {
        let result = self
            .transport
            .request(
                "POST",
                &format!("{}/interrupt", self.base),
                Some(&json!({})),
                Duration::from_secs(5),
            )?
            .ok_or_else(|| {
                OpenCodeError::RecoveryHold(
                    "OpenCode returned an invalid interruption acknowledgment".to_owned(),
                )
            })?;
        if result.get("interrupted").and_then(Value::as_bool).is_none() {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode returned an invalid interruption acknowledgment".to_owned(),
            ));
        }
        let wait = self.transport.request(
            "POST",
            &format!("/api/experimental/session/{}/wait", self.session),
            Some(&json!({})),
            Duration::from_secs(5),
        )?;
        if wait.is_some() {
            return Err(OpenCodeError::RecoveryHold(
                "OpenCode returned an invalid idle acknowledgment".to_owned(),
            ));
        }
        Ok(())
    }

    pub fn delete_session(&mut self) -> Result<(), OpenCodeError> {
        let _ = self
            .transport
            .request("DELETE", &self.base, None, Duration::from_secs(5))?;
        Ok(())
    }
}

pub fn completed_turn(messages: &[Value], index: usize) -> Result<bool, OpenCodeError> {
    if messages[index].get("type").and_then(Value::as_str) != Some("user") {
        return Err(OpenCodeError::RecoveryHold(
            "OpenCode Stop identity is not a user turn".to_owned(),
        ));
    }
    let following = &messages[index + 1..];
    if following.is_empty() {
        return Ok(false);
    }
    if following
        .iter()
        .any(|r| r.get("type").and_then(Value::as_str) == Some("user"))
    {
        return Err(OpenCodeError::RecoveryHold(
            "another user turn intervened before OpenCode Stop".to_owned(),
        ));
    }
    let last = &following[following.len() - 1];
    if last.get("type").and_then(Value::as_str) != Some("idle") {
        return Ok(false);
    }
    if last.get("outcome").and_then(Value::as_str) != Some("succeeded") {
        return Err(OpenCodeError::RecoveryHold(
            "OpenCode execution ended without an acknowledged Stop".to_owned(),
        ));
    }
    let assistant = following
        .iter()
        .rev()
        .find(|p| p.get("type").and_then(Value::as_str) == Some("assistant"));
    let Some(assistant) = assistant else {
        return Err(OpenCodeError::RecoveryHold(
            "OpenCode idle transition has no completed final assistant step".to_owned(),
        ));
    };
    if assistant.get("finish").and_then(Value::as_str) != Some("stop")
        || assistant.pointer("/time/completed").is_none_or(|v| {
            v.is_null() || v == &Value::Bool(false) || v == &json!(0) || v == &json!("")
        })
    {
        return Err(OpenCodeError::RecoveryHold(
            "OpenCode idle transition has no completed final assistant step".to_owned(),
        ));
    }
    Ok(true)
}

pub fn completed_compaction(message: &Value) -> Result<bool, OpenCodeError> {
    if message.get("type").and_then(Value::as_str) != Some("compaction") {
        return Err(OpenCodeError::RecoveryHold(
            "OpenCode reset identity is not a compaction".to_owned(),
        ));
    }
    let status = message.get("status").and_then(Value::as_str);
    if status == Some("failed") {
        return Err(OpenCodeError::RecoveryHold(
            "OpenCode rejected the exact compaction request".to_owned(),
        ));
    }
    Ok(status == Some("completed"))
}

/// Deterministic mock transport for unit tests.
#[derive(Default)]
pub struct MockOpenCodeTransport {
    responses: Mutex<VecDeque<Result<Option<Value>, OpenCodeError>>>,
    calls: Mutex<Vec<(String, String, Option<Value>)>>,
}

impl MockOpenCodeTransport {
    pub fn new(responses: Vec<Result<Option<Value>, OpenCodeError>>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn calls(&self) -> Vec<(String, String, Option<Value>)> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl OpenCodeTransport for MockOpenCodeTransport {
    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&Value>,
        _timeout: Duration,
    ) -> Result<Option<Value>, OpenCodeError> {
        self.calls.lock().unwrap_or_else(|e| e.into_inner()).push((
            method.to_owned(),
            path.to_owned(),
            body.cloned(),
        ));
        self.responses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pop_front()
            .unwrap_or_else(|| {
                Err(OpenCodeError::RecoveryHold(
                    "no mock OpenCode response queued".to_owned(),
                ))
            })
    }
}
