use serde_json::Value;
use std::{
    io::{self, Read, Write},
    time::{Duration, Instant},
};

use crate::{AttemptFailure, CliError, Credentials, Request, failure, http_exchange, input_error};

pub(super) struct Reply {
    pub status: u16,
    pub body: Option<Value>,
}

/// A mutation is submitted once. The caller decides how to use signed
/// readback if this request leaves the effect unknown.
pub(super) fn once(
    request: Request,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Result<Reply, CliError> {
    const LIMIT: usize = 512 * 1024;
    let url = request.url(origin, project).map_err(input_error)?;
    let mut response = http_exchange(
        &request,
        &url,
        credentials,
        Some(Instant::now() + Duration::from_secs(10)),
        false,
    )
    .map_err(|error| match error {
        AttemptFailure::Terminal { error, .. } => error,
        AttemptFailure::Transient(error) => error.error,
    })?;
    let status = response.status().as_u16();
    let mut bytes = Vec::new();
    let body = if response
        .body_mut()
        .as_reader()
        .take(LIMIT as u64 + 1)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes.len() <= LIMIT
    {
        serde_json::from_slice(&bytes).ok()
    } else {
        None
    };
    Ok(Reply { status, body })
}

impl Reply {
    pub fn ok(self) -> Result<Value, CliError> {
        if !(200..300).contains(&self.status) {
            return Err(failure(format!("HTTP {}", self.status)));
        }
        self.body
            .ok_or_else(|| failure("missing or invalid JSON response"))
    }
}

pub(super) fn get(route: impl Into<String>) -> Request {
    Request::new(crate::Method::GET, route, None)
}

pub(super) fn print(value: &Value) -> Result<(), CliError> {
    writeln!(io::stdout().lock(), "{value}").map_err(failure)
}
