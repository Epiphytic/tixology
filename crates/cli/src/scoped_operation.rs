use serde_json::Value;
use std::{
    io::{self, Read, Write},
    time::{Duration, Instant},
};

use crate::{
    AttemptFailure, CliError, Credentials, Request, failure, http_exchange_tracked, input_error,
};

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
    classified(request, origin, project, credentials).map_err(|error| error.error)
}

pub(super) struct SendError {
    pub error: CliError,
    pub uncertain: bool,
}

pub(super) fn classified(
    request: Request,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> Result<Reply, SendError> {
    const LIMIT: usize = 512 * 1024;
    let url = request.url(origin, project).map_err(|error| SendError {
        error: input_error(error),
        uncertain: false,
    })?;
    let issued = std::cell::Cell::new(false);
    let mut response = http_exchange_tracked(
        &request,
        &url,
        credentials,
        Some(Instant::now() + Duration::from_secs(10)),
        false,
        &mut None,
        Some(&issued),
    )
    .map_err(|error| match error {
        AttemptFailure::Terminal { error, .. } => SendError {
            error,
            uncertain: issued.get(),
        },
        AttemptFailure::Transient(error) if error.not_sent => SendError {
            error: failure(format!("request could not be sent ({})", error.reason)),
            uncertain: false,
        },
        AttemptFailure::Transient(error) => SendError {
            error: error.error,
            uncertain: issued.get(),
        },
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
