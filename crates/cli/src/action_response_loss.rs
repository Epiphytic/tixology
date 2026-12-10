//! Subprocess entry points for the signed loopback action receipt fixture.

use super::*;

use std::{
    fs::{self, TryLockError},
    path::PathBuf,
    sync::OnceLock,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};

static LATCH: OnceLock<PathBuf> = OnceLock::new();

#[derive(Deserialize)]
struct Scope {
    origin: String,
    project: String,
    method: String,
    route: String,
    signer: String,
    generation: String,
    run_id: String,
    request_sha256: String,
    event_ids: Vec<String>,
    deadline_ms: u128,
}

/// Hold the per-fixture lock across the selected exchange and evidence write.
pub(super) struct Armed {
    _lock: File,
    directory: PathBuf,
    scope: Scope,
    started: Instant,
}

impl Armed {
    pub(super) fn select(
        request: &Request,
        url: &Url,
        credentials: &Credentials,
    ) -> std::result::Result<Option<Self>, AttemptFailure> {
        let Some(directory) = LATCH.get() else {
            return Ok(None);
        };
        let (origin, project) = loopback_target();
        let scope: Scope =
            serde_json::from_slice(&fs::read(directory.join("scope.json")).map_err(failure)?)
                .map_err(failure)?;
        if scope.origin != origin
            || scope.project != project
            || request.method != Method::POST
            || request.method.as_str() != scope.method
            || request.route != scope.route
            || !scope.route.starts_with("/tasks/")
            || !scope.route.ends_with("/actions")
            || request.url(&origin, &project).map_err(input_error)? != *url
            || !matches!(credentials, Credentials::Session(_))
            || credentials.public_key().map_err(failure)? != scope.signer
            || env::var("TIX_QA_VERIFIED_GENERATION").as_deref() != Ok(scope.generation.as_str())
        {
            return Ok(None);
        }
        let Some(body) = request
            .body
            .as_ref()
            .filter(|body| sha256(body) == scope.request_sha256)
        else {
            return Ok(None);
        };
        let batch: Value = serde_json::from_slice(body).map_err(failure)?;
        let events = batch["events"]
            .as_array()
            .ok_or_else(|| failure("expected action batch events"))?;
        if batch["run_id"] != scope.run_id
            || events.len() != scope.event_ids.len()
            || events.is_empty()
            || !events
                .iter()
                .zip(&scope.event_ids)
                .all(|(event, id)| event["type"] == "command_execution" && event["event_id"] == *id)
        {
            return Err(failure("action loss scope differs from the selected batch").into());
        }

        let lock = File::options()
            .read(true)
            .write(true)
            .open(directory.join("latch.lock"))
            .map_err(failure)?;
        match lock.try_lock() {
            Ok(()) => (),
            Err(TryLockError::WouldBlock) => return Err(response_lost()),
            Err(TryLockError::Error(error)) => return Err(failure(error).into()),
        }
        if SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(failure)?
            .as_millis()
            >= scope.deadline_ms
        {
            return Err(failure("action response loss rendezvous expired").into());
        }
        if directory.join("lost.json").try_exists().map_err(failure)? {
            if directory.join("released").try_exists().map_err(failure)? {
                return Ok(None);
            }
            return Err(response_lost());
        }
        Ok(Some(Self {
            _lock: lock,
            directory: directory.clone(),
            scope,
            started: Instant::now(),
        }))
    }

    pub(super) fn discard(
        self,
        response: &mut HttpResponse,
    ) -> std::result::Result<(), AttemptFailure> {
        if !response.status().is_success() {
            return Ok(());
        }
        let raw = Zeroizing::new(http_bytes(response)?);
        let receipt: Value = serde_json::from_slice(&raw).map_err(failure)?;
        let rows = receipt["receipts"]
            .as_array()
            .ok_or_else(|| failure("expected action receipt rows"))?;
        if rows.len() != self.scope.event_ids.len()
            || !rows.iter().zip(&self.scope.event_ids).all(|(row, id)| {
                row["event_id"] == *id
                    && row["cursor"].as_str().is_some_and(|cursor| {
                        cursor.len() == 32
                            && cursor
                                .bytes()
                                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                    })
                    && row.as_object().is_some_and(|object| object.len() == 2)
            })
            || !receipt.as_object().is_some_and(|object| object.len() == 1)
        {
            return Err(failure("action response does not identify the selected batch").into());
        }

        let mut evidence = tempfile::NamedTempFile::new_in(&self.directory).map_err(failure)?;
        serde_json::to_writer(
            evidence.as_file_mut(),
            &json!({
                "generation": self.scope.generation,
                "run_id": self.scope.run_id,
                "request_sha256": self.scope.request_sha256,
                "receipt_sha256": sha256(&raw),
                "receipt": receipt,
                "response_ms": self.started.elapsed().as_millis(),
            }),
        )
        .map_err(failure)?;
        evidence
            .persist_noclobber(self.directory.join("lost.json"))
            .map_err(|error| failure(error.error))?;
        Err(response_lost())
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn response_lost() -> AttemptFailure {
    http_transport_error(
        io::Error::new(
            io::ErrorKind::ConnectionReset,
            "fixture withheld action receipt",
        )
        .into(),
        true,
    )
}

fn loopback_target() -> (String, String) {
    let origin = env::var("TIXOLOGY_ORIGIN").unwrap();
    let project = env::var("TIXOLOGY_PROJECT").unwrap();
    let (_, url) = canonical_origin(&origin).unwrap();
    assert_eq!(url.scheme(), "http");
    assert_eq!(url.host_str(), Some("127.0.0.1"));
    assert!(url.port().is_some());
    assert_eq!(project, "dashboard-command-fixture");
    (origin, project)
}

#[test]
#[ignore = "subprocess for qa/test_action_response_loss.py"]
fn fixture_broker() {
    let (origin, project) = loopback_target();
    let command: Vec<std::ffi::OsString> =
        serde_json::from_str::<Vec<String>>(&env::var("TIX_QA_BROKER_COMMAND").unwrap())
            .unwrap()
            .into_iter()
            .map(Into::into)
            .collect();
    session::run(
        &command,
        session::Launch {
            profile: keystore::DEFAULT_PROFILE,
            supplied_profile: None,
            explicit_selection: false,
            identity_file: None,
            site: None,
            target: session::Target::new(Some(&origin), Some(&project)).unwrap(),
            attended_recovery: false,
        },
        &Credentials::Nostr(Zeroizing::new(format!("{:064x}", 2))),
    )
    .unwrap();
}

#[test]
#[ignore = "subprocess for qa/test_action_response_loss.py"]
fn fixture_request() {
    let (origin, project) = loopback_target();
    assert!(session::active());
    if let Some(directory) = env::var_os("TIX_QA_ACTION_LOSS") {
        LATCH.set(directory.into()).unwrap();
    }
    let route = env::var("TIX_QA_ACTION_ROUTE").unwrap();
    let options = Options::try_parse_from([
        "tixology",
        "--origin",
        &origin,
        "--project",
        &project,
        "request",
        "POST",
        &route,
        "--json",
        "-",
    ])
    .unwrap();
    recovery_budget::initialize();
    let code = match run(options, false, false) {
        Ok(()) => 0,
        Err((code, error)) => {
            eprintln!("tixology: {error}");
            code
        }
    };
    // Exit before libtest appends its summary to the product CLI output.
    std::process::exit(i32::from(code));
}
