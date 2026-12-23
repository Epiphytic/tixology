use std::{
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    time::{Duration, Instant, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ureq::http::Method;
use zeroize::Zeroizing;

use crate::{CliError, Credentials, Request, Result, failure, http_exchange, input_error};

const MAX_SOURCE: usize = 8 * 1024 * 1024;
const CHUNK: usize = 1024 * 1024;
const MAX_TRANSCRIPT: usize = 128 * 1024;
const FIXTURE: &[u8] = b"tixology/synthetic-transcript/v1";

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Print the digest to configure for the synthetic offline adapter
    FixtureDigest,
    /// View the project's local transcription policy
    Policy,
    /// Set or revoke consent on a source artifact you own
    Consent {
        artifact: String,
        #[arg(long, conflicts_with = "revoke", required_unless_present = "revoke")]
        allow: bool,
        #[arg(long)]
        revoke: bool,
    },
    /// Reserve a job for a consented source
    Start {
        artifact: String,
        #[arg(long)]
        language: String,
    },
    /// View the state of a job you own
    Status { job: String },
    /// Restart a failed, cancelled, or superseded job with current consent
    Restart { job: String },
    /// Cancel an unpublished job and fence the active attempt
    Cancel { job: String },
    /// Claim a job, run an explicitly selected local adapter, and publish
    Run {
        job: String,
        /// Trusted local executable matching the configured engine digest
        #[arg(long, conflicts_with = "fixture", required_unless_present = "fixture")]
        adapter: Option<PathBuf>,
        /// Use the explicit synthetic test adapter
        #[arg(long)]
        fixture: bool,
    },
    /// Read the protected transcript JSON from its artifact
    Read { artifact: String },
}

#[derive(Deserialize)]
struct Claim {
    generation: i64,
    lease_until: i64,
    engine_digest: String,
    transcript_id: String,
    language: String,
    source: Source,
}

#[derive(Deserialize)]
struct Source {
    id: String,
    sha256: String,
    size: usize,
    duration_ms: u64,
    media_type: String,
    streamed: bool,
}

struct Connection<'a> {
    origin: &'a str,
    project: &'a str,
    credentials: &'a Credentials,
}

fn id(value: &str) -> Result<&str> {
    if value.len() == 32
        && value
            .bytes()
            .all(|byte| matches!(byte,b'0'..=b'9'|b'a'..=b'f'))
    {
        Ok(value)
    } else {
        Err("invalid artifact or transcription job identifier".into())
    }
}

pub(crate) fn fixture_digest() -> String {
    hex::encode(Sha256::digest(FIXTURE))
}

impl Connection<'_> {
    fn bytes(&self, request: Request, limit: usize) -> Result<Vec<u8>> {
        let url = request.url(self.origin, self.project)?;
        let mut response = http_exchange(
            &request,
            &url,
            self.credentials,
            Some(Instant::now() + Duration::from_secs(15)),
            false,
        )
        .map_err(|_| "local transcription project request failed")?;
        if !response.status().is_success() {
            // A provider response can contain user-controlled text. Report the
            // status without forwarding it to a worker log.
            return Err(format!(
                "transcription request returned HTTP {}",
                response.status().as_u16()
            )
            .into());
        }
        let mut bytes = Vec::new();
        response
            .body_mut()
            .as_reader()
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err("transcription reply exceeds byte limit".into());
        }
        Ok(bytes)
    }

    fn json(&self, request: Request, limit: usize) -> Result<Value> {
        Ok(serde_json::from_slice(&self.bytes(request, limit)?)?)
    }

    fn artifact_bytes(&self, artifact: &str, limit: usize) -> Result<Vec<u8>> {
        let route = format!("/artifacts/{}/bytes", id(artifact)?);
        let encoded = self.json(
            Request::new(Method::GET, route, None),
            limit.div_ceil(3) * 4 + 256,
        )?;
        let Some(content) = encoded["data"].as_str() else {
            return Err("invalid artifact byte response".into());
        };
        let bytes = STANDARD.decode(content)?;
        if bytes.len() > limit {
            return Err("artifact exceeds transcription byte limit".into());
        }
        Ok(bytes)
    }

    fn source(&self, source: &Source) -> Result<Zeroizing<Vec<u8>>> {
        id(&source.id)?;
        if source.size == 0
            || source.size > MAX_SOURCE
            || !matches!(source.media_type.as_str(), "audio/wav" | "video/mp4")
        {
            return Err("excessive or unsupported transcription source".into());
        }
        let mut bytes = Zeroizing::new(Vec::new());
        if source.streamed {
            for chunk in 0..source.size.div_ceil(CHUNK) {
                let route = format!("/artifacts/{}/chunks/{chunk}", source.id);
                let limit = (source.size - bytes.len()).min(CHUNK);
                let received =
                    Zeroizing::new(self.bytes(Request::new(Method::GET, route, None), limit)?);
                if received.len() != limit {
                    return Err("transcription source chunk size changed".into());
                }
                bytes.extend_from_slice(&received);
            }
        } else {
            *bytes = self.artifact_bytes(&source.id, source.size)?;
        }
        if bytes.len() != source.size || hex::encode(Sha256::digest(&bytes)) != source.sha256 {
            return Err("transcription source failed digest verification".into());
        }
        Ok(bytes)
    }

    fn execute(&self, job: &str, adapter: Option<&Path>, fixture: bool) -> Result<Value> {
        let route = format!("/transcription/jobs/{}", id(job)?);
        // Check the selected local engine before taking the lease.
        let status = self.json(Request::new(Method::GET, &route, None), 64 * 1024)?;
        let adapter = match (adapter, fixture) {
            (Some(path), false) => Some(VerifiedAdapter::copy(path)?),
            (None, true) => None,
            _ => return Err("select one local transcription adapter".into()),
        };
        let selected = adapter
            .as_ref()
            .map_or_else(fixture_digest, |adapter| adapter.digest.clone());
        if status["engine_digest"] != selected {
            return Err("local adapter does not match the transcription policy".into());
        }
        let claim: Claim = serde_json::from_value(self.json(
            Request::post(format!("{route}/claim"), json!({})),
            64 * 1024,
        )?)?;
        let result = (|| {
            if claim.engine_digest != selected {
                return Err("transcription attempt engine changed".into());
            }
            let bytes = self.source(&claim.source)?;
            self.json(
                Request::post(
                    format!("{route}/check"),
                    json!({"generation":claim.generation}),
                ),
                64 * 1024,
            )?;
            let output = match &adapter {
                Some(adapter) => local(adapter, &bytes, &claim)?,
                None => json!({"segments":[{"start_ms":0,"end_ms":claim.source.duration_ms,
                    "text":"Synthetic transcript from offline fixture."}]}),
            };
            let target = format!("/artifacts/{}", id(&claim.transcript_id)?);
            self.json(Request::new(Method::PUT, target, Some(serde_json::to_vec(&json!({
                "data": STANDARD.encode(serde_json::to_vec(&output)?),
                "media_type":"application/json","provenance":"local-transcription","retention_policy":"inherit",
                "transcription":{"job":job,"generation":claim.generation},
            }))?)), 64*1024)
        })();
        if result.is_err() {
            let _ = self.json(
                Request::post(
                    format!("{route}/fail"),
                    json!({"generation":claim.generation}),
                ),
                64 * 1024,
            );
        }
        result
    }
}

struct VerifiedAdapter {
    directory: tempfile::TempDir,
    path: PathBuf,
    digest: String,
}

impl VerifiedAdapter {
    fn copy(path: &Path) -> Result<Self> {
        const MAX_EXECUTABLE: u64 = 64 * 1024 * 1024;
        if !path.is_absolute() {
            return Err(
                "transcription adapter must be an absolute path to a regular executable".into(),
            );
        }
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NONBLOCK);
        }
        let source = options.open(path)?;
        let metadata = source.metadata()?;
        if !metadata.is_file() || metadata.len() > MAX_EXECUTABLE {
            return Err(
                "transcription adapter must be a regular file within the executable byte limit"
                    .into(),
            );
        }
        let directory = tempfile::tempdir()?;
        let mut copy = tempfile::NamedTempFile::new_in(directory.path())?;
        let mut bounded = source.take(MAX_EXECUTABLE + 1);
        let mut buffer = [0; 8192];
        let mut hash = Sha256::new();
        loop {
            let count = bounded.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            if bounded.limit() == 0 {
                return Err("transcription adapter exceeds executable byte limit".into());
            }
            copy.write_all(&buffer[..count])?;
            hash.update(&buffer[..count]);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            copy.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o500))?;
        }
        let path = directory.path().join(if cfg!(windows) {
            "adapter.exe"
        } else {
            "adapter"
        });
        copy.persist(&path)?;
        Ok(Self {
            directory,
            path,
            digest: hex::encode(hash.finalize()),
        })
    }
}

struct RunningAdapter(Option<std::process::Child>);

impl RunningAdapter {
    fn stop(&mut self) {
        if let Some(mut child) = self.0.take() {
            #[cfg(unix)]
            // The adapter was spawned into its own process group.
            unsafe {
                libc::kill(-(child.id() as i32), libc::SIGKILL);
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for RunningAdapter {
    fn drop(&mut self) {
        self.stop();
    }
}

fn local(adapter: &VerifiedAdapter, bytes: &[u8], claim: &Claim) -> Result<Value> {
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)?
        .as_secs_f64();
    let seconds = claim.lease_until as f64 - now;
    if seconds <= 0.0 {
        return Err("transcription lease expired".into());
    }
    let deadline = Instant::now() + Duration::from_secs_f64(seconds.min(1800.0));
    let directory = &adapter.directory;
    // An anonymous, private file avoids a pipe deadlock when the adapter
    // produces output before it has consumed all of its input.
    let mut source = tempfile::tempfile_in(directory.path())?;
    source.write_all(bytes)?;
    source.rewind()?;
    let mut program = Process::new(&adapter.path);
    program
        .env_clear()
        .current_dir(directory.path())
        .arg("--media-type")
        .arg(&claim.source.media_type)
        .arg("--language")
        .arg(&claim.language)
        .stdin(Stdio::from(source))
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        program.process_group(0);
    }
    #[cfg(unix)]
    let _signals = crate::session::SignalHandler::install().map_err(|(_, error)| error)?;
    let mut child = RunningAdapter(Some(program.spawn()?));
    let output = child
        .0
        .as_mut()
        .and_then(|child| child.stdout.take())
        .ok_or("local adapter output unavailable")?;
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = std::thread::spawn(move || {
        let mut bytes = Zeroizing::new(Vec::new());
        let result = output
            .take(MAX_TRANSCRIPT as u64 + 1)
            .read_to_end(&mut bytes);
        let _ = sender.send(result.map(|_| bytes));
    });
    loop {
        let interrupted = {
            #[cfg(unix)]
            {
                crate::session::SignalHandler::interrupted()
            }
            #[cfg(not(unix))]
            {
                false
            }
        };
        if interrupted || Instant::now() >= deadline {
            child.stop();
            if receiver.recv_timeout(Duration::from_secs(1)).is_ok() {
                let _ = reader.join();
            }
            return Err(if interrupted {
                "local adapter interrupted"
            } else {
                "local adapter exceeded the transcription lease"
            }
            .into());
        }
        if let Some(status) = child.0.as_mut().expect("adapter running").try_wait()? {
            // Close any inherited stdout handles before collecting the result.
            child.stop();
            let bytes = receiver.recv_timeout(Duration::from_secs(1))??;
            let _ = reader.join();
            if !status.success() || bytes.len() > MAX_TRANSCRIPT {
                return Err("local adapter failed or exceeded transcript limit".into());
            }
            return Ok(serde_json::from_slice(&bytes)?);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

pub(crate) fn run(
    command: Command,
    origin: &str,
    project: &str,
    credentials: &Credentials,
) -> std::result::Result<(), CliError> {
    let connection = Connection {
        origin,
        project,
        credentials,
    };
    let output = (|| -> Result<Value> {
        let limit = 64 * 1024;
        match command {
            Command::Policy => connection.json(
                Request::new(Method::GET, "/transcription/policy", None),
                limit,
            ),
            Command::Consent {
                artifact, allow, ..
            } => {
                let route = format!("/artifacts/{}/transcription-consent", id(&artifact)?);
                connection.json(
                    Request::new(
                        Method::PUT,
                        route,
                        Some(serde_json::to_vec(&json!({"allow":allow}))?),
                    ),
                    limit,
                )
            }
            Command::Start { artifact, language } => connection.json(
                Request::post(
                    "/transcription/jobs",
                    json!({"source_id":id(&artifact)?,"language":language}),
                ),
                limit,
            ),
            Command::Status { job } => connection.json(
                Request::new(
                    Method::GET,
                    format!("/transcription/jobs/{}", id(&job)?),
                    None,
                ),
                limit,
            ),
            Command::Restart { job } => connection.json(
                Request::post(
                    format!("/transcription/jobs/{}/restart", id(&job)?),
                    json!({}),
                ),
                limit,
            ),
            Command::Cancel { job } => connection.json(
                Request::post(
                    format!("/transcription/jobs/{}/cancel", id(&job)?),
                    json!({}),
                ),
                limit,
            ),
            Command::Run {
                job,
                adapter,
                fixture,
            } => connection.execute(&job, adapter.as_deref(), fixture),
            Command::Read { artifact } => {
                let bytes = Zeroizing::new(connection.artifact_bytes(&artifact, MAX_TRANSCRIPT)?);
                Ok(serde_json::from_slice(&bytes)?)
            }
            Command::FixtureDigest => return Err("fixture digest handled locally".into()),
        }
    })()
    .map_err(failure)?;
    writeln!(std::io::stdout().lock(), "{output}").map_err(input_error)
}
