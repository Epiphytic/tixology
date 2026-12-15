use std::path::PathBuf;

use super::*;
use tixology::stale::{MAX_RETRIES, MAX_SECONDS, Query, Report, Snapshot, Thresholds};

#[derive(clap::Args)]
#[group(skip)]
#[command(group(clap::ArgGroup::new("source").required(true).args(["phase", "replay"])))]
pub(crate) struct Options {
    /// Inspect current and expired assignments in a readable phase as project administrator
    #[arg(long)]
    phase: Option<String>,
    /// Replay a local evidence snapshot from a file or stdin (-), with no signer
    #[arg(long)]
    pub(crate) replay: Option<PathBuf>,
    /// Seconds without verified progress before an observed worker can be stale
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=MAX_SECONDS))]
    idle_seconds: Option<u64>,
    /// Maximum age in seconds of a running or exited worker observation
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=MAX_SECONDS))]
    worker_seconds: Option<u64>,
    /// Maximum seconds allowed by a single bounded wait
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=MAX_SECONDS))]
    wait_seconds: Option<u64>,
    /// Distinct retries since last progress before flagging the assignment
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..=MAX_RETRIES as u64))]
    retry_limit: Option<u64>,
}

impl Options {
    fn thresholds(&self) -> Thresholds {
        let defaults = Thresholds::default();
        Thresholds {
            idle: self.idle_seconds.unwrap_or(defaults.idle),
            worker: self.worker_seconds.unwrap_or(defaults.worker),
            wait: self.wait_seconds.unwrap_or(defaults.wait),
            retries: self
                .retry_limit
                .map_or(defaults.retries, |limit| limit as usize),
        }
    }

    pub(crate) fn request(self) -> Result<Request> {
        let thresholds = self.thresholds();
        let phase = self.phase.ok_or("stale requires --phase or --replay")?;
        validate_id(&phase)?;
        let body = serde_json::to_vec(&Query { phase, thresholds })?;
        Ok(Request::new(Method::POST, "/workflow/stale", Some(body)))
    }

    pub(crate) fn run_replay(&self, path: &Path) -> std::result::Result<(), CliError> {
        // A replay can carry the full normalized observation bound. The normal
        // request reader's smaller signed-envelope limit is for network input.
        const MAX_REPLAY_BYTES: u64 = 2 * 1024 * 1024;
        let mut data = Vec::new();
        input_reader(path)
            .and_then(|reader| reader.take(MAX_REPLAY_BYTES + 1).read_to_end(&mut data))
            .map_err(input_error)?;
        if data.len() as u64 > MAX_REPLAY_BYTES {
            return Err(input_error("stale evidence snapshot exceeds 2 MiB"));
        }
        let snapshot: Snapshot = serde_json::from_slice(&data).map_err(|error| {
            input_error(format!(
                "invalid stale evidence snapshot at line {}, column {}",
                error.line(),
                error.column()
            ))
        })?;
        if !snapshot.valid() {
            return Err(input_error(
                "invalid stale evidence snapshot or evidence bound exceeded",
            ));
        }
        let report = serde_json::to_string(&Report::new(&snapshot, self.thresholds(), None))
            .map_err(failure)?;
        writeln!(io::stdout().lock(), "{report}").map_err(failure)
    }
}
