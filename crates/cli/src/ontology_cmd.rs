//! Thin CLI subcommands delegating ontology batch publication, sync,
//! 3-way merge preview, and staged reading to `tixology-ontology-ops`.

use std::{fs, path::PathBuf};

use serde_json::{Value, json};
use tixology_ontology_ops::{
    batch::{self, BatchMode},
    fs_and_proc::now_unix_secs,
    merge_preview, publish, read_staged, sync, transport,
};

#[derive(clap::Subcommand)]
pub enum OntologyCommand {
    /// Coordinate Dev ontology batch publication status or tick
    Batch {
        #[arg(value_enum)]
        mode: BatchModeArg,
        /// Coordinator state directory (private 0700)
        #[arg(long)]
        state_dir: PathBuf,
        /// Tip Git commit SHA (40 hex)
        #[arg(long)]
        tip: String,
        /// Maximum batch age in seconds (1..=86400)
        #[arg(long, default_value_t = 86_400)]
        max_age: i64,
        /// Optional pre-computed pending commit list JSON file ([[sha, ts], ...])
        #[arg(long)]
        pending_file: Option<PathBuf>,
        /// Optional flag indicating a release phase boundary
        #[arg(long)]
        phase_boundary: bool,
        /// Optional Unix epoch seconds override for deterministic checks
        #[arg(long)]
        now: Option<i64>,
    },
    /// Preview an exact 3-way RDF ontology merge across two commits
    MergePreview {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        base: String,
        head: String,
    },
    /// Compute canonical manifest and graph SHA-256 digests for a worktree ontology family
    Digest {
        #[arg(long, default_value = ".")]
        repo: PathBuf,
        #[arg(long)]
        family: String,
    },
    /// Verify a CLI `import turtle --preflight` JSON response against raw ontology bytes
    VerifyPreflight {
        #[arg(long)]
        preflight_json: PathBuf,
        #[arg(long)]
        raw: PathBuf,
    },
    /// Select a staged ontology source entry from a private 0600 claim context file
    SelectStaged {
        #[arg(long)]
        context: PathBuf,
        #[arg(long)]
        destination: String,
        source: String,
    },
    /// Verify the 3-row readback output emitted by ontology publication
    VerifyReadback {
        #[arg(long)]
        rows: PathBuf,
        #[arg(long)]
        tip: String,
    },
}

#[derive(Clone, Copy, clap::ValueEnum)]
pub enum BatchModeArg {
    Status,
    Tick,
    Flush,
}

fn print_json(value: &Value) -> Result<(), (u8, String)> {
    let encoded =
        serde_json::to_string(value).map_err(|_| (1, "JSON serialization failed".to_owned()))?;
    println!("{encoded}");
    Ok(())
}

fn map_err(err: tixology_ontology_ops::OntologyOpsError) -> (u8, String) {
    (err.exit_code(), err.to_string())
}

impl OntologyCommand {
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Batch {
                mode,
                state_dir,
                tip,
                max_age,
                pending_file,
                phase_boundary,
                now,
            } => {
                let batch_mode = match mode {
                    BatchModeArg::Status => BatchMode::Status,
                    BatchModeArg::Tick | BatchModeArg::Flush => {
                        return Err((
                            2,
                            "ontology batch tick/flush requires a live signed coordinator publisher (not wired into CLI); refusing to mutate receipt.json".to_owned(),
                        ));
                    }
                };
                let pending: Vec<(String, i64)> = if let Some(path) = pending_file {
                    let raw = fs::read_to_string(path)
                        .map_err(|_| (2, "cannot read pending file".to_owned()))?;
                    serde_json::from_str(&raw)
                        .map_err(|_| (2, "invalid pending JSON".to_owned()))?
                } else {
                    Vec::new()
                };
                let ts = now.unwrap_or_else(now_unix_secs);
                let out = batch::coordinate(
                    state_dir,
                    batch_mode,
                    ts,
                    *max_age,
                    || Ok(tip.clone()),
                    |_, _| Ok((pending.clone(), *phase_boundary)),
                    |_| {
                        Err(tixology_ontology_ops::OntologyOpsError::new(
                            "publish_requires_coordinator",
                            "live publication requires a signed coordinator session",
                        ))
                    },
                )
                .map_err(map_err)?;
                print_json(&out)
            }
            Self::MergePreview { repo, base, head } => {
                match merge_preview::preview(repo, base, head) {
                    Ok(out) => print_json(&out),
                    Err(err) => {
                        let mut report = serde_json::Map::new();
                        report.insert("base".to_owned(), json!(base));
                        report.insert("head".to_owned(), json!(head));
                        report.insert("status".to_owned(), json!("rework_required"));
                        report.insert("reason".to_owned(), json!(err.message));
                        if let Some(serde_json::Value::Object(details)) = err.details {
                            for (key, value) in details {
                                report.entry(key).or_insert(value);
                            }
                        }
                        let _ = print_json(&serde_json::Value::Object(report));
                        Err((1, String::new()))
                    }
                }
            }
            Self::Digest { repo, family } => {
                let snap = sync::read_worktree_snapshot(repo, family).map_err(map_err)?;
                let manifest =
                    sync::compute_source_manifest_for_family(family, &snap).map_err(map_err)?;
                let val = serde_json::to_value(manifest)
                    .map_err(|_| (1, "serialization failed".to_owned()))?;
                print_json(&val)
            }
            Self::VerifyPreflight {
                preflight_json,
                raw,
            } => {
                let pf_bytes = fs::read(preflight_json)
                    .map_err(|_| (2, "cannot read preflight file".to_owned()))?;
                let raw_bytes =
                    fs::read(raw).map_err(|_| (2, "cannot read raw ontology file".to_owned()))?;
                let pf =
                    transport::parse_preflight_response(&pf_bytes, &raw_bytes).map_err(map_err)?;
                let val =
                    serde_json::to_value(pf).map_err(|_| (1, "serialization failed".to_owned()))?;
                print_json(&val)
            }
            Self::SelectStaged {
                context,
                destination,
                source,
            } => {
                let entry = read_staged::select_source_from_context(context, destination, source)
                    .map_err(map_err)?;
                print_json(&entry)
            }
            Self::VerifyReadback { rows, tip } => {
                let raw = fs::read_to_string(rows)
                    .map_err(|_| (2, "cannot read readback rows file".to_owned()))?;
                let verified = publish::verified_rows(&raw, tip).map_err(map_err)?;
                print_json(&json!({ "ok": true, "sources": verified }))
            }
        }
    }
}
