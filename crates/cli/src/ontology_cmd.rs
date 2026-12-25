//! Thin CLI subcommands delegating ontology batch publication, sync,
//! 3-way merge preview, and staged reading to `tixology-ontology-ops`.

use std::{fs, path::PathBuf};

use serde_json::{Value, json};
use tixology_ontology_ops::{
    batch::{self, BatchMode},
    fs_and_proc::now_unix_secs,
    merge_preview, publish, read_staged, sync, transport,
};

#[derive(clap::Args)]
pub struct BatchArgs {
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
    /// Repository path containing docs/ontology/ (default: .)
    #[arg(long, default_value = ".")]
    repo: PathBuf,
    /// Optional Tix server origin passed to signed child commands
    #[arg(long)]
    origin: Option<String>,
    /// Optional Tix project ID passed to signed child commands
    #[arg(long)]
    project: Option<String>,
    /// Optional path to the `tix` binary (default: current executable)
    #[arg(long)]
    tix_bin: Option<PathBuf>,
    /// Allow non-official Git origins (for disposable local SQLite/workerd tests only)
    #[arg(long)]
    allow_non_official_origin: bool,
    /// Optional pre-computed pending commit list JSON file ([[sha, ts], ...])
    #[arg(long)]
    pending_file: Option<PathBuf>,
    /// Optional flag indicating a release phase boundary
    #[arg(long)]
    phase_boundary: bool,
    /// Optional Unix epoch seconds override for deterministic checks
    #[arg(long)]
    now: Option<i64>,
}

#[derive(clap::Subcommand)]
pub enum OntologyCommand {
    /// Coordinate Dev ontology batch publication status, tick, or flush
    Batch(Box<BatchArgs>),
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
            Self::Batch(boxed) => {
                let BatchArgs {
                    mode,
                    state_dir,
                    tip,
                    max_age,
                    repo,
                    origin,
                    project,
                    tix_bin,
                    allow_non_official_origin,
                    pending_file,
                    phase_boundary,
                    now,
                } = boxed.as_ref();
                let batch_mode = match mode {
                    BatchModeArg::Status => BatchMode::Status,
                    BatchModeArg::Tick => BatchMode::Tick,
                    BatchModeArg::Flush => BatchMode::Flush,
                };
                if batch_mode != BatchMode::Status {
                    publish::check_official_repo_and_ancestry(repo, !*allow_non_official_origin)
                        .map_err(map_err)?;
                    if !*allow_non_official_origin {
                        publish::verify_remote_main(repo, tip).map_err(map_err)?;
                    }
                }
                let pending_override: Option<Vec<(String, i64)>> = if let Some(path) = pending_file
                {
                    let raw = fs::read_to_string(path)
                        .map_err(|_| (2, "cannot read pending file".to_owned()))?;
                    Some(
                        serde_json::from_str(&raw)
                            .map_err(|_| (2, "invalid pending JSON".to_owned()))?,
                    )
                } else {
                    None
                };
                let bin = match tix_bin {
                    Some(p) => p.to_string_lossy().into_owned(),
                    None => std::env::current_exe()
                        .map_err(|_| (2, "cannot resolve current tix binary path".to_owned()))?
                        .to_string_lossy()
                        .into_owned(),
                };
                let mut cli_prefix = vec![bin];
                if let Some(orig) = origin {
                    cli_prefix.push("--origin".to_owned());
                    cli_prefix.push(orig.clone());
                }
                if let Some(proj) = project {
                    cli_prefix.push("--project".to_owned());
                    cli_prefix.push(proj.clone());
                }
                let ts = now.unwrap_or_else(now_unix_secs);
                let out = batch::coordinate(
                    state_dir,
                    batch_mode,
                    ts,
                    *max_age,
                    || Ok(tip.clone()),
                    |last, cur_tip| {
                        if let Some(ref precomputed) = pending_override {
                            Ok((precomputed.clone(), *phase_boundary))
                        } else if batch_mode == BatchMode::Status {
                            publish::git_pending_ontology_changes(repo, last, cur_tip)
                                .or_else(|_| Ok((Vec::new(), *phase_boundary)))
                        } else {
                            let (changes, git_boundary) =
                                publish::git_pending_ontology_changes(repo, last, cur_tip)?;
                            Ok((changes, git_boundary || *phase_boundary))
                        }
                    },
                    |rev| {
                        let mut signed_client =
                            transport::SubprocessSignedClient::new(cli_prefix.clone());
                        let mut importer =
                            publish::SubprocessStageImporter::new(cli_prefix.clone());
                        let mut verify_rev = || {
                            if !*allow_non_official_origin {
                                publish::verify_remote_main(repo, rev)
                            } else {
                                Ok(())
                            }
                        };
                        publish::publish_revision_sources(
                            repo,
                            rev,
                            &mut signed_client,
                            &mut importer,
                            &mut verify_rev,
                        )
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
