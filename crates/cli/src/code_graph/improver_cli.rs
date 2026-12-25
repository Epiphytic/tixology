//! CLI handlers for `tix code telemetry` and `tix code improver`.

use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use super::{Result, git};
use tixology_code_search::{
    improver::{TixCliClient, run_improver_cycle},
    telemetry,
};

#[derive(clap::Subcommand)]
pub enum TelemetryCommand {
    /// Show search debug telemetry status, bounds, and convergence shutoff state
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable search debug telemetry override (fails if convergence shutoff is active)
    Enable,
    /// Disable search debug telemetry override
    Disable,
    /// Print recent bounded, sanitized search debug telemetry events
    Tail {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Clear the local search debug telemetry log
    Clear,
}

#[derive(clap::Subcommand)]
pub enum ImproverCommand {
    /// Show Code Search Improver status and convergence counter
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Enable the Code Search Improver override (fails if convergence shutoff is active)
    Enable,
    /// Disable the Code Search Improver override
    Disable,
    /// Reset convergence shutoff state and restore configured defaults
    Reset,
    /// Run one Code Search Improver analysis cycle
    Run {
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_file: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        telemetry_path: Option<PathBuf>,
        #[arg(long)]
        benchmark_path: Option<PathBuf>,
        #[arg(long)]
        state_path: Option<PathBuf>,
    },
    /// Run the Code Search Improver on an interval until stopped or converged
    Watch {
        #[arg(long)]
        interval_seconds: Option<u64>,
        #[arg(long)]
        max_runs: Option<u64>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        no_file: bool,
        #[arg(long)]
        parent: Option<String>,
    },
}

fn repo_root_and_git_dir(checkout: &Path) -> Result<(PathBuf, PathBuf)> {
    let raw = git(
        checkout,
        &[
            "rev-parse",
            "--show-toplevel",
            "--path-format=absolute",
            "--git-dir",
        ],
    )?;
    let text = String::from_utf8(raw).map_err(|e| e.to_string())?;
    let mut lines = text.lines();
    let root = lines.next().ok_or("missing git toplevel")?;
    let git_dir = lines.next().ok_or("missing git dir")?;
    Ok((PathBuf::from(root), PathBuf::from(git_dir)))
}

fn current_commit_sha(root: &Path) -> String {
    git(root, &["rev-parse", "HEAD"])
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_owned())
}

pub(super) fn execute_telemetry(cmd: &TelemetryCommand) -> Result<()> {
    let checkout = Path::new(".");
    match cmd {
        TelemetryCommand::Status { json } => {
            let status = telemetry::telemetry_status(checkout)?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string(&status).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "enabled={} config={} override={:?} env={:?} converged={} events={}/{} bytes={}/{}{}",
                    status.effective_enabled,
                    status.config_enabled,
                    status.runtime_override,
                    status.env_override,
                    status.converged_shutoff,
                    status.event_count,
                    status.max_events,
                    status.log_bytes,
                    status.max_bytes,
                    status
                        .state_corrupt
                        .as_deref()
                        .map(|r| format!(" state_corrupt={r:?}"))
                        .unwrap_or_default()
                );
            }
        }
        TelemetryCommand::Enable => {
            let status = telemetry::set_telemetry_override(checkout, true)?;
            println!(
                "enabled={} (log={})",
                status.effective_enabled, status.log_path
            );
        }
        TelemetryCommand::Disable => {
            let status = telemetry::set_telemetry_override(checkout, false)?;
            println!(
                "enabled={} (log={})",
                status.effective_enabled, status.log_path
            );
        }
        TelemetryCommand::Tail { limit, json } => {
            let (_root, git_dir) = repo_root_and_git_dir(checkout)?;
            let lp = telemetry::telemetry_path(&git_dir);
            let events = telemetry::read_telemetry_events(&lp, *limit)?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string(&events).map_err(|e| e.to_string())?
                );
            } else {
                for ev in events {
                    println!(
                        "{} [{}] q={:?} hits={}/{} tok={} ms={} zero={} soft={} ref={}",
                        ev.timestamp_unix,
                        ev.source,
                        ev.query,
                        ev.returned_hits,
                        ev.total_matches,
                        ev.estimated_tokens,
                        ev.elapsed_ms,
                        ev.zero_hit,
                        ev.used_soft_fallback,
                        ev.refinement_of_previous
                    );
                }
            }
        }
        TelemetryCommand::Clear => {
            let removed = telemetry::clear_telemetry_log(checkout)?;
            println!("{}", if removed { "cleared" } else { "empty" });
        }
    }
    Ok(())
}

pub(super) fn execute_improver(cmd: &ImproverCommand) -> Result<()> {
    let checkout = Path::new(".");
    let (root, git_dir) = repo_root_and_git_dir(checkout)?;
    let cfg = telemetry::load_config(&root);
    let default_state_path = telemetry::state_path(&git_dir);
    let default_telemetry_path = telemetry::telemetry_path(&git_dir);
    match cmd {
        ImproverCommand::Status { json } => {
            let loaded = telemetry::load_state_checked(&default_state_path);
            let env_override = telemetry::parse_env_bool("TIX_CODE_SEARCH_IMPROVER");
            let (effective, state, state_corrupt) = match loaded {
                telemetry::StateLoad::Corrupt(reason) => {
                    (false, telemetry::RuntimeState::default(), Some(reason))
                }
                telemetry::StateLoad::Missing => {
                    let s = telemetry::RuntimeState::default();
                    (
                        telemetry::effective_improver_enabled(&cfg, &s, env_override),
                        s,
                        None,
                    )
                }
                telemetry::StateLoad::Loaded(s) => (
                    telemetry::effective_improver_enabled(&cfg, &s, env_override),
                    *s,
                    None,
                ),
            };
            let payload = serde_json::json!({
                "effective_enabled": effective,
                "config_enabled": cfg.improver.enabled,
                "runtime_override": state.improver_enabled_override,
                "env_override": env_override,
                "state_corrupt": state_corrupt,
                "interval_seconds": cfg.improver.interval_seconds,
                "no_improvement_threshold": cfg.improver.no_improvement_threshold,
                "convergence": state.convergence,
                "state_path": default_state_path.display().to_string(),
                "telemetry_path": default_telemetry_path.display().to_string(),
                "benchmark_json_path": cfg.improver.benchmark_json_path,
                "benchmark_md_path": cfg.improver.benchmark_md_path,
            });
            if *json {
                println!(
                    "{}",
                    serde_json::to_string(&payload).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "enabled={} converged={} no_improvement={}/{} runs={} improvements={} interval={}s{}",
                    effective,
                    state.convergence.converged,
                    state.convergence.consecutive_no_improvement,
                    cfg.improver.no_improvement_threshold,
                    state.convergence.total_runs,
                    state.convergence.total_improvements,
                    cfg.improver.interval_seconds,
                    state_corrupt
                        .as_deref()
                        .map(|r| format!(" state_corrupt={r:?}"))
                        .unwrap_or_default()
                );
            }
        }
        ImproverCommand::Enable => {
            telemetry::set_improver_override(checkout, true)?;
            println!("enabled=true");
        }
        ImproverCommand::Disable => {
            telemetry::set_improver_override(checkout, false)?;
            println!("enabled=false");
        }
        ImproverCommand::Reset => {
            telemetry::reset_convergence_file(
                &default_state_path,
                telemetry::unix_now(),
                "cli reset",
            )?;
            println!("reset=true converged=false consecutive_no_improvement=0");
        }
        ImproverCommand::Run {
            dry_run,
            no_file,
            json,
            parent,
            telemetry_path,
            benchmark_path,
            state_path,
        } => {
            let sp = state_path.as_deref().unwrap_or(&default_state_path);
            let tp = telemetry_path.as_deref().unwrap_or(&default_telemetry_path);
            let default_bench = root.join(&cfg.improver.benchmark_json_path);
            let bp = benchmark_path
                .as_deref()
                .or_else(|| default_bench.is_file().then_some(default_bench.as_path()));
            let skip_filing = *dry_run || *no_file;
            let client = TixCliClient::default();
            let report = run_improver_cycle(
                &cfg,
                sp,
                tp,
                bp,
                &root,
                &current_commit_sha(&root),
                *dry_run,
                *no_file,
                parent.as_deref(),
                if skip_filing { None } else { Some(&client) },
            )?;
            if *json {
                println!(
                    "{}",
                    serde_json::to_string(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "status={} events={} candidates={} drafted={} filed={} no_improvement={}/{} converged={}",
                    report.status,
                    report.telemetry_events_analyzed,
                    report.candidates_found,
                    report.drafted_tickets.len(),
                    report.filed_tickets.len(),
                    report.consecutive_no_improvement,
                    report.threshold,
                    report.converged
                );
            }
        }
        ImproverCommand::Watch {
            interval_seconds,
            max_runs,
            dry_run,
            no_file,
            parent,
        } => {
            let skip_filing = *dry_run || *no_file;
            let client = TixCliClient::default();
            let mut count = 0u64;
            loop {
                let iter_cfg = telemetry::load_config(&root);
                let interval = interval_seconds
                    .unwrap_or(iter_cfg.improver.interval_seconds)
                    .max(1);
                let default_bench = root.join(&iter_cfg.improver.benchmark_json_path);
                let bp = default_bench.is_file().then_some(default_bench.as_path());
                let report = run_improver_cycle(
                    &iter_cfg,
                    &default_state_path,
                    &default_telemetry_path,
                    bp,
                    &root,
                    &current_commit_sha(&root),
                    *dry_run,
                    *no_file,
                    parent.as_deref(),
                    if skip_filing { None } else { Some(&client) },
                )?;
                println!(
                    "run={} status={} no_improvement={}/{} converged={}",
                    count + 1,
                    report.status,
                    report.consecutive_no_improvement,
                    report.threshold,
                    report.converged
                );
                if report.converged || report.status == "disabled" {
                    break;
                }
                count += 1;
                if let Some(limit) = max_runs
                    && count >= *limit
                {
                    break;
                }
                thread::sleep(Duration::from_secs(interval));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_and_improver_state_roundtrip_enforces_dual_shutoff() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let state_path = tmp.path().join("state.json");
        let telemetry_path = tmp.path().join("telemetry.jsonl");
        let mut cfg = telemetry::CodeSearchConfig::default();
        cfg.telemetry.enabled = true;
        cfg.improver.enabled = true;
        cfg.improver.no_improvement_threshold = 2;

        let r1 = run_improver_cycle(
            &cfg,
            &state_path,
            &telemetry_path,
            None,
            tmp.path(),
            "deadbeef",
            false,
            true,
            None,
            None,
        )
        .expect("run 1");
        assert_eq!(r1.status, "ran");
        assert!(!r1.converged);

        let r2 = run_improver_cycle(
            &cfg,
            &state_path,
            &telemetry_path,
            None,
            tmp.path(),
            "deadbeef",
            false,
            true,
            None,
            None,
        )
        .expect("run 2");
        assert_eq!(r2.status, "converged_shutoff");
        assert!(r2.converged);

        let state = telemetry::load_state(&state_path);
        assert!(!telemetry::effective_telemetry_enabled(
            &cfg,
            &state,
            Some(true)
        ));
        assert!(!telemetry::effective_improver_enabled(
            &cfg,
            &state,
            Some(true)
        ));
    }
}
