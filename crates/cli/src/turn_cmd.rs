//! `tix turn` subcommands delegating to `tixology-turn-policy` and `tixology-turn-runtime`.

use std::{
    env, fs,
    io::{self, Read},
    panic::{AssertUnwindSafe, catch_unwind},
    path::PathBuf,
};

use serde_json::json;
use tixology_turn_policy::{
    Generation, RoleGuidanceInput, WorkflowRole, brief_content, next_information,
    parse_unique_json, verify_envelope,
};
use tixology_turn_runtime::{
    HookResult, POLICY_DENY_MESSAGE,
    agent_launch::run_attached_host,
    assignment::ACTIVATION_ENV,
    binding::{env_snapshot, raw_env_has_non_utf8_enforcement},
    commit_notification_hook::run_commit_notification_hook,
    dispatch::{detect_harness, dispatch_hook, fail_closed_result, load_harness_mapping},
    intake::{HOST_ENV, run_intake_hook},
    memory_hook::run_memory_hook,
    path_policy_hook::{MANAGED_POLICY_ENV, run_path_policy_hook},
    pool_rollout::{RestartMode, pool_status, public_scope, recover_admission, request_taint},
    trace_hook::run_trace_hook,
    turn_update::{TurnUpdateRequest, run_turn_update},
};

#[derive(clap::Subcommand)]
pub enum TurnCommand {
    /// Run a host lifecycle hook using externalized harness mappings
    #[command(subcommand)]
    Hook(TurnHookCommand),
    /// Deliver Stop updates, manage comments, handoffs, and completion intent
    Update(TurnUpdateArgs),
    /// Verify and optionally render a signed `execution-brief-v1` JSON envelope
    VerifyBrief {
        #[arg(long)]
        project: String,
        #[arg(long)]
        ticket: String,
        #[arg(long)]
        generation: String,
        #[arg(long)]
        revision: u64,
        /// Path to envelope JSON file (defaults to stdin when omitted)
        #[arg(long)]
        file: Option<PathBuf>,
        /// Emit canonical JSON output
        #[arg(long)]
        json: bool,
    },
    /// Render read-only next-information commands for a scoped workflow role
    RoleGuidance {
        role: String,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        proposal: Option<String>,
        #[arg(long, num_args = 2, value_names = ["DESTINATION", "SOURCE"])]
        ontology: Option<Vec<String>>,
        #[arg(long)]
        review_turn: Option<String>,
    },
    /// Attach credentials and execute a supervised host process
    Launch {
        /// Run command after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Inspect or coordinate a local pool rollout slot
    #[command(subcommand)]
    Pool(TurnPoolCommand),
}

#[derive(clap::Subcommand)]
pub enum TurnHookCommand {
    /// Run the `SessionStart` intake hook
    Intake {
        #[arg(long)]
        assigned_hook: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
    },
    /// Enforce signed `path-policy-v1` before repository tool use
    PathPolicy {
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
    },
    /// Record opt-in execution trace observations
    Trace {
        #[arg(long)]
        assigned_hook: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
    },
    /// Deliver optional project memory notices
    Memory {
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
    },
    /// Deliver optional Git commit notifications
    CommitNotify {
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
    },
    /// Auto-detect and dispatch any supported hook event via externalized mappings
    Dispatch {
        #[arg(long)]
        assigned_hook: bool,
        #[arg(long)]
        harness: Option<String>,
        #[arg(long)]
        schemas_dir: Option<PathBuf>,
    },
}

#[derive(clap::Args)]
pub struct TurnUpdateArgs {
    /// Mode (`stop`, `retry`, `status`, `recovery-status`, `comments`, `confirm-agy-exit`,
    /// `prepare-completion`, `prepare-checkpoint`, `review-ready`, `review-status`,
    /// `prepare-review-handoff`, `prepare-hold-handoff`)
    pub mode: String,
    #[arg(long)]
    pub assigned_hook: bool,
    #[arg(long)]
    pub harness: Option<String>,
    #[arg(long)]
    pub schemas_dir: Option<PathBuf>,
    pub comment: Option<String>,
    pub evidence: Option<String>,
}

#[derive(clap::Subcommand)]
pub enum TurnPoolCommand {
    /// Show private pool slot rollout state
    Status {
        #[arg(long)]
        loop_dir: PathBuf,
    },
    /// Record a drain or immediate restart taint
    RequestRestart {
        #[arg(long)]
        loop_dir: PathBuf,
        #[arg(long)]
        mode: String,
    },
    /// Reconcile an unassigned managed claim admission operation using the live signer
    RecoverAdmission {
        #[arg(long)]
        loop_dir: PathBuf,
        #[arg(long)]
        expected_run: Option<String>,
    },
}

fn read_stdin_bytes(limit: usize) -> Result<Vec<u8>, (u8, String)> {
    let mut buf = Vec::new();
    io::stdin()
        .take((limit + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|err| (1, format!("failed to read stdin: {err}")))?;
    if buf.len() > limit {
        return Err((1, "hook payload exceeds maximum size".to_string()));
    }
    Ok(buf)
}

fn raw_policy_enforced() -> bool {
    env::var_os(ACTIVATION_ENV).is_some_and(|v| !v.is_empty())
        || env::var_os(MANAGED_POLICY_ENV).is_some()
}

fn raw_host_is_agy(explicit: Option<&str>) -> bool {
    explicit == Some("agy") || env::var_os(HOST_ENV).is_some_and(|v| v == "agy")
}

fn emit_hook_result(res: HookResult) -> Result<(), (u8, String)> {
    if let Some(err) = res.stderr_message {
        return Err((res.exit_code, err));
    }
    println!(
        "{}",
        serde_json::to_string(&res.stdout_json).unwrap_or_else(|_| "{}".to_string())
    );
    if res.exit_code == 0 {
        Ok(())
    } else {
        Err((res.exit_code, String::new()))
    }
}

impl TurnCommand {
    /// Execute a `tix turn` subcommand and return `(exit_code, raw_stderr)` on error.
    pub fn execute(&self) -> Result<(), (u8, String)> {
        match self {
            Self::Hook(cmd) => execute_hook(cmd),
            Self::Update(args) => execute_update(args),
            Self::VerifyBrief {
                project,
                ticket,
                generation,
                revision,
                file,
                json,
            } => {
                let raw = match file {
                    Some(path) => fs::read_to_string(path)
                        .map_err(|err| (1, format!("failed to read brief file: {err}")))?,
                    None => {
                        let bytes = read_stdin_bytes(1024 * 1024)?;
                        String::from_utf8(bytes)
                            .map_err(|_| (2, "brief input must be valid UTF-8".to_string()))?
                    }
                };
                let envelope = parse_unique_json(&raw).map_err(|e| (2, e.message))?;
                let parsed_gen = if generation.len() == 64
                    && generation.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    Generation::Hex64(generation.clone())
                } else if let Ok(n) = generation.parse::<u64>() {
                    Generation::PositiveInt(n)
                } else {
                    return Err((2, "invalid generation format".to_string()));
                };
                let wire = verify_envelope(&envelope, project, ticket, &parsed_gen, *revision)
                    .map_err(|e| (1, e.message))?;
                let sha256 = envelope
                    .get("sha256")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let rendered = brief_content(sha256, &wire).map_err(|e| (1, e.message))?;
                if *json {
                    println!("{}", json!({ "sha256": sha256, "rendered": rendered }));
                } else {
                    println!("{rendered}");
                }
                Ok(())
            }
            Self::RoleGuidance {
                role,
                task,
                proposal,
                ontology,
                review_turn,
            } => {
                let parsed_role = WorkflowRole::parse(role).map_err(|e| (2, e.message))?;
                let ont = ontology.as_ref().map(|v| (v[0].clone(), v[1].clone()));
                let text = next_information(&RoleGuidanceInput {
                    role: parsed_role,
                    task: task.clone(),
                    proposal: proposal.clone(),
                    ontology: ont,
                    review_turn: review_turn.clone(),
                })
                .map_err(|e| (2, e.message))?;
                println!("{}", text.trim());
                Ok(())
            }
            Self::Launch { command } => {
                let mut env_map = env_snapshot();
                let code = run_attached_host(command, &mut env_map)
                    .map_err(|e| (e.exit_code, format!("tix agent launcher: {e}")))?;
                if code == 0 {
                    Ok(())
                } else {
                    Err((code.clamp(1, 255) as u8, String::new()))
                }
            }
            Self::Pool(cmd) => match cmd {
                TurnPoolCommand::Status { loop_dir } => {
                    let st = pool_status(loop_dir).map_err(|e| (e.exit_code, e.message))?;
                    println!("{st}");
                    Ok(())
                }
                TurnPoolCommand::RequestRestart { loop_dir, mode } => {
                    let parsed = RestartMode::parse(mode).map_err(|e| (2, e.message))?;
                    request_taint(loop_dir, parsed).map_err(|e| (e.exit_code, e.message))?;
                    println!("{}", json!({ "ok": true, "mode": parsed.as_str() }));
                    Ok(())
                }
                TurnPoolCommand::RecoverAdmission {
                    loop_dir,
                    expected_run,
                } => {
                    let env_map = env_snapshot();
                    let scope =
                        public_scope(&env_map, None).map_err(|e| (e.exit_code, e.message))?;
                    let resp =
                        recover_admission(loop_dir, &env_map, &scope, expected_run.as_deref())
                            .map_err(|e| (e.exit_code, e.message))?;
                    println!("{resp}");
                    Ok(())
                }
            },
        }
    }
}

fn execute_hook(cmd: &TurnHookCommand) -> Result<(), (u8, String)> {
    let mut env_map = env_snapshot();
    match cmd {
        TurnHookCommand::Intake {
            assigned_hook,
            harness,
            schemas_dir,
        } => {
            let bytes = read_stdin_bytes(2 * 1024 * 1024)?;
            let event: serde_json::Value = serde_json::from_slice(&bytes).map_err(|e| {
                (
                    1,
                    format!("Tixology could not load the host's intake context: {e}."),
                )
            })?;
            let h = detect_harness(harness.as_deref(), &env_map, Some(&event));
            let mapping = load_harness_mapping(h, schemas_dir.as_deref()).map_err(|e| {
                (
                    1,
                    format!("Tixology could not load the host's intake context: {e}."),
                )
            })?;
            let out =
                run_intake_hook(&event, &mut env_map, *assigned_hook, &mapping).map_err(|e| {
                    (
                        1,
                        format!("Tixology could not load the host's intake context: {e}."),
                    )
                })?;
            println!("{out}");
            Ok(())
        }
        TurnHookCommand::PathPolicy {
            harness,
            schemas_dir,
        } => {
            let enforced = raw_policy_enforced();
            let agy_hint = raw_host_is_agy(harness.as_deref());
            if raw_env_has_non_utf8_enforcement() {
                return emit_hook_result(fail_closed_result(agy_hint, POLICY_DENY_MESSAGE));
            }
            let run = catch_unwind(AssertUnwindSafe(|| -> HookResult {
                let bytes = match read_stdin_bytes(2 * 1024 * 1024) {
                    Ok(b) => b,
                    Err((_, msg)) => {
                        return if enforced {
                            fail_closed_result(agy_hint, POLICY_DENY_MESSAGE)
                        } else {
                            HookResult::fail(1, msg)
                        };
                    }
                };
                let parsed_evt = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
                let h = detect_harness(harness.as_deref(), &env_map, parsed_evt.as_ref());
                let is_agy = h == "agy" || agy_hint;
                let mapping = match load_harness_mapping(h, schemas_dir.as_deref()) {
                    Ok(m) => m,
                    Err(e) => {
                        return if enforced {
                            fail_closed_result(is_agy, POLICY_DENY_MESSAGE)
                        } else {
                            HookResult::fail(2, e.message)
                        };
                    }
                };
                run_path_policy_hook(&bytes, &env_map, &mapping)
            }));
            let res = run.unwrap_or_else(|_| fail_closed_result(agy_hint, POLICY_DENY_MESSAGE));
            emit_hook_result(res)
        }
        TurnHookCommand::Trace {
            assigned_hook,
            harness,
            schemas_dir,
        } => {
            let bytes = read_stdin_bytes(1024 * 1024)?;
            let parsed_evt = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            let h = detect_harness(harness.as_deref(), &env_map, parsed_evt.as_ref());
            let mapping =
                load_harness_mapping(h, schemas_dir.as_deref()).map_err(|e| (1, e.message))?;
            emit_hook_result(run_trace_hook(
                &bytes,
                &mut env_map,
                *assigned_hook,
                &mapping,
            ))
        }
        TurnHookCommand::Memory {
            harness,
            schemas_dir,
        } => {
            let bytes = read_stdin_bytes(2 * 1024 * 1024)?;
            let parsed_evt = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            let h = detect_harness(harness.as_deref(), &env_map, parsed_evt.as_ref());
            let mapping =
                load_harness_mapping(h, schemas_dir.as_deref()).map_err(|_| (0, String::new()))?;
            emit_hook_result(run_memory_hook(&bytes, &env_map, &mapping))
        }
        TurnHookCommand::CommitNotify {
            harness,
            schemas_dir,
        } => {
            let bytes = read_stdin_bytes(2 * 1024 * 1024)?;
            let parsed_evt = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            let h = detect_harness(harness.as_deref(), &env_map, parsed_evt.as_ref());
            let mapping =
                load_harness_mapping(h, schemas_dir.as_deref()).map_err(|_| (0, String::new()))?;
            emit_hook_result(run_commit_notification_hook(&bytes, &env_map, &mapping))
        }
        TurnHookCommand::Dispatch {
            assigned_hook,
            harness,
            schemas_dir,
        } => {
            let enforced = raw_policy_enforced();
            let agy_hint = raw_host_is_agy(harness.as_deref());
            if raw_env_has_non_utf8_enforcement() {
                return emit_hook_result(fail_closed_result(agy_hint, POLICY_DENY_MESSAGE));
            }
            let run = catch_unwind(AssertUnwindSafe(|| -> HookResult {
                let bytes = match read_stdin_bytes(2 * 1024 * 1024) {
                    Ok(b) => b,
                    Err((_, msg)) => {
                        return if enforced {
                            fail_closed_result(agy_hint, POLICY_DENY_MESSAGE)
                        } else {
                            HookResult::fail(1, msg)
                        };
                    }
                };
                dispatch_hook(
                    &bytes,
                    &mut env_map,
                    harness.as_deref(),
                    schemas_dir.as_deref(),
                    *assigned_hook,
                )
            }));
            let res = run.unwrap_or_else(|_| fail_closed_result(agy_hint, POLICY_DENY_MESSAGE));
            emit_hook_result(res)
        }
    }
}

fn execute_update(args: &TurnUpdateArgs) -> Result<(), (u8, String)> {
    let mut env_map = env_snapshot();
    let needs_stdin = matches!(
        args.mode.as_str(),
        "stop" | "comments" | "prepare-checkpoint"
    );
    let stdin_bytes = if needs_stdin {
        read_stdin_bytes(2 * 1024 * 1024)?
    } else {
        Vec::new()
    };
    let parsed_evt = if needs_stdin {
        serde_json::from_slice::<serde_json::Value>(&stdin_bytes).ok()
    } else {
        None
    };
    let h = detect_harness(args.harness.as_deref(), &env_map, parsed_evt.as_ref());
    let mapping = load_harness_mapping(h, args.schemas_dir.as_deref())
        .map_err(|e| (1, format!("tix turn hook: {e}")))?;
    let req = TurnUpdateRequest {
        mode: &args.mode,
        comment: args.comment.as_deref(),
        evidence: args.evidence.as_deref(),
        assigned_hook: args.assigned_hook,
        stdin_bytes: &stdin_bytes,
    };
    let (out, code) = run_turn_update(&req, &mut env_map, &mapping)
        .map_err(|e| (e.exit_code, format!("tix turn hook: {e}")))?;
    if !out.is_empty() {
        println!("{out}");
    }
    if code == 0 {
        Ok(())
    } else {
        Err((code, String::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[derive(Parser)]
    struct TestCli {
        #[command(subcommand)]
        command: TurnCommand,
    }

    #[test]
    fn parses_turn_subcommands() {
        assert!(TestCli::try_parse_from(["tix", "hook", "path-policy"]).is_ok());
        assert!(
            TestCli::try_parse_from([
                "tix",
                "hook",
                "intake",
                "--assigned-hook",
                "--harness",
                "claude"
            ])
            .is_ok()
        );
        assert!(TestCli::try_parse_from(["tix", "update", "stop", "--assigned-hook"]).is_ok());
        assert!(
            TestCli::try_parse_from(["tix", "role-guidance", "reviewer", "--task", "task-1"])
                .is_ok()
        );
        assert!(
            TestCli::try_parse_from(["tix", "pool", "status", "--loop-dir", "/tmp/loop"]).is_ok()
        );
    }
}
