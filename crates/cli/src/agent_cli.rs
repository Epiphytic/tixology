use std::{
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

use clap::{Args, Subcommand, ValueEnum};
use serde_json::{Value, json};

use crate::Result;

#[path = "agent_cli/files.rs"]
mod files;
use files::{adjacent_helper, effective_config, signed_input};

#[derive(Args)]
pub(crate) struct Agent {
    /// Print the planned operation without running a helper or reading input.
    #[arg(long, global = true)]
    dry_run: bool,
    #[command(subcommand)]
    action: Action,
}

#[derive(Args)]
struct Local {
    /// Absolute path to the operator's private daemon root.
    #[arg(long)]
    root: PathBuf,
}

#[derive(Args)]
struct Shared {
    /// Absolute path to the helper's private, scoped policy.
    #[arg(long)]
    policy: PathBuf,
}

#[derive(Args)]
struct SignedLocal {
    #[command(flatten)]
    local: Local,
    /// Private file containing a pre-signed operator lifecycle control.
    #[arg(long)]
    signed: PathBuf,
}

#[derive(Args)]
struct Recovery {
    #[command(flatten)]
    local: Local,
    #[arg(long, requires_all = ["instance", "generation", "watermark"])]
    journal: Option<PathBuf>,
    #[arg(long, requires = "journal")]
    instance: Option<String>,
    #[arg(long, requires = "journal")]
    generation: Option<u64>,
    #[arg(long, requires = "journal")]
    watermark: Option<u64>,
}

impl Recovery {
    fn plan(&self, action: &'static str, verb: &str) -> Result<Plan> {
        let mut plan = Plan::local(action, "tix-agent-recover", &self.local, verb)?;
        if let Some(path) = &self.journal {
            plan.args.extend([
                "--journal".into(),
                path_arg(path)?,
                "--instance".into(),
                self.instance.clone().ok_or("missing journal instance")?,
                "--generation".into(),
                self.generation
                    .ok_or("missing journal generation")?
                    .to_string(),
                "--watermark".into(),
                self.watermark
                    .ok_or("missing journal watermark")?
                    .to_string(),
            ]);
        }
        Ok(plan)
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Restart {
    /// Restart only the paused daemon process. Retains assignments and state.
    Fresh,
    /// Unpause a recovered daemon after its pending upgrade is resolved.
    Resume,
}

#[derive(Subcommand)]
enum Action {
    /// Install the current user's service definition.
    Install(Local),
    /// Register a listener using an operator-signed lifecycle control.
    Enroll(SignedLocal),
    /// Apply the root's trusted config.json.
    Configure(Local),
    /// Apply an operation to a CI listener in the private daemon root.
    CiListener {
        #[command(flatten)]
        local: Local,
        id: String,
        /// Private JSON file containing the host operation.
        #[arg(long)]
        input: PathBuf,
    },
    /// Read the accepted, effective local listener configuration.
    EffectiveConfig(Local),
    /// Enable startup through the current user's manager.
    Persist(Local),
    /// List daemon listeners and current local state.
    ///
    /// Run tix agent list --root /absolute/private/daemon-root with tix-agentd
    /// beside the CLI. Managed pool state is separate from this local daemon.
    List(Local),
    /// Read local environment placement status without changing provider state.
    PlacementStatus {
        /// Absolute path to the private provider SQLite ledger.
        #[arg(long)]
        ledger: PathBuf,
        /// Absolute path to the pinned provider policy JSON.
        #[arg(long)]
        provider_policy: PathBuf,
    },
    /// List shared status through the reader policy.
    ListShared(Shared),
    /// Start the exact service in the user manager.
    Start(Local),
    /// Stop the exact service in the user manager.
    Stop(Local),
    /// Hold a listener through an operator-signed control.
    Sleep(SignedLocal),
    /// Drain a listener through an operator-signed control.
    Drain(SignedLocal),
    /// Restart or unpause the daemon. Assignment handoff is separate.
    Restart {
        #[command(flatten)]
        local: Local,
        #[arg(long, value_enum)]
        mode: Restart,
    },
    /// Apply the operator-staged listener count in private config.json.
    Scale(Local),
    /// Verify a digest-pinned candidate in a stopped, paused service.
    Upgrade {
        #[command(flatten)]
        local: Local,
        #[arg(long)]
        candidate: PathBuf,
        #[arg(long)]
        sha256: String,
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        format_floor: u32,
    },
    /// Inspect local recovery state without changing it.
    Inspect(Recovery),
    /// Submit a scoped issuer command through the existing signing session.
    Send {
        #[command(flatten)]
        shared: Shared,
        operation: String,
        #[arg(long)]
        payload_file: PathBuf,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=i64::MAX as u64))]
        expires_at: u64,
    },
    /// Follow the exact command using bounded read-only polling.
    Follow {
        #[command(flatten)]
        shared: Shared,
        operation: String,
    },
    /// Read the exact retained operation after a disconnected submission.
    Result {
        #[command(flatten)]
        shared: Shared,
        operation: String,
    },
    /// Reconcile verified event pages from the retained cursor.
    Reconcile {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        context: PathBuf,
    },
    /// Inspect and reconcile interrupted local upgrade state.
    ReconcileRecovery(Recovery),
}

struct Plan {
    action: &'static str,
    helper: Option<&'static str>,
    args: Vec<String>,
    signed: Option<(&'static str, PathBuf)>,
    effective_root: Option<PathBuf>,
    ci_input: Option<PathBuf>,
}

fn path_arg(path: &Path) -> Result<String> {
    path.to_str()
        .filter(|_| path.is_absolute())
        .map(str::to_owned)
        .ok_or_else(|| "expected an absolute UTF-8 path".into())
}

fn operation_arg(operation: &str) -> Result<String> {
    if !operation.is_empty()
        && operation.len() <= 64
        && !operation.starts_with('-')
        && operation
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    {
        return Ok(operation.into());
    }
    Err("invalid operation ID".into())
}

impl Plan {
    fn helper(action: &'static str, helper: &'static str, args: Vec<String>) -> Self {
        Self {
            action,
            helper: Some(helper),
            args,
            signed: None,
            effective_root: None,
            ci_input: None,
        }
    }

    fn local(
        action: &'static str,
        helper: &'static str,
        local: &Local,
        command: &str,
    ) -> Result<Self> {
        Ok(Self::helper(
            action,
            helper,
            vec!["--root".into(), path_arg(&local.root)?, command.into()],
        ))
    }

    fn scoped(
        action: &'static str,
        helper: &'static str,
        shared: &Shared,
        command: &str,
    ) -> Result<Self> {
        Ok(Self::helper(
            action,
            helper,
            vec!["--policy".into(), path_arg(&shared.policy)?, command.into()],
        ))
    }

    fn signed(action: &'static str, expected: &'static str, signed: &SignedLocal) -> Result<Self> {
        path_arg(&signed.signed)?;
        let mut plan = Self::local(action, "tix-agentd", &signed.local, "lifecycle-control")?;
        plan.signed = Some((expected, signed.signed.clone()));
        Ok(plan)
    }

    fn helper_output(&self, code: u8, output: &[u8]) -> (u8, Value) {
        let needs_receipt = !matches!(self.action, "install" | "persist" | "start" | "stop");
        let value: Value = serde_json::from_slice(output).unwrap_or(Value::Null);
        let may_be_unconfirmed = matches!(self.action, "send" | "upgrade");
        let valid = if matches!(self.action, "send" | "follow" | "result") {
            let operation = self.args.get(3).map(String::as_str);
            operation.is_some()
                && value.get("operation").and_then(Value::as_str) == operation
                && value
                    .get("version")
                    .and_then(Value::as_u64)
                    .is_some_and(|version| version > 0)
                && value.get("state").and_then(Value::as_str).is_some()
        } else {
            value.as_object().is_some_and(|object| !object.is_empty())
        };
        let (code, outcome) = match code {
            0 | 3 if needs_receipt && !valid => {
                if may_be_unconfirmed {
                    (4, "unconfirmed")
                } else {
                    (1, "error")
                }
            }
            0 => (0, "ok"),
            3 => (3, "pending"),
            4 => (4, "unconfirmed"),
            _ if may_be_unconfirmed => (code, "unconfirmed"),
            _ => (code, "error"),
        };
        (code, self.format(outcome, Some(i32::from(code)), value))
    }

    fn format(&self, outcome: &str, code: Option<i32>, output: Value) -> Value {
        json!({
            "schema": "tix.agent.v1",
            "action": self.action,
            "outcome": outcome,
            "helper": self.helper,
            "args": self.args,
            "signed_input": self.signed.is_some(),
            "exit_code": code,
            "result": output,
        })
    }
}

impl Action {
    fn plan(&self) -> Result<Plan> {
        const DAEMON: &str = "tix-agentd";
        const RECOVER: &str = "tix-agent-recover";
        const COMMAND: &str = "tix-agent-command";
        match self {
            Self::Install(local) => Plan::local("install", DAEMON, local, "install"),
            Self::Enroll(signed) => Plan::signed("enroll", "register", signed),
            Self::Configure(local) => Plan::local("configure", DAEMON, local, "reload"),
            Self::CiListener { local, id, input } => {
                path_arg(input)?;
                let mut plan = Plan::local("ci-listener", DAEMON, local, "ci-listener")?;
                plan.args.extend(["--".into(), id.clone()]);
                plan.ci_input = Some(input.clone());
                Ok(plan)
            }
            Self::EffectiveConfig(local) => Ok(Plan {
                action: "effective-config",
                helper: None,
                args: vec!["--root".into(), path_arg(&local.root)?],
                signed: None,
                effective_root: Some(local.root.clone()),
                ci_input: None,
            }),
            Self::Persist(local) => Plan::local("persist", DAEMON, local, "enable"),
            Self::List(local) => Plan::local("list", DAEMON, local, "status"),
            Self::PlacementStatus {
                ledger,
                provider_policy,
            } => Ok(Plan::helper(
                "placement-status",
                "tix-agent-status",
                vec![
                    "placement".into(),
                    "--ledger".into(),
                    path_arg(ledger)?,
                    "--provider-policy".into(),
                    path_arg(provider_policy)?,
                ],
            )),
            Self::ListShared(shared) => {
                Plan::scoped("list-shared", "tix-agent-status", shared, "list")
            }
            Self::Start(local) => Plan::local("start", DAEMON, local, "start"),
            Self::Stop(local) => Plan::local("stop", DAEMON, local, "service-stop"),
            Self::Sleep(signed) => Plan::signed("sleep", "hold", signed),
            Self::Drain(signed) => Plan::signed("drain", "drain", signed),
            Self::Restart {
                local,
                mode: Restart::Fresh,
            } => Plan::local("restart-fresh", RECOVER, local, "restart"),
            Self::Restart {
                local,
                mode: Restart::Resume,
            } => Plan::local("restart-resume", RECOVER, local, "resume"),
            Self::Scale(local) => Plan::local("scale", DAEMON, local, "reload"),
            Self::Upgrade {
                local,
                candidate,
                sha256,
                format_floor,
            } => {
                if sha256.len() != 64
                    || !sha256
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                {
                    return Err("expected a lowercase SHA-256 digest".into());
                }
                let mut plan = Plan::local("upgrade", RECOVER, local, "supervise-upgrade")?;
                plan.args.extend([
                    "--candidate".into(),
                    path_arg(candidate)?,
                    "--sha256".into(),
                    sha256.clone(),
                    "--format-floor".into(),
                    format_floor.to_string(),
                ]);
                Ok(plan)
            }
            Self::Inspect(recovery) => recovery.plan("inspect", "inspect"),
            Self::Send {
                shared,
                operation,
                payload_file,
                expires_at,
            } => {
                let mut plan = Plan::scoped("send", COMMAND, shared, "send")?;
                plan.args.extend([
                    operation_arg(operation)?,
                    "--payload-file".into(),
                    path_arg(payload_file)?,
                    "--expires-at".into(),
                    expires_at.to_string(),
                ]);
                Ok(plan)
            }
            Self::Follow { shared, operation } | Self::Result { shared, operation } => {
                let action = if matches!(self, Self::Follow { .. }) {
                    "follow"
                } else {
                    "result"
                };
                let mut plan = Plan::scoped(action, COMMAND, shared, action)?;
                plan.args.push(operation_arg(operation)?);
                Ok(plan)
            }
            Self::Reconcile { state, context } => Ok(Plan::helper(
                "reconcile",
                "tix-agent-router",
                vec![
                    "--state".into(),
                    path_arg(state)?,
                    "poll".into(),
                    "--context".into(),
                    path_arg(context)?,
                ],
            )),
            Self::ReconcileRecovery(recovery) => recovery.plan("reconcile-recovery", "reconcile"),
        }
    }
}

impl Agent {
    pub(crate) fn run(&self, scope_override: bool) -> ExitCode {
        let result = if scope_override {
            Err(
                "agent scope comes from the selected private root, policy or routing context"
                    .into(),
            )
        } else {
            self.execute()
        };
        match result {
            Ok((code, output)) => emit(code, &output),
            Err(error) => {
                eprintln!("tix agent: {error}");
                emit(
                    1,
                    &json!({"schema":"tix.agent.v1","outcome":"error","exit_code":1,"result":null}),
                )
            }
        }
    }

    fn execute(&self) -> Result<(u8, Value)> {
        let plan = self.action.plan()?;
        if self.dry_run {
            return Ok((0, plan.format("planned", None, Value::Null)));
        }
        if let Some(root) = &plan.effective_root {
            return Ok((0, plan.format("ok", Some(0), effective_config(root)?)));
        }
        let helper = plan.helper.ok_or("missing agent helper")?;
        let binary = adjacent_helper(&std::env::current_exe()?.canonicalize()?, helper)
            .map_err(|error| format!("cannot use adjacent helper {helper}: {error}"))?;
        let stdin = match (&plan.signed, &plan.ci_input) {
            (Some((action, path)), _) => Stdio::from(signed_input(path, action)?),
            (None, Some(path)) => Stdio::from(files::private_file(path)?),
            (None, None) => Stdio::null(),
        };
        let mut child = Command::new(binary);
        child.args(&plan.args);
        let result = crate::bounded_process::process_output_input(
            &mut child,
            stdin,
            1024 * 1024,
            Instant::now() + Duration::from_secs(90),
        );
        let (status, output) = match result {
            Ok(output) => output,
            Err(error) if matches!(plan.action, "send" | "upgrade") => {
                eprintln!("tix agent: {error}");
                return Ok((4, plan.format("unconfirmed", Some(4), Value::Null)));
            }
            Err(error) => return Err(error),
        };
        let code = status
            .code()
            .and_then(|code| u8::try_from(code).ok())
            .unwrap_or(1);
        Ok(plan.helper_output(code, &output))
    }
}

fn emit(code: u8, output: &Value) -> ExitCode {
    use std::io::Write;
    if writeln!(std::io::stdout().lock(), "{output}").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}

#[cfg(test)]
#[path = "agent_cli/tests.rs"]
mod tests;
