use super::{binding, get, on_path, response_json};
use crate::{
    Method, Options, Request,
    auth::signing_inputs,
    bounded_process::process_output,
    session::{Target, doctor::Probe},
};
use std::{
    env,
    ffi::OsStr,
    io::{self, Write},
    os::unix::ffi::OsStrExt,
    path::Path,
    process::ExitCode,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use tixology::role_preflight::{Check, FORMAT, Report, Role, Status};
use zeroize::Zeroizing;

const BUDGET: Duration = Duration::from_secs(4);
const CHECK_BUDGET: Duration = Duration::from_millis(3500);

#[derive(Clone, clap::Args)]
pub(crate) struct Args {
    /// Exact ticket ID
    task: String,
    /// Coordinator, builder, ontology-reviewer, technical-reviewer, or integrator
    #[arg(long)]
    role: String,
    /// Effective work revision expected by the caller
    #[arg(long)]
    revision: i64,
    /// Check only the local worktree and tools
    #[arg(long)]
    offline: bool,
    /// Print the versioned JSON report
    #[arg(long)]
    json: bool,
}

fn local(report: &mut Report, end: Instant) -> Option<std::path::PathBuf> {
    if on_path("git").is_none() {
        report.checks.push(Check::failed(
            "tools",
            "git_missing",
            "Put Git on the selected PATH.",
        ));
        return None;
    }
    report.checks.push(Check::pass("tools", "git_available"));
    let resolved = env::current_dir().ok().and_then(|cwd| {
        let (status, raw) = process_output(
            crate::workflow_review::git(&cwd)
                .args(["rev-parse", "--show-toplevel"])
                .env("GIT_OPTIONAL_LOCKS", "0"),
            8192,
            end,
        )
        .ok()?;
        status.success().then(|| {
            Path::new(OsStr::from_bytes(raw.strip_suffix(b"\n").unwrap_or(&raw))).to_owned()
        })
    });
    let Some(root) = resolved else {
        report.checks.push(Check::unavailable(
            "cleanup",
            "worktree_unverified",
            "Run preflight from the intended Git worktree.",
        ));
        return None;
    };
    if let Some(workspace) = env::var_os("TIXOLOGY_TURN_WORKSPACE") {
        let pinned = std::fs::canonicalize(workspace);
        let current = std::fs::canonicalize(&root);
        match (pinned, current) {
            (Ok(pinned), Ok(current)) if pinned == current => {}
            (Ok(_), Ok(_)) => {
                report.checks.push(Check::failed(
                    "cleanup",
                    "workspace_pin_mismatch",
                    "Run preflight in the worktree pinned by the launcher.",
                ));
                return None;
            }
            _ => {
                report.checks.push(Check::unavailable(
                    "cleanup",
                    "workspace_pin_unverified",
                    "Verify the pinned worktree before running preflight.",
                ));
                return None;
            }
        }
    }
    let mut command = crate::workflow_review::git(&root);
    command.env("GIT_OPTIONAL_LOCKS", "0").args([
        "-c",
        "core.fsmonitor=false",
        "status",
        "--porcelain=v1",
        "-z",
        "--untracked-files=all",
        "--ignored=matching",
        "--ignore-submodules=none",
    ]);
    match process_output(&mut command, 512 * 1024, end) {
        Ok((status, raw)) if status.success() && raw.is_empty() =>
            report.checks.push(Check::pass("cleanup", "worktree_clean")),
        Ok((status, _)) if status.success() => report.checks.push(Check::failed(
            "cleanup", "worktree_dirty", "Review staged, unstaged, untracked and ignored files. Preserve the changes before selecting a clean worktree.",
        )),
        _ => report.checks.push(Check::unavailable("cleanup", "worktree_status_unverified", "Run a read-only Git status check and retry preflight.")),
    }
    Some(root)
}

#[derive(Clone)]
struct Selection {
    origin: Option<String>,
    project: Option<String>,
    profile: Option<String>,
    pointer: Option<std::path::PathBuf>,
}

fn remote(selection: Selection, report: &Report, end: Instant) -> Result<Report, Check> {
    let selected = binding::select(
        selection.origin,
        selection.project,
        selection.profile,
        selection.pointer,
        None,
    )
    .map_err(|check| Check::failed("service", check.code, check.message))?;
    let (Some(origin), Some(project)) = (&selected.origin, &selected.project) else {
        return Err(Check::unavailable(
            "service",
            "service_target_missing",
            "Supply the selected origin and project or use an enrolled launcher.",
        ));
    };
    let signed = || {
        Check::unavailable(
            "service",
            "signer_unavailable",
            "Use the existing signing session for this project.",
        )
    };
    let turn = binding::Turn::read(&selected)
        .map_err(|check| Check::failed("service", check.code, check.message))?;
    if turn
        .as_ref()
        .is_some_and(|turn| turn.ticket != report.task_id)
    {
        return Err(Check::failed(
            "service",
            "binding_ticket_mismatch",
            "Use the task selected by the inherited launch.",
        ));
    }
    let route = format!(
        "/tasks/{}/preflight?role={}&revision={}",
        report.task_id,
        report.role.name(),
        report.expected_revision
    );
    let url = Request::new(Method::GET, route, None)
        .url(origin, project)
        .map_err(|_| {
            Check::failed(
                "service",
                "service_target_invalid",
                "Use a valid origin and project ID.",
            )
        })?;
    let matches = |key: &str| {
        selected.keys.iter().all(|expected| expected == key)
            && turn
                .as_ref()
                .is_none_or(|turn| turn.matches(&selected, key))
    };
    let mismatch = || {
        Check::failed(
            "service",
            "signer_mismatch",
            "Recover the inherited signing identity for this workspace.",
        )
    };
    let (header, principal) =
        if let Some(mut probe) = Probe::inherited(&selected.profile).map_err(|_| signed())? {
            let key = probe.key(end).map_err(|_| signed())?;
            if !matches(&key) {
                return Err(mismatch());
            }
            let target = Target::new(Some(origin), Some(project)).map_err(|_| signed())?;
            probe
                .check(&target, turn.as_ref().map(|turn| turn.claim.as_str()), end)
                .map_err(|_| signed())?;
            (
                probe.sign_read(&url, end).map_err(|_| signed())?,
                key.to_string(),
            )
        } else {
            let secret = Zeroizing::new(env::var("TIXOLOGY_SECRET_KEY").map_err(|_| signed())?);
            let key = tixology_identity::public_key(&secret).map_err(|_| signed())?;
            if !matches(&key) {
                return Err(mismatch());
            }
            let (time, nonce) = signing_inputs().map_err(|_| signed())?;
            let header = tixology_identity::sign(&secret, url.as_str(), "GET", &[], time, &nonce)
                .map_err(|_| signed())?;
            (Zeroizing::new(header), key)
        };
    let response = get(&url, Some(&header), end).map_err(|check| {
        Check::unavailable(
            "service",
            check.code,
            "Check the service connection and retry this read.",
        )
    })?;
    let status = response.status().as_u16();
    let value = response_json(response);
    match status {
        200 => {}
        404 if value
            .as_ref()
            .is_some_and(|reply| reply["error"] == "route not found") =>
        {
            return Err(Check::unavailable(
                "service",
                "preflight_route_unavailable",
                "Use a service that supports role-preflight-v1.",
            ));
        }
        401 | 403 | 404 => {
            return Err(Check::failed(
                "service",
                "task_read_denied",
                "Check the task ID and the signing identity's read grant.",
            ));
        }
        _ => {
            return Err(Check::unavailable(
                "service",
                "service_degraded",
                "Check service availability and retry this read.",
            ));
        }
    }
    let invalid = || {
        Check::unavailable(
            "service",
            "preflight_report_unverified",
            "Verify that the CLI and service support role-preflight-v1.",
        )
    };
    let result: Report =
        serde_json::from_value(value.ok_or_else(invalid)?).map_err(|_| invalid())?;
    if !valid_remote(report, &result, &principal) {
        return Err(invalid());
    }
    Ok(result)
}

fn valid_remote(request: &Report, result: &Report, principal: &str) -> bool {
    const CHECKS: [&str; 5] = [
        "revision",
        "prerequisites",
        "authority",
        "evidence",
        "handoff",
    ];
    result.format == FORMAT
        && result.task_id == request.task_id
        && result.role == request.role
        && result.principal.as_deref() == Some(principal)
        && result.expected_revision == request.expected_revision
        && result
            .effective_revision
            .is_some_and(|revision| (1..=9_007_199_254_740_991).contains(&revision))
        && result.checks.len() == CHECKS.len()
        && CHECKS
            .iter()
            .all(|name| result.checks.iter().any(|check| check.check == *name))
        && result.checks.iter().all(|check| {
            (check.check != "revision"
                || check.status != Status::Pass
                || result.effective_revision == Some(request.expected_revision))
                && !check.code.is_empty()
                && check.code.len() <= 128
                && check
                    .code
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
                && match (&check.action, check.status) {
                    (None, Status::Pass) => true,
                    (Some(action), Status::Failed | Status::Unavailable) => {
                        !action.is_empty()
                            && action.len() <= 512
                            && !action.chars().any(char::is_control)
                    }
                    _ => false,
                }
        })
        && result.artifact_head.as_deref().is_none_or(|head| {
            matches!(head.len(), 40 | 64) && crate::workflow_review::lower_hex(head, head.len())
        })
        && result
            .workflow_digest
            .as_deref()
            .is_none_or(|digest| crate::workflow_review::lower_hex(digest, 64))
        && result.transition.as_deref().is_none_or(|transition| {
            !transition.is_empty()
                && transition.len() <= 2048
                && !transition.chars().any(char::is_control)
        })
}

fn collect(args: &Args, role: Role, selection: Selection, end: Instant) -> Report {
    let mut report = Report::new(&args.task, role, args.revision);
    let root = local(&mut report, end);
    if args.offline {
        report.checks.push(Check::unavailable(
            "service",
            "offline",
            "Run preflight online to verify role authority, revision and evidence.",
        ));
        return report;
    }
    match remote(selection, &report, end) {
        Ok(remote) => {
            report.principal = remote.principal;
            report.effective_revision = remote.effective_revision;
            report.workflow_digest = remote.workflow_digest;
            report.transition = remote.transition;
            report.artifact_head = remote.artifact_head;
            report.checks.extend(remote.checks);
        }
        Err(check) => {
            report.checks.push(check);
            return report;
        }
    }
    if report.workflow_digest.is_some() {
        report
            .checks
            .push(if cfg!(feature = "workflow-role-preview") {
                Check::pass("workflow_tools", "qualified_cli_adapters_present")
            } else {
                Check::unavailable(
                    "workflow_tools",
                    "preview_cli_required",
                    "Use a CLI build with the qualified workflow role adapters.",
                )
            });
    }
    if let Some(head) = report.artifact_head.as_deref() {
        let check = if let Some(root) = root.filter(|_| {
            matches!(head.len(), 40 | 64) && crate::workflow_review::lower_hex(head, head.len())
        }) {
            match process_output(
                crate::workflow_review::git(&root)
                    .env("GIT_OPTIONAL_LOCKS", "0")
                    .args(["cat-file", "-e", &format!("{head}^{{commit}}")]),
                4096,
                end,
            ) {
                Ok((status, _)) if status.success() => {
                    Check::pass("local_evidence", "artifact_object_present")
                }
                Ok(_) => Check::failed(
                    "local_evidence",
                    "artifact_object_missing",
                    "Use the checkout containing the reviewed artifact commit.",
                ),
                Err(_) => Check::unavailable(
                    "local_evidence",
                    "artifact_object_unverified",
                    "Verify the reviewed artifact commit in the local checkout.",
                ),
            }
        } else {
            Check::unavailable(
                "local_evidence",
                "artifact_object_unverified",
                "Verify the reviewed artifact commit in the intended worktree.",
            )
        };
        report.checks.push(check);
    }
    report
}

pub(crate) fn run(args: &Args, options: &Options) -> ExitCode {
    let Ok(role) = args.role.parse::<Role>() else {
        eprintln!(
            "Choose --role coordinator, builder, ontology-reviewer, technical-reviewer or integrator."
        );
        return ExitCode::from(2);
    };
    if crate::validate_id(&args.task).is_err()
        || !(1..=9_007_199_254_740_991).contains(&args.revision)
    {
        eprintln!("Use a valid ticket ID and an exact positive --revision.");
        return ExitCode::from(2);
    }
    let bounded = Instant::now() + CHECK_BUDGET;
    let (send, receive) = mpsc::sync_channel(1);
    let fallback = Report::new(&args.task, role, args.revision);
    let selection = Selection {
        origin: options.origin.clone(),
        project: options.project.clone(),
        profile: options.profile.clone(),
        pointer: options.identity_file.clone(),
    };
    let output_json = args.json;
    let args = args.clone();
    let _probe = thread::Builder::new().spawn(move || {
        let _ = send.send(collect(&args, role, selection, bounded));
    });
    let report = receive.recv_timeout(BUDGET).unwrap_or_else(|_| {
        let mut fallback = fallback;
        fallback.checks.push(Check::unavailable(
            "preflight",
            "preflight_timeout",
            "Check the local tools and service latency, then retry.",
        ));
        fallback
    });
    let status = report.status();
    let mut output = io::stdout().lock();
    let written = if output_json {
        serde_json::to_writer(&mut output, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(output))
    } else {
        (|| -> io::Result<()> {
            writeln!(
                output,
                "{} {} revision {}",
                report.task_id,
                role.name(),
                report.expected_revision
            )?;
            for item in &report.checks {
                write!(output, "{:?} {} {}", item.status, item.check, item.code)?;
                if let Some(action) = &item.action {
                    write!(output, ". {action}")?;
                }
                writeln!(output)?;
            }
            Ok(())
        })()
    };
    if written.is_err() {
        return ExitCode::FAILURE;
    }
    match status {
        Status::Pass => ExitCode::SUCCESS,
        Status::Failed => ExitCode::FAILURE,
        Status::Unavailable => ExitCode::from(4),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTOR: &str = "fixture-signer";
    fn response() -> Report {
        let mut report = Report::new("job", Role::Builder, 7);
        report.principal = Some(ACTOR.into());
        report.effective_revision = Some(7);
        for check in [
            "revision",
            "prerequisites",
            "authority",
            "evidence",
            "handoff",
        ] {
            report.checks.push(Check::pass(check, "verified"));
        }
        report
    }

    #[test]
    fn remote_report_requires_five_expected_checks_and_exact_identity_and_revision() {
        let request = Report::new("job", Role::Builder, 7);
        let mut reply = response();
        assert!(valid_remote(&request, &reply, ACTOR));
        reply.checks[4] = Check::pass("authority", "duplicate");
        assert!(!valid_remote(&request, &reply, ACTOR));
        reply.checks[4] = Check::pass("cleanup", "local_only");
        assert!(!valid_remote(&request, &reply, ACTOR));
        reply = response();
        reply.effective_revision = Some(8);
        assert!(!valid_remote(&request, &reply, ACTOR));
        reply = response();
        assert!(!valid_remote(&request, &reply, "different-signer"));
    }
}
