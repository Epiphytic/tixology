use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

use clap::Args;
use serde::Serialize;
use serde_json::Value;

use crate::{
    CLI_VERSION, Method, Options, Request, Url,
    session::{
        Target,
        doctor::{Probe, ProbeError},
    },
};

mod binding;
mod plugin;
pub(super) mod preflight;

const TOTAL: Duration = Duration::from_secs(4);
const PROBE: Duration = Duration::from_millis(600);
const MAX_FILE: u64 = 64 * 1024;

#[derive(Args, Clone)]
#[command(
    after_help = "Doctor reports compatibility and read access. To review hook trust and decide whether to enable the installed hooks, open /hooks in Codex from this checkout."
)]
pub(super) struct OptionsDoctor {
    /// Print structured diagnostics
    #[arg(long)]
    json: bool,
    /// Skip all service requests and verify local state only
    #[arg(long)]
    offline: bool,
    /// Inspect a particular installed agent-turn directory
    #[arg(long)]
    plugin_dir: Option<PathBuf>,
    /// Inspect this installed or retained agent-turn version
    #[arg(long)]
    plugin_version: Option<String>,
    /// Compare the live broker with the original enrollment's public signer
    #[arg(long)]
    expected_signer: Option<String>,
}

#[cfg(test)]
#[test]
fn doctor_help_explains_how_to_review_hook_trust() {
    use clap::Parser;
    let help = Options::try_parse_from(["tix", "doctor", "--help"])
        .err()
        .unwrap()
        .to_string();
    assert!(help.contains("/hooks"), "{help}");
    assert!(help.contains("review hook trust"), "{help}");
}

#[derive(Serialize)]
struct Check {
    code: &'static str,
    severity: &'static str,
    message: &'static str,
}

impl Check {
    fn ok(code: &'static str, message: &'static str) -> Self {
        Self {
            code,
            severity: "ok",
            message,
        }
    }
    fn info(code: &'static str, message: &'static str) -> Self {
        Self {
            code,
            severity: "info",
            message,
        }
    }
    fn warning(code: &'static str, message: &'static str) -> Self {
        Self {
            code,
            severity: "warning",
            message,
        }
    }
}

#[derive(Serialize)]
struct Report {
    version: u8,
    executable: &'static str,
    cli_version: &'static str,
    packaged_plugin_version: Option<String>,
    selected_plugin_version: Option<String>,
    protocols: [&'static str; 4],
    checks: Vec<Check>,
}

impl Report {
    fn empty() -> Self {
        let packaged = serde_json::from_str::<Value>(plugin::PACKAGED).unwrap_or(Value::Null);
        Self {
            version: 1,
            executable: env!("CARGO_BIN_NAME"),
            cli_version: CLI_VERSION,
            packaged_plugin_version: packaged["version"].as_str().map(str::to_owned),
            selected_plugin_version: None,
            protocols: [
                "bound-claim-next-v1",
                crate::agent::EXECUTION_BRIEF_PROTOCOL,
                crate::agent::DETACHED_REVIEW_PROTOCOL,
                crate::agent::ATTENDED_RECOVERY_PROTOCOL,
            ],
            checks: Vec::new(),
        }
    }
}

fn json_file(path: &Path) -> Result<Value, ()> {
    read_file(path, false)
}

fn private_json_file(path: &Path) -> Result<Value, ()> {
    read_file(path, true)
}

fn read_file(path: &Path, private: bool) -> Result<Value, ()> {
    let bytes = bounded_file(path, |metadata| {
        // SAFETY: geteuid has no pointer arguments and does not change process state.
        !private || (metadata.mode() & 0o077 == 0 && metadata.uid() == unsafe { libc::geteuid() })
    })?;
    serde_json::from_slice(&bytes).map_err(|_| ())
}

fn bounded_file(
    path: &Path,
    accept: impl FnOnce(&fs::Metadata) -> bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>, ()> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ())?;
    let metadata = file.metadata().map_err(|_| ())?;
    if !metadata.is_file() || metadata.len() > MAX_FILE || !accept(&metadata) {
        return Err(());
    }
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ())?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(());
    }
    Ok(bytes)
}

fn executable(path: &Path) -> Option<fs::Metadata> {
    fs::metadata(path)
        .ok()
        .filter(|metadata| metadata.is_file() && metadata.mode() & 0o111 != 0)
}

fn on_path(name: &str) -> Option<fs::Metadata> {
    let paths = env::var_os("PATH")?;
    env::split_paths(&paths)
        .take(128)
        .filter(|path| path.is_absolute())
        .find_map(|path| executable(&path.join(name)))
}

fn local_executables(checks: &mut Vec<Check>) {
    let selected = env::var_os("TIXOLOGY_TURN_BINARY").map(PathBuf::from);
    let running = env::current_exe().ok().and_then(|path| executable(&path));
    let same = |other: &fs::Metadata| {
        running
            .as_ref()
            .is_some_and(|current| (current.dev(), current.ino()) == (other.dev(), other.ino()))
    };
    let launcher = match selected {
        Some(path) if path.is_absolute() => executable(&path),
        Some(_) => None,
        None => on_path("tix"),
    };
    checks.push(match launcher {
        Some(binary) if same(&binary) => Check::ok(
            "launcher_executable_matches",
            "The launcher selects this executable.",
        ),
        Some(_) => Check::warning(
            "launcher_executable_differs",
            "Run doctor with the executable selected by the launcher.",
        ),
        None => Check::warning(
            "launcher_executable_missing",
            "Select an absolute executable or put tix on PATH.",
        ),
    });
    for (name, present, absent, action) in [
        (
            "codex",
            "adapter_codex_present",
            "adapter_codex_missing",
            "Put a supported Codex executable on PATH if this host uses Codex.",
        ),
        (
            "claude",
            "adapter_claude_present",
            "adapter_claude_missing",
            "Put a supported Claude Code executable on PATH if this host uses Claude Code.",
        ),
        (
            "agy",
            "adapter_agy_present",
            "adapter_agy_missing",
            "Put a supported agy executable on PATH if this host uses agy.",
        ),
        (
            "python3",
            "hook_python_present",
            "hook_python_missing",
            "Put Python 3 on PATH for the agent-turn hooks.",
        ),
    ] {
        checks.push(if on_path(name).is_some() {
            Check::ok(present, "An executable is available on PATH.")
        } else {
            Check::info(absent, action)
        });
    }
}

fn session_check(error: ProbeError) -> Check {
    let (code, message) = match error {
        ProbeError::Incomplete => (
            "session_incomplete",
            "Relaunch with the original socket and session capability together.",
        ),
        ProbeError::Invalid => (
            "session_invalid",
            "Relaunch with a valid inherited signing session.",
        ),
        ProbeError::Endpoint => (
            "session_endpoint_unavailable",
            "Check the original launcher's private session socket and permissions.",
        ),
        ProbeError::TimedOut => (
            "session_timeout",
            "Check that the original signing session is responsive.",
        ),
        ProbeError::Rejected => (
            "session_rejected",
            "Relaunch from the original enrolled signing session.",
        ),
        ProbeError::Profile => (
            "session_profile_mismatch",
            "Use the profile selected by the launcher.",
        ),
        ProbeError::Target => (
            "session_target_mismatch",
            "Use the project and origin selected by the launcher.",
        ),
        ProbeError::Lease => (
            "session_lease_missing_or_expired",
            "Recover the original claim with its enrolled signer before relaunching.",
        ),
        ProbeError::Protocol => (
            "session_protocol_unverified",
            "Verify that the launcher and CLI use compatible session protocols.",
        ),
    };
    Check::warning(code, message)
}

fn session(
    selection: &binding::Selection,
    turn: &Result<Option<binding::Turn>, Check>,
    end: Instant,
    checks: &mut Vec<Check>,
) -> Option<Probe> {
    let mut probe = match Probe::inherited(&selection.profile) {
        Ok(Some(probe)) => probe,
        Ok(None) => {
            checks.push(Check::info(
                "session_absent",
                "Launch with the enrolled signing session to verify authenticated compatibility.",
            ));
            return None;
        }
        Err(error) => {
            checks.push(session_check(error));
            return None;
        }
    };
    let Ok(target) = Target::new(selection.origin.as_deref(), selection.project.as_deref()) else {
        checks.push(Check::warning(
            "session_target_unavailable",
            "Supply the launcher origin and project to check this session.",
        ));
        return None;
    };
    let Ok(turn) = turn.as_ref() else {
        return None;
    };
    let key = match probe.key(end) {
        Ok(key) => key,
        Err(error) => {
            checks.push(session_check(error));
            return None;
        }
    };
    if selection
        .keys
        .iter()
        .any(|expected| expected != key.as_str())
    {
        checks.push(Check::warning(
            "session_signer_mismatch",
            "Recover the original enrolled signer before relaunching.",
        ));
        return None;
    }
    if turn
        .as_ref()
        .is_some_and(|turn| !turn.matches(selection, &key))
    {
        checks.push(Check::warning(
            "binding_signer_mismatch",
            "Recover the original binding for this signer and checkout.",
        ));
        return None;
    }
    if let Err(error) = probe.check(&target, turn.as_ref().map(|turn| turn.claim.as_str()), end) {
        checks.push(session_check(error));
        return None;
    }
    checks.push(Check::ok(
        "session_valid",
        "The inherited broker accepts the selected profile and project.",
    ));
    if turn.is_some() {
        checks.push(Check::ok(
            "binding_live_lease",
            "The broker confirms a live lease for the turn binding.",
        ));
    }
    Some(probe)
}

fn collect(
    args: OptionsDoctor,
    origin: Option<String>,
    project: Option<String>,
    profile: Option<String>,
    pointer: Option<PathBuf>,
    end: Instant,
) -> Report {
    let mut report = Report::empty();
    local_executables(&mut report.checks);
    if args.offline && args.plugin_dir.is_none() && args.plugin_version.is_none() {
        plugin::check_codex_marketplace(&mut report.checks);
    }
    report.selected_plugin_version = plugin::inspect(
        args.plugin_dir,
        args.plugin_version.as_deref(),
        &mut report.checks,
    );
    let selection = match binding::select(origin, project, profile, pointer, args.expected_signer) {
        Ok(selection) => selection,
        Err(check) => {
            report.checks.push(check);
            report.checks.push(Check::info(
                "service_unverified",
                "Resolve the local identity selection before probing the service.",
            ));
            return report;
        }
    };
    let turn = binding::Turn::read(&selection);
    let mut probe = session(&selection, &turn, end, &mut report.checks);
    let ticket = match &turn {
        Ok(turn) => turn.as_ref().map(|turn| turn.ticket.as_str()),
        Err(_) => None,
    };
    if args.offline {
        report.checks.push(Check::info(
            "service_offline",
            "The offline report leaves service protocols and permissions unverified.",
        ));
    } else if let (Some(origin), Some(project)) = (&selection.origin, &selection.project) {
        service(
            origin,
            project,
            ticket,
            probe.as_mut(),
            end,
            &mut report.checks,
        );
    } else {
        report.checks.push(Check::info(
            "service_target_missing",
            "Supply an origin and project, or run within the selected launcher environment.",
        ));
    }
    if let Err(check) = turn {
        report.checks.push(check);
    }
    report
}

fn get(
    url: &Url,
    authorization: Option<&str>,
    end: Instant,
) -> Result<ureq::http::Response<ureq::Body>, Check> {
    let timeout = end.saturating_duration_since(Instant::now()).min(PROBE);
    let failed = || {
        Check::warning(
            "service_unreachable",
            "Check the selected service and retry doctor when it is reachable.",
        )
    };
    if timeout.is_zero() {
        return Err(failed());
    }
    let agent = ureq::Agent::new_with_config(
        ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(timeout))
            .proxy(None)
            .build(),
    );
    let mut request = agent.get(url.as_str());
    if let Some(value) = authorization {
        request = request.header("Authorization", value);
    }
    request.call().map_err(|error| {
        if matches!(error, ureq::Error::Timeout(_)) {
            Check::warning(
                "service_timeout",
                "Check service latency and try the read again when it is responsive.",
            )
        } else {
            failed()
        }
    })
}

fn service(
    origin: &str,
    project: &str,
    ticket: Option<&str>,
    mut probe: Option<&mut Probe>,
    end: Instant,
    checks: &mut Vec<Check>,
) {
    let authenticated = probe.is_some();
    service_checks(ticket, authenticated, end, checks, |route, signed| {
        let url = Request::new(Method::GET, route, None)
            .url(origin, project)
            .map_err(|_| {
                Check::warning(
                    "service_target_invalid",
                    "Use a canonical origin and valid project ID.",
                )
            })?;
        let authorization = probe
            .as_deref_mut()
            .filter(|_| signed)
            .map(|broker| broker.sign_read(&url, end))
            .transpose()
            .map_err(session_check)?;
        get(
            &url,
            authorization.as_ref().map(|value| value.as_str()),
            end,
        )
    });
}

fn capabilities_check(response: Result<crate::HttpResponse, Check>) -> Check {
    let response = match response {
        Ok(response) => response,
        Err(check) => return check,
    };
    match response.status().as_u16() {
        401 | 403 => Check::warning(
            "service_capability_probe_denied",
            "The service denied the intake capability check. Signed read access is checked separately.",
        ),
        404 => Check::warning(
            "service_protocol_unavailable",
            "Verify the selected project and service support for the intake capability route.",
        ),
        200 => {
            let supported = response_json(response).is_some_and(|value| {
                value["linked_intake"] == "rdf-neighborhood-v1"
                    && value["execution_brief"] == crate::agent::EXECUTION_BRIEF_PROTOCOL
            });
            if supported {
                Check::ok(
                    "service_protocol_supported",
                    "The service advertises linked intake and execution brief support.",
                )
            } else {
                Check::warning(
                    "service_protocol_mismatch",
                    "Compare the selected service and CLI with the reviewed protocol versions.",
                )
            }
        }
        _ => Check::warning(
            "service_degraded",
            "Inspect service availability at the selected origin.",
        ),
    }
}

fn service_checks(
    ticket: Option<&str>,
    authenticated: bool,
    end: Instant,
    checks: &mut Vec<Check>,
    mut request: impl FnMut(&str, bool) -> Result<crate::HttpResponse, Check>,
) {
    checks.push(capabilities_check(request(
        "/tasks/intake-capabilities",
        authenticated,
    )));
    if !authenticated {
        checks.push(Check::info(
            "service_signed_read_unverified",
            "A checked inherited session is required to verify project read permission.",
        ));
        return;
    }
    if Instant::now() >= end {
        checks.push(Check::warning(
            "service_signed_read_unverified",
            "The diagnostic deadline expired before the signed read could run.",
        ));
        return;
    }
    let route = ticket.map_or_else(
        || "/tasks/ready".to_owned(),
        |ticket| format!("/nodes/{ticket}"),
    );
    match request(&route, true) {
        Ok(response) if response.status().is_success() => checks.push(Check::ok(
            "service_read_permitted",
            "The enrolled signer can read its ticket or ready queue.",
        )),
        Ok(response) if matches!(response.status().as_u16(), 401 | 403 | 404) => {
            let message = match response.status().as_u16() {
                401 => {
                    "The service rejected the signed read's authentication. Check the selected origin, project, and signer."
                }
                403 => {
                    "The service denied the signed read. Check the enrolled signer's grant for the ticket or queue."
                }
                _ => {
                    "The selected ticket or queue is unavailable to this signer. Check the project, binding, and grants."
                }
            };
            checks.push(Check::warning("service_read_denied", message));
        }
        Ok(_) => checks.push(Check::warning(
            "service_degraded",
            "Inspect service availability at the selected origin.",
        )),
        Err(check) => checks.push(check),
    }
    if let Some(ticket) = ticket {
        let route = format!("/tasks/{ticket}/detached-review");
        match request(&route, true) {
            Ok(response) => {
                let supported = response.status().is_success()
                    && response_json(response).is_some_and(|value| {
                        value["supported"] == true
                            && value["protocol"] == crate::agent::DETACHED_REVIEW_PROTOCOL
                    });
                checks.push(if supported {
                    Check::ok(
                        "detached_review_supported",
                        "The bound ticket advertises detached review support.",
                    )
                } else {
                    Check::warning(
                        "detached_review_unverified",
                        "Check the bound ticket's permissions and supported review workflow.",
                    )
                });
            }
            Err(check) => checks.push(check),
        }
    }
}

#[cfg(test)]
#[test]
fn capability_probe_denial_does_not_hide_a_successful_signed_read() {
    let mut requests = Vec::new();
    let mut checks = Vec::new();
    for denial in [401, 403, 404] {
        requests.clear();
        checks.clear();
        service_checks(
            None,
            true,
            Instant::now() + TOTAL,
            &mut checks,
            |route, signed| {
                assert!(signed);
                requests.push(route.to_owned());
                let status = match route {
                    "/tasks/intake-capabilities" => denial,
                    "/tasks/ready" => 200,
                    _ => panic!("unexpected request"),
                };
                Ok(ureq::http::Response::builder()
                    .status(status)
                    .body(ureq::Body::builder().data("[]"))
                    .unwrap())
            },
        );
        assert_eq!(requests, ["/tasks/intake-capabilities", "/tasks/ready"]);
        assert_eq!(checks[1].code, "service_read_permitted");
        assert_eq!(checks[1].severity, "ok");
    }
}

fn response_json(mut response: ureq::http::Response<ureq::Body>) -> Option<Value> {
    let body = response
        .body_mut()
        .with_config()
        .limit(16 * 1024)
        .read_to_vec()
        .ok()?;
    serde_json::from_slice(&body).ok()
}

pub(super) fn run(args: &OptionsDoctor, options: &Options) -> ExitCode {
    let json_output = args.json;
    let args = args.clone();
    let (origin, project, profile, pointer) = (
        options.origin.clone(),
        options.project.clone(),
        options.profile.clone(),
        options.identity_file.clone(),
    );
    let end = Instant::now() + TOTAL;
    let (send, receive) = mpsc::sync_channel(1);
    let _probe = thread::Builder::new().spawn(move || {
        let _ = send.send(collect(args, origin, project, profile, pointer, end));
    });
    let report = receive.recv_timeout(TOTAL).unwrap_or_else(|_| {
        let mut report = Report::empty();
        report.checks.push(Check::warning(
            "diagnostic_deadline",
            "Use --offline or check local configuration and service responsiveness.",
        ));
        report
    });
    let mut output = io::stdout().lock();
    let result = if json_output {
        serde_json::to_writer(&mut output, &report)
            .map_err(io::Error::other)
            .and_then(|()| writeln!(output))
    } else {
        writeln!(output, "{} {}", report.executable, report.cli_version).and_then(|()| {
            if let Some(version) = &report.selected_plugin_version {
                writeln!(output, "Selected agent-turn version {version}")?;
            }
            if let Some(version) = &report.packaged_plugin_version {
                writeln!(output, "CLI source agent-turn version {version}")?;
            }
            for check in report.checks {
                writeln!(
                    output,
                    "{} {}. {}",
                    check.severity, check.code, check.message
                )?;
            }
            Ok(())
        })
    };
    if result.is_ok() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
