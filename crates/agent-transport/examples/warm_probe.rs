//! Run one disposable native session against a synthetic loopback provider.

use std::{
    env, fs,
    io::Read,
    net::{Ipv4Addr, SocketAddrV4},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Duration,
};

use tixology_agent_transport::{Engine, Error, Launch, Session, TurnOutcome};

struct Probe<'a> {
    engine: Engine,
    name: &'a str,
    model: &'static str,
    port: u16,
    marker: &'a str,
}

fn parse(args: &[String]) -> Option<Probe<'_>> {
    let [name, port, marker] = args else {
        return None;
    };
    let (engine, model) = match name.as_str() {
        "codex" => (Engine::Codex, "gpt-6.2"),
        "opencode" => (Engine::OpenCode, "synthetic"),
        _ => return None,
    };
    let port: u16 = port.parse().ok()?;
    if port == 0 || marker.is_empty() {
        return None;
    }
    Some(Probe {
        engine,
        name,
        model,
        port,
        marker,
    })
}

#[derive(Debug)]
struct Diagnostic(&'static str, &'static str);

fn native(stage: &'static str, error: Error) -> Diagnostic {
    Diagnostic(
        stage,
        match error {
            Error::InvalidLaunch => "invalid_launch",
            Error::Unsupported => "unsupported",
            Error::IdentityMismatch => "identity_mismatch",
            Error::Timeout => "timeout",
            Error::Protocol => "protocol",
            Error::Io => "io",
            Error::Outstanding => "outstanding",
            Error::Uncertain => "uncertain",
        },
    )
}

fn io(stage: &'static str, error: std::io::Error) -> Diagnostic {
    use std::io::ErrorKind;
    Diagnostic(
        stage,
        match error.kind() {
            ErrorKind::NotFound => "not_found",
            ErrorKind::PermissionDenied => "permission_denied",
            ErrorKind::ReadOnlyFilesystem => "read_only_filesystem",
            ErrorKind::InvalidInput => "invalid_input",
            _ => "io",
        },
    )
}

fn execute(args: &[String]) -> Result<serde_json::Value, Diagnostic> {
    let probe = parse(args).ok_or(Diagnostic("arguments", "invalid_input"))?;
    let (pid, _, completed) = run(&probe)?;
    Ok(serde_json::json!({
        "engine": probe.name, "pid": pid, "session": completed.session_id, "turn": completed.turn_id,
    }))
}

fn run(
    probe: &Probe<'_>,
) -> Result<(u32, String, tixology_agent_transport::Completed), Diagnostic> {
    let parent = PathBuf::from(env::var_os("HOME").ok_or(Diagnostic("home", "missing"))?)
        .canonicalize()
        .map_err(|error| io("home", error))?;
    let home = tempfile::Builder::new()
        .prefix("tix-warm-probe-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)
        .map_err(|error| io("home_create", error))?;
    let launch = Launch {
        engine: probe.engine,
        executable: Path::new("/usr/local/bin")
            .join(probe.name)
            .canonicalize()
            .map_err(|error| io("executable", error))?,
        worktree: env::current_dir()
            .and_then(|path| path.canonicalize())
            .map_err(|error| io("worktree", error))?,
        home: home
            .path()
            .canonicalize()
            .map_err(|error| io("home", error))?,
        model: probe.model.to_owned(),
        plugins: vec![],
        loopback: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, probe.port)),
        startup_timeout: Duration::from_secs(30),
        turn_timeout: Duration::from_secs(30),
    };
    let mut session = Session::start(&launch).map_err(|error| native("startup", error))?;
    let pid = session
        .process_identity()
        .map_err(|error| native("process_identity", error))?
        .leader_pid();
    let startup = session.startup().session_id.clone();
    let accepted = session
        .submit(probe.marker)
        .map_err(|error| native("submit", error))?;
    let completed = session
        .wait(&accepted)
        .map_err(|error| native("completion", error))?;
    if completed.outcome != TurnOutcome::Succeeded
        || completed.session_id != startup
        || accepted.session_id != startup
        || completed.turn_id != accepted.turn_id
    {
        return Err(Diagnostic("completion", "invalid_receipt"));
    }
    session.stop().map_err(|error| native("stop", error))?;
    Ok((pid, startup, completed))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentInput {
    generation: u64,
    digest: String,
    engine: String,
    model: String,
    provider_port: u16,
    prompt: String,
}

fn execute_assignment(port: &str) -> Result<serde_json::Value, Diagnostic> {
    let mut wire = Vec::new();
    std::io::stdin()
        .take(65_537)
        .read_to_end(&mut wire)
        .map_err(|error| io("assignment_input", error))?;
    if wire.len() > 65_536 {
        return Err(Diagnostic("assignment_input", "too_large"));
    }
    let input: AssignmentInput = serde_json::from_slice(&wire)
        .map_err(|_| Diagnostic("assignment_input", "invalid_json"))?;
    let args = [input.engine, port.to_owned(), input.prompt];
    let probe = parse(&args).ok_or(Diagnostic("assignment_input", "invalid_launch"))?;
    if input.generation == 0
        || input.provider_port != probe.port
        || input.model != probe.model
        || input.digest.len() != 64
        || !input
            .digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(Diagnostic("assignment_input", "invalid_pins"));
    }
    let worktree = env::current_dir().map_err(|error| io("worktree", error))?;
    if worktree
        .read_dir()
        .map_err(|error| io("worktree", error))?
        .next()
        .is_some()
    {
        return Err(Diagnostic("worktree", "occupied"));
    }
    let (pid, startup, completed) = run(&probe)?;
    if worktree
        .read_dir()
        .map_err(|error| io("worktree", error))?
        .next()
        .is_some()
    {
        return Err(Diagnostic("worktree", "unsettled"));
    }
    Ok(serde_json::json!({
        "generation": input.generation, "digest": input.digest, "engine": probe.name,
        "model": probe.model, "provider_port": probe.port, "pid": pid, "startup":{"session":startup},
        "completion":{"session":completed.session_id,"turn":completed.turn_id},
        "handoff":{"session":completed.session_id,"turn":completed.turn_id,"status":"completed"}
    }))
}

fn main() -> ExitCode {
    let args = env::args().skip(1).collect::<Vec<_>>();
    let result = match args.as_slice() {
        [mode, port] if mode == "--assignment" => execute_assignment(port),
        _ => execute(&args),
    };
    match result {
        Ok(receipt) => {
            println!("{receipt}");
            ExitCode::SUCCESS
        }
        Err(Diagnostic(stage, code)) => {
            eprintln!("warm_probe failed stage={stage} code={code}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_pinned_engines_and_nonzero_ports() {
        let strings = |args: [&str; 3]| args.map(String::from);
        assert_eq!(
            parse(&strings(["codex", "1234", "marker"])).unwrap().model,
            "gpt-6.2"
        );
        assert_eq!(
            parse(&strings(["opencode", "1234", "marker"]))
                .unwrap()
                .model,
            "synthetic"
        );
        assert!(parse(&strings(["opencode", "0", "marker"])).is_none());
        assert!(parse(&strings(["claude", "1234", "marker"])).is_none());
        assert!(parse(&strings(["codex", "1234", ""])).is_none());
    }
}
