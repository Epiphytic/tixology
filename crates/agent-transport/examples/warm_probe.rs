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

use tixology_agent_transport::{Engine, Launch, Session, TurnOutcome};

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

fn execute(args: &[String]) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let probe = parse(args).ok_or("expected ENGINE PORT MARKER")?;
    let (pid, _, completed) = run(&probe)?;
    Ok(serde_json::json!({
        "engine": probe.name, "pid": pid, "session": completed.session_id, "turn": completed.turn_id,
    }))
}

fn run(
    probe: &Probe<'_>,
) -> Result<(u32, String, tixology_agent_transport::Completed), Box<dyn std::error::Error>> {
    let parent = PathBuf::from(env::var_os("HOME").ok_or("missing HOME")?).canonicalize()?;
    let home = tempfile::Builder::new()
        .prefix("tix-warm-probe-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(parent)?;
    let launch = Launch {
        engine: probe.engine,
        executable: Path::new("/usr/local/bin")
            .join(probe.name)
            .canonicalize()?,
        worktree: env::current_dir()?.canonicalize()?,
        home: home.path().canonicalize()?,
        model: probe.model.to_owned(),
        plugins: vec![],
        loopback: Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, probe.port)),
        startup_timeout: Duration::from_secs(30),
        turn_timeout: Duration::from_secs(30),
    };
    let mut session = Session::start(&launch)?;
    let pid = session.process_identity()?.leader_pid();
    let startup = session.startup().session_id.clone();
    let accepted = session.submit(probe.marker)?;
    let completed = session.wait(&accepted)?;
    if completed.outcome != TurnOutcome::Succeeded
        || completed.session_id != startup
        || accepted.session_id != startup
        || completed.turn_id != accepted.turn_id
    {
        return Err("native turn failed".into());
    }
    session.stop()?;
    Ok((pid, startup, completed))
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentInput {
    generation: u64,
    digest: String,
    engine: String,
    model: String,
    prompt: String,
}

fn execute_assignment(port: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut wire = Vec::new();
    std::io::stdin().take(65_537).read_to_end(&mut wire)?;
    if wire.len() > 65_536 {
        return Err("assignment input too large".into());
    }
    let input: AssignmentInput = serde_json::from_slice(&wire)?;
    let args = [input.engine, port.to_owned(), input.prompt];
    let probe = parse(&args).ok_or("invalid assignment launch")?;
    if input.generation == 0
        || input.model != probe.model
        || input.digest.len() != 64
        || !input
            .digest
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err("invalid assignment pins".into());
    }
    let worktree = env::current_dir()?;
    if worktree.read_dir()?.next().is_some() {
        return Err("workspace is occupied".into());
    }
    let (pid, startup, completed) = run(&probe)?;
    if worktree.read_dir()?.next().is_some() {
        return Err("workspace has unsettled changes".into());
    }
    Ok(serde_json::json!({
        "generation": input.generation, "digest": input.digest, "engine": probe.name,
        "model": probe.model, "pid": pid, "startup":{"session":startup},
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
        Err(_) => {
            eprintln!("warm_probe failed");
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
