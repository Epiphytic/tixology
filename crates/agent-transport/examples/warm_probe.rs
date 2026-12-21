//! Run one disposable native session against a synthetic loopback provider.

use std::{
    env, fs,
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
    let accepted = session.submit(probe.marker)?;
    let completed = session.wait(&accepted)?;
    if completed.outcome != TurnOutcome::Succeeded {
        return Err("native turn failed".into());
    }
    session.stop()?;
    Ok(serde_json::json!({
        "engine": probe.name, "pid": pid, "session": completed.session_id, "turn": completed.turn_id,
    }))
}

fn main() -> ExitCode {
    match execute(&env::args().skip(1).collect::<Vec<_>>()) {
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
