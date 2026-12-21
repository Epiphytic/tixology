use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
    time::Duration,
};
use tixology_agent_transport::{Engine, Error, Launch, Session};

fn launch(root: &Path, executable: &Path) -> Launch {
    let home = root.join("home");
    let worktree = root.join("work");
    for path in [&home, &worktree] {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }
    Launch {
        engine: Engine::OpenCode,
        executable: executable.to_owned(),
        worktree,
        home,
        model: "synthetic".into(),
        plugins: vec![],
        loopback: None,
        startup_timeout: Duration::from_secs(5),
        turn_timeout: Duration::from_secs(5),
    }
}

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

#[test]
fn requires_explicit_disposable_loopback() {
    let root = fixture();
    let launch = launch(
        &root.path().canonicalize().unwrap(),
        Path::new("/usr/bin/false"),
    );
    assert!(matches!(Session::start(&launch), Err(Error::InvalidLaunch)));
    assert!(!launch.home.join(".tix-native-session").exists());
}

#[test]
#[ignore = "requires native OpenCode and only uses a synthetic loopback model"]
fn real_opencode_runs_two_distinct_fresh_sessions() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpListener},
        sync::mpsc,
    };
    use tixology_agent_transport::TurnOutcome;
    let binary = std::fs::canonicalize(
        std::env::var_os("TIX_TEST_OPENCODE").expect("set TIX_TEST_OPENCODE to the executable"),
    )
    .unwrap();
    let private_binary = fixture();
    let executable = private_binary
        .path()
        .canonicalize()
        .unwrap()
        .join("opencode");
    fs::copy(binary, &executable).unwrap();
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let SocketAddr::V4(endpoint) = listener.local_addr().unwrap() else {
        panic!()
    };
    let (messages, received) = mpsc::channel();
    let (finish, stop) = mpsc::channel();
    listener.set_nonblocking(true).unwrap();
    let provider = std::thread::spawn(move || {
        loop {
            let mut stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    match stop.recv_timeout(Duration::from_millis(20)) {
                        Err(mpsc::RecvTimeoutError::Timeout) => continue,
                        _ => break,
                    }
                }
                Err(error) => panic!("{error}"),
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.starts_with("POST /v1/chat/completions "));
            let mut length = None;
            loop {
                line.clear();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let mut body = vec![0; length.unwrap()];
            reader.read_exact(&mut body).unwrap();
            messages
                .send(serde_json::from_slice::<serde_json::Value>(&body).unwrap())
                .unwrap();
            let sse = concat!(
                "data: {\"id\":\"fixture\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"synthetic\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Synthetic result\"},\"finish_reason\":null}]}\n\n",
                "data: {\"id\":\"fixture\",\"object\":\"chat.completion.chunk\",\"created\":1,\"model\":\"synthetic\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":4,\"completion_tokens\":2,\"total_tokens\":6}}\n\n",
                "data: [DONE]\n\n"
            );
            write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sse}",sse.len()).unwrap();
        }
    });
    let mut seen = std::collections::BTreeSet::new();
    for prompt in [
        "First isolated fixture prompt",
        "Second isolated fixture prompt",
    ] {
        let root = fixture();
        let mut launch = launch(&root.path().canonicalize().unwrap(), &executable);
        launch.loopback = Some(endpoint);
        fs::write(
            launch.worktree.join("opencode.json"),
            "{\"model\":\"project/surprise\"}",
        )
        .unwrap();
        let mut session = Session::start(&launch).unwrap();
        assert!(seen.insert(session.startup().session_id.clone()));
        assert_eq!(session.startup().model, "synthetic");
        assert_eq!(session.startup().home, launch.home);
        let accepted = session.submit(prompt).unwrap();
        let completed = session.wait(&accepted).unwrap();
        assert_eq!(completed.turn_id, accepted.turn_id);
        assert_eq!(completed.outcome, TurnOutcome::Succeeded);
        session.drain().unwrap();
        assert!(matches!(Session::start(&launch), Err(Error::InvalidLaunch)));
        let request = loop {
            let request = received.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(request["model"], "synthetic");
            if request["messages"]
                .as_array()
                .unwrap()
                .iter()
                .any(|message| {
                    message["role"] == "user" && message["content"].to_string().contains(prompt)
                })
            {
                break request;
            }
        };
        let user = request["messages"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|message| message["role"] == "user")
            .collect::<Vec<_>>();
        assert_eq!(user.len(), 1);
        assert!(user[0]["content"].to_string().contains(prompt));
    }
    finish.send(()).unwrap();
    provider.join().unwrap();
}
