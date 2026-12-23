use super::*;
use std::io::{BufRead, BufReader};

const TEST_CHILD: &str = "session::tests::cli_child";

#[test]
fn isolated_exact_claim_session() {
    let Some(arguments) = env::var_os("TIX_TEST_SESSION_COMMAND") else {
        return;
    };
    if env::var_os("TIX_TEST_SESSION_INTERACTIVE").is_some() {
        // SAFETY: This test runs in an isolated child with an open PTY slave on stdin.
        unsafe {
            assert!(libc::setsid() > 0);
            assert_eq!(libc::ioctl(libc::STDIN_FILENO, libc::TIOCSCTTY as _, 0), 0);
        }
    }
    let command: Vec<String> = serde_json::from_str(arguments.to_str().unwrap()).unwrap();
    let command: Vec<_> = command.into_iter().map(OsString::from).collect();
    let key: u8 = env::var("TIX_TEST_SESSION_KEY").unwrap().parse().unwrap();
    let profile = env::var("TIX_TEST_SESSION_PROFILE")
        .or_else(|_| env::var("TIXOLOGY_PROFILE"))
        .unwrap();
    let pointer = env::var_os("TIX_TEST_SESSION_POINTER").map(PathBuf::from);
    let origin = env::var("TIXOLOGY_ORIGIN").unwrap();
    let project = env::var("TIXOLOGY_PROJECT").unwrap();
    let launch = if env::var_os("TIX_TEST_SESSION_INTERACTIVE").is_some() {
        run_interactive
    } else {
        run
    };
    let outcome = launch(
        &command,
        Launch {
            profile: &profile,
            supplied_profile: pointer.is_none().then_some(profile.as_str()),
            explicit_selection: true,
            identity_file: pointer.as_deref(),
            site: None,
            target: Target::new(Some(&origin), Some(&project)).unwrap(),
            attended_recovery: env::var_os("TIX_TEST_ATTENDED_RECOVERY").is_some(),
        },
        &Credentials::Nostr(Zeroizing::new(format!("{key:064x}"))),
    );
    if let Err((code, error)) = outcome {
        eprintln!("{error}");
        std::process::exit(code.into());
    }
    std::process::exit(0);
}

#[test]
fn required_worker_attachment_survives_a_broker_gap() {
    let fixture = tempfile::tempdir().unwrap();
    let location = fixture.path().canonicalize().unwrap();
    let inventory_directory = location.join("tixology/credentials");
    fs::create_dir_all(&inventory_directory).unwrap();
    let namespace = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""));
    let inventory = inventory_directory.join(format!("{namespace}.json"));
    let pointer = location.join("identity.json");
    let profile = "agent-00000000000000000000000001";
    let other_profile = "agent-00000000000000000000000002";
    let public = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let wrong_key = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
    let worker = json!({"origin":"http://127.0.0.1","project":"fixture","operation":"fixture",
                       "public_key":public,"created":1,"processes":{}});
    let mut other_worker = worker.clone();
    other_worker["public_key"] = json!(wrong_key);
    fs::write(
        &inventory,
        json!({"workers":{profile:worker,other_profile:other_worker},"leases":{}}).to_string(),
    )
    .unwrap();
    fs::write(
        &pointer,
        json!({"profile":profile,"public_key":public}).to_string(),
    )
    .unwrap();
    let exec = env::current_exe().unwrap();
    let spawn = |arguments: Value| {
        Process::new(&exec)
            .args([
                "--exact",
                "session::tests::isolated_exact_claim_session",
                "--nocapture",
            ])
            .env_clear()
            .current_dir(&location)
            .env("XDG_STATE_HOME", &location)
            .env("TIX_TEST_SESSION_PROFILE", profile)
            .env("TIX_TEST_SESSION_POINTER", &pointer)
            .env("TIX_TEST_SESSION_KEY", "1")
            .env("TIXOLOGY_ORIGIN", "http://127.0.0.1")
            .env("TIXOLOGY_PROJECT", "fixture")
            .env(
                "TIX_TEST_SESSION_COMMAND",
                json!([exec, "--exact", TEST_CHILD, "--nocapture"]).to_string(),
            )
            .env("TIX_TEST_CLI_ARGUMENTS", arguments.to_string())
            .output()
            .unwrap()
    };
    let pid = std::process::id().to_string();
    let attach = json!([
        "tix",
        "credentials",
        "attach",
        "--pid",
        pid,
        "--require-worker"
    ]);
    let result = spawn(attach.clone());
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let load = || -> Value { serde_json::from_slice(&fs::read(&inventory).unwrap()).unwrap() };
    let state = load();
    assert!(state["workers"][profile]["processes"][&pid].is_string());
    assert_eq!(state["workers"][other_profile]["processes"], json!({}));

    let other = location.join("other.json");
    fs::write(
        &other,
        json!({"profile":other_profile,"public_key":public}).to_string(),
    )
    .unwrap();
    let forged = location.join("forged.json");
    fs::write(
        &forged,
        json!({"profile":profile,"public_key":wrong_key}).to_string(),
    )
    .unwrap();
    let sleep = if Path::new("/bin/sleep").exists() {
        "/bin/sleep"
    } else {
        "/usr/bin/sleep"
    };
    let mut unrelated = Process::new(sleep).arg("60").spawn().unwrap();
    let unrelated_pid = unrelated.id().to_string();
    let negative = [
        (
            json!([
                "tix",
                "--identity-file",
                other,
                "credentials",
                "attach",
                "--pid",
                pid,
                "--require-worker"
            ]),
            "profile does not match",
        ),
        (
            json!([
                "tix",
                "--identity-file",
                forged,
                "credentials",
                "attach",
                "--pid",
                pid,
                "--require-worker"
            ]),
            "identity does not match",
        ),
        (
            json!([
                "tix",
                "--project",
                "foreign",
                "credentials",
                "attach",
                "--pid",
                pid,
                "--require-worker"
            ]),
            "target does not match",
        ),
        (
            json!([
                "tix",
                "credentials",
                "attach",
                "--pid",
                unrelated_pid,
                "--require-worker"
            ]),
            "original signing session supervisor",
        ),
    ];
    let rejected = negative.map(|(args, message)| (spawn(args), message));
    unrelated.kill().unwrap();
    unrelated.wait().unwrap();
    for (output, message) in rejected {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(message), "{stderr}");
    }
    let state = load();
    assert!(
        state["workers"][profile]["processes"]
            .get(&unrelated_pid)
            .is_none()
    );
    assert_eq!(state["workers"][other_profile]["processes"], json!({}));

    let sweep = Process::new(&exec)
        .args([
            "--exact",
            "session::tests::isolated_attachment_sweep",
            "--nocapture",
        ])
        .current_dir(&location)
        .env_clear()
        .env("XDG_STATE_HOME", &location)
        .env("TIX_TEST_ATTACHMENT_SWEEP", "1")
        .output()
        .unwrap();
    assert!(
        sweep.status.success(),
        "{}",
        String::from_utf8_lossy(&sweep.stderr)
    );
    let state = load();
    assert_eq!(
        state["workers"][profile]["processes"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    assert!(state["workers"][profile]["processes"][&pid].is_string());
    assert!(state["workers"].get(other_profile).is_none());
    assert!(
        spawn(attach.clone()).status.success(),
        "new broker could not reuse the attachment"
    );

    let old_inventory = fs::read(&inventory).unwrap();
    let no_session = Process::new(&exec)
        .args(["--exact", TEST_CHILD, "--nocapture"])
        .current_dir(&location)
        .env_clear()
        .env("XDG_STATE_HOME", &location)
        .env("TIX_TEST_CLI_ARGUMENTS", attach.to_string())
        .output()
        .unwrap();
    assert!(!no_session.status.success());
    assert_eq!(fs::read(&inventory).unwrap(), old_inventory);
    fs::remove_file(&inventory).unwrap();
    let unmanaged = spawn(attach);
    assert!(!unmanaged.status.success());
    assert!(
        String::from_utf8_lossy(&unmanaged.stderr)
            .contains("requires an enrolled managed signing session")
    );
    assert!(!inventory.exists());
}

#[test]
fn isolated_attachment_sweep() {
    if env::var_os("TIX_TEST_ATTACHMENT_SWEEP").is_some() {
        assert_eq!(lifecycle::collect_fixture().unwrap(), 1);
    }
}

#[test]
fn cli_child() {
    if let Some(action) = env::var_os("TIX_TEST_LEASE_ACTION") {
        use sha2::{Digest, Sha256};
        let origin = env::var("TIXOLOGY_ORIGIN").unwrap();
        let project = env::var("TIXOLOGY_PROJECT").unwrap();
        let token = Zeroizing::new("07".repeat(32));
        let claim = hex::encode(Sha256::digest(token.as_bytes()));
        if action == "save" {
            lifecycle::lease(&origin, &project, &claim, &token, "fixture", now() + 60)
                .expect("save fixture lease to broker");
            fs::write(
                env::var_os("TIX_TEST_BINDING").unwrap(),
                json!({"project":project,"ticket":"a","claim":claim}).to_string(),
            )
            .unwrap();
        } else {
            assert_eq!(
                keystore::load_lease(&origin, &project, &claim).unwrap(),
                Some(token),
            );
            lifecycle::retire_lease(&origin, &project, &claim).unwrap();
        }
        std::process::exit(0);
    }
    let Some(arguments) = env::var_os("TIX_TEST_CLI_ARGUMENTS") else {
        return;
    };
    let arguments: Vec<String> = serde_json::from_str(arguments.to_str().unwrap()).unwrap();
    let mut matches = Options::command().try_get_matches_from(arguments).unwrap();
    let explicit_profile = matches.value_source("profile") == Some(ValueSource::CommandLine);
    let options = Options::from_arg_matches_mut(&mut matches).unwrap();
    if let Some(capabilities) = crate::command_capabilities(&options.command) {
        println!("{capabilities}");
        std::process::exit(0);
    }
    let result = crate::run(options, explicit_profile, false);
    if let Err((code, error)) = result {
        eprintln!("tix: {error}");
        std::process::exit(code.into());
    }
    std::process::exit(0);
}

#[test]
fn termination_revokes_the_endpoint_and_reaps_abandoned_sockets() {
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        let mut broker = Process::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "session::tests::isolated_shutdown",
                "--nocapture",
            ])
            .env_clear()
            .env("TIX_TEST_ISOLATED_SHUTDOWN", "1")
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdout = BufReader::new(broker.stdout.take().unwrap());
        let socket = stdout
            .by_ref()
            .lines()
            .find_map(|line| line.ok()?.strip_prefix("endpoint ").map(PathBuf::from))
            .expect("broker reported its listener before shutdown");
        assert!(UnixStream::connect(&socket).is_ok());
        // SAFETY: the broker is an owned child process that hasn't been reaped.
        assert_eq!(unsafe { libc::kill(broker.id() as libc::pid_t, signal) }, 0);
        let status = broker.wait().unwrap();
        if signal == libc::SIGTERM {
            assert_eq!(status.code(), Some(128 + signal));
            assert!(!socket.exists());
        } else {
            assert_eq!(status.signal(), Some(signal));
        }
        assert!(UnixStream::connect(&socket).is_err());
        Directory::reap_abandoned();
        assert!(!socket.parent().unwrap().exists());
    }
}

#[test]
fn isolated_shutdown() {
    if env::var_os("TIX_TEST_ISOLATED_SHUTDOWN").is_none() {
        return;
    }
    let script = r#"
        trap 'exit 0' TERM
        parent="$PPID"
        printf 'endpoint %s\n' "$TIXOLOGY_SESSION_SOCKET"
        while kill -0 "$parent" 2>/dev/null; do /bin/sleep .02; done
    "#;
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let outcome = run(
        &["/bin/sh".into(), "-c".into(), script.into()],
        Launch {
            profile: "fixture",
            supplied_profile: Some("fixture"),
            explicit_selection: true,
            identity_file: None,
            site: None,
            target: Target::new(Some("http://127.0.0.1"), Some("fixture")).unwrap(),
            attended_recovery: false,
        },
        &credentials,
    );
    std::process::exit(outcome.err().map_or(0, |(code, _)| code.into()));
}

#[test]
fn startup_rejects_a_binding_owned_by_another_profile_or_expired() {
    let fixture = Directory::new().unwrap();
    let binding = fixture.0.join("binding.json");
    let inventory_dir = fixture.0.join("tixology/credentials");
    fs::create_dir_all(&inventory_dir).unwrap();
    let namespace = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(b""));
    let inventory = inventory_dir.join(format!("{namespace}.json"));
    let origin = "http://127.0.0.1";
    let claim = "a".repeat(64);
    let entry = keystore::lease_entry(origin, "fixture", &claim).unwrap();
    fs::write(
        &binding,
        json!({"project":"fixture","ticket":"a","claim":claim}).to_string(),
    )
    .unwrap();
    let expected = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    for (owner, expires) in [("other".to_owned(), now() + 60), (expected, now() - 1)] {
        fs::write(
            &inventory,
            json!({"workers":{},"leases":{&entry:{"owner":owner,"expires":expires}}}).to_string(),
        )
        .unwrap();
        let output = Process::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "session::tests::isolated_startup_lease",
                "--nocapture",
            ])
            .env_clear()
            .env("TIX_TEST_STARTUP_LEASE", "1")
            .env("TIXOLOGY_TURN_BINDING", &binding)
            .env("XDG_STATE_HOME", &fixture.0)
            .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
            .env(
                "DBUS_SESSION_BUS_ADDRESS",
                "unix:path=/nonexistent-tix-test-session-bus",
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    fs::remove_file(binding).unwrap();
    fs::remove_dir_all(fixture.0.join("tixology")).unwrap();
}

#[test]
fn isolated_startup_lease() {
    if env::var_os("TIX_TEST_STARTUP_LEASE").is_none() {
        return;
    }
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let error = run(
        &["/usr/bin/false".into()],
        Launch {
            profile: "fixture",
            supplied_profile: None,
            explicit_selection: false,
            identity_file: None,
            site: None,
            target: Target::new(Some("http://127.0.0.1"), Some("fixture")).unwrap(),
            attended_recovery: false,
        },
        &credentials,
    )
    .unwrap_err();
    assert_eq!(error.0, 2);
    assert!(
        error
            .1
            .to_string()
            .contains("no live lease for the turn binding")
    );
}

#[test]
fn lease_cache_fences_expired_tokens_and_bounds_capacity() {
    use sha2::{Digest, Sha256};
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let mut broker = Broker {
        credentials: &credentials,
        profile: "fixture",
        capability: "test",
        public_key: credentials.public_key().unwrap(),
        target: Target::new(Some("http://127.0.0.1"), Some("fixture")).unwrap(),
        leases: HashMap::new(),
        managed_leases: None,
        recovery_entry: None,
        supervisor: None,
    };
    let action = |index, expires| {
        let token = format!("{index:064x}");
        let claim = hex::encode(Sha256::digest(token.as_bytes()));
        let entry = keystore::lease_entry("http://127.0.0.1", "fixture", &claim).unwrap();
        Action::SaveLease {
            entry,
            token,
            expires,
        }
    };
    assert!(broker.perform(&action(0, now() - 1)).is_err());
    for index in 0..MAX_LEASES {
        broker.perform(&action(index, now() + 60)).unwrap();
    }
    assert!(broker.perform(&action(MAX_LEASES, now() + 60)).is_err());
    broker.perform(&action(0, now() + 60)).unwrap();
    assert_eq!(broker.leases.len(), MAX_LEASES);
}

// The outer process keeps the test runner's environment and signal handlers isolated.
#[test]
fn independent_commands_share_only_the_scoped_broker() {
    use std::os::unix::fs::PermissionsExt;
    let old = Directory::new().unwrap();
    let old_tix = old.0.join("tix");
    fs::write(&old_tix, "#!/bin/sh\nexit 99\n").unwrap();
    fs::set_permissions(&old_tix, fs::Permissions::from_mode(0o700)).unwrap();
    let out = Process::new(env::current_exe().unwrap())
        .args(["--exact", "session::tests::isolated_broker", "--nocapture"])
        .env_clear()
        .env("TIX_TEST_ISOLATED_BROKER", "1")
        .env("PATH", &old.0)
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .env("TIXOLOGY_KEYCHAIN", "/unavailable-private-keychain")
        .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

#[test]
fn isolated_broker() {
    if env::var_os("TIX_TEST_ISOLATED_BROKER").is_none() {
        return;
    }
    use std::net::TcpListener;
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let server_origin = origin.clone();
    let server = thread::spawn(move || {
        let mut nonces = std::collections::HashSet::new();
        for route in ["/tasks/a", "/tasks/b"] {
            let deadline = Instant::now() + Duration::from_secs(10);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err)
                        if err.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("expected CLI request: {err}"),
                }
            };
            stream.set_nonblocking(false).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut reader = BufReader::new(&stream);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(
                line.trim_end(),
                format!("GET /projects/fixture{route} HTTP/1.1")
            );
            let mut authorization = String::new();
            loop {
                line.clear();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                let (key, value) = line.split_once(':').unwrap();
                if key.eq_ignore_ascii_case("authorization") {
                    authorization = value.trim().to_owned();
                }
            }
            let verified = tixology_identity::verify(
                &authorization,
                &format!("{server_origin}/projects/fixture{route}"),
                "GET",
                b"",
                now(),
            )
            .unwrap();
            assert_eq!(
                verified.principal,
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
            );
            assert!(nonces.insert(authorization));
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
        }
    });
    let fixture = Directory::new().unwrap();
    let binding = fixture.0.join("binding.json");
    let exe = env::current_exe().unwrap().into_os_string();
    let script = r#"
        set -eu
        test -z "${TIXOLOGY_SECRET_KEY+x}"
        test -z "$(/usr/bin/printenv TIXOLOGY_KEYCHAIN 2>/dev/null || true)" || exit 7
        test "$TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE" = 1 || exit 6
        case "$TIXOLOGY_SESSION_CAPABILITY" in 1*) ;; *) exit 19 ;; esac
        test "$(command -v tix)" = "$(/usr/bin/dirname "$TIXOLOGY_SESSION_SOCKET")/tix" || exit 8
        test "$TIXOLOGY_TURN_BINARY" = "$(command -v tix)" || exit 9
        tix() { TIX_TEST_CLI_ARGUMENTS="$1" "$2" --exact "$3" --nocapture; }
        tix '["tix","request","GET","/tasks/a"]' "$1" "$2" || exit 10
        tix '["tix","request","GET","/tasks/b"]' "$1" "$2" || exit 11
        if tix '["tix","--profile","wrong","pubkey"]' "$1" "$2"; then exit 12; fi
        if tix '["tix","--project","wrong","request","GET","/tasks/a"]' "$1" "$2"; then exit 13; fi
        TIX_TEST_LEASE_ACTION=save TIX_TEST_BINDING="$3" "$1" --exact "$2" --nocapture || exit 14
        TIXOLOGY_TURN_BINDING="$3" tix '["tix","session","check"]' "$1" "$2" || exit 15
        TIX_TEST_LEASE_ACTION=retire "$1" --exact "$2" --nocapture || exit 16
        if TIXOLOGY_TURN_BINDING="$3" tix '["tix","session","check"]' "$1" "$2"; then exit 18; fi
        exit 17
    "#;
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let result = run(
        &[
            "/bin/sh".into(),
            "-c".into(),
            script.into(),
            "_".into(),
            exe,
            TEST_CHILD.into(),
            binding.clone().into_os_string(),
        ],
        Launch {
            profile: "fixture",
            supplied_profile: Some("fixture"),
            explicit_selection: true,
            identity_file: None,
            site: None,
            target: Target::new(Some(&origin), Some("fixture")).unwrap(),
            attended_recovery: false,
        },
        &credentials,
    );
    let _ = fs::remove_file(binding);
    let (code, error) = result.unwrap_err();
    assert_eq!(code, 17, "{error}");
    server.join().unwrap();
}

#[test]
fn signing_acquisition_recovers_a_refused_connection() {
    let mut attempts = 0;
    let mut recovery = recovery::Deadline::new().attempt("signing_socket");
    let result = recovery::acquire(&mut recovery, || {
        attempts += 1;
        if attempts == 1 {
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        Ok("connected")
    })
    .unwrap();
    assert_eq!(result, "connected");
    assert_eq!(attempts, 2);
}

#[test]
fn a_lost_lease_deletion_reply_leaves_the_outcome_uncertain() {
    let (client, broker) = UnixStream::pair().unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    let broker = thread::spawn(move || {
        let request: Inbound = read_frame(&broker, deadline).unwrap();
        assert!(matches!(request.action, Action::DeleteLease(_)));
    });
    let signer = Signer {
        socket: "/unused/sock".into(),
        capability: Zeroizing::new("ab".repeat(32)),
        profile: None,
        public_key: String::new(),
    };
    let recovery = recovery::Deadline::new().attempt("signing_socket");
    let error = signer
        .exchange_connected(
            &Action::DeleteLease("fixture".into()),
            &client,
            deadline,
            &recovery,
            None,
        )
        .unwrap_err();
    broker.join().unwrap();
    assert_eq!(error.0, 3);
    assert!(!error.1.to_string().contains(signer.capability.as_str()));
}

#[test]
fn managed_lease_survives_broker_exit() {
    use sha2::{Digest, Sha256};

    let fixture = tempfile::tempdir().unwrap();
    let inventory_dir = fixture.path().join("tixology/credentials");
    fs::create_dir_all(&inventory_dir).unwrap();
    let namespace = hex::encode(Sha256::digest(b""));
    let inventory = inventory_dir.join(format!("{namespace}.json"));
    let profile = "agent-0123456789abcdef0123456789";
    let owner = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let origin = "http://127.0.0.1";
    fs::write(
        &inventory,
        json!({
            "workers": {profile: {
                "origin": origin, "project": "fixture", "public_key": owner,
                "created": now(), "processes": {}
            }},
            "leases": {}
        })
        .to_string(),
    )
    .unwrap();

    let store = fixture.path().join("lease-store");
    fs::create_dir(&store).unwrap();
    let binding = fixture.path().join("binding.json");
    let claim = hex::encode(Sha256::digest("07".repeat(32).as_bytes()));
    let entry = keystore::lease_entry(origin, "fixture", &claim).unwrap();
    let token_path = store.join(&entry);
    fs::write(
        &binding,
        json!({"project": "fixture", "ticket": "a", "claim": claim}).to_string(),
    )
    .unwrap();
    let run = |action, bound| {
        let mut command = Process::new(env::current_exe().unwrap());
        command
            .args([
                "--exact",
                "session::tests::isolated_managed_lease",
                "--nocapture",
            ])
            .env_clear()
            .env("TIX_TEST_MANAGED_LEASE", profile)
            .env("TIX_TEST_MANAGED_ACTION", action)
            .env("TIX_TEST_LEASE_STORE", &store)
            .env("XDG_STATE_HOME", fixture.path())
            .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1");
        if bound {
            command.env("TIXOLOGY_TURN_BINDING", &binding);
        }
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let read_inventory =
        || -> Value { serde_json::from_slice(&fs::read(&inventory).unwrap()).unwrap() };
    run("save", false);
    assert_eq!(read_inventory()["leases"][&entry]["owner"], owner);
    run("unbound", false);
    assert!(token_path.exists());
    run("recover", true);

    fs::remove_file(&token_path).unwrap();
    run("missing", true);
    assert_eq!(read_inventory()["leases"][&entry]["owner"], owner);
    run("save", false);
    run("retire", true);
    assert!(!token_path.exists());
    assert_eq!(read_inventory()["leases"][&entry], Value::Null);

    run("save", false);
    let mut data = read_inventory();
    data["leases"][&entry]["expires"] = json!(now() - 1);
    fs::write(&inventory, data.to_string()).unwrap();
    run("sweep", false);
    assert!(!token_path.exists());
    assert_eq!(read_inventory()["leases"][&entry], Value::Null);
}

#[test]
fn isolated_managed_lease() {
    let Ok(profile) = env::var("TIX_TEST_MANAGED_LEASE") else {
        return;
    };
    use sha2::{Digest, Sha256};

    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let origin = "http://127.0.0.1";
    let outcome = Broker::new(
        &credentials,
        &profile,
        "fixture",
        Target::new(Some(origin), Some("fixture")).unwrap(),
        false,
    );
    let token = "07".repeat(32);
    let claim = hex::encode(Sha256::digest(token.as_bytes()));
    let entry = keystore::lease_entry(origin, "fixture", &claim).unwrap();
    let action = env::var("TIX_TEST_MANAGED_ACTION").unwrap();
    if action == "missing" {
        assert!(
            outcome
                .err()
                .unwrap()
                .1
                .to_string()
                .contains("no live lease")
        );
        return;
    }
    let mut broker = outcome.unwrap();
    match action.as_str() {
        "save" => {
            assert!(
                broker
                    .perform(&Action::SaveLease {
                        entry: entry.clone(),
                        token: token.clone(),
                        expires: now() + 7200,
                    })
                    .is_err()
            );
            broker
                .perform(&Action::SaveLease {
                    entry,
                    token,
                    expires: now() + 3660,
                })
                .unwrap();
        }
        "recover" => {
            let owner = &broker.public_key;
            let foreign_token = Zeroizing::new("09".repeat(32));
            let foreign_claim = hex::encode(Sha256::digest(foreign_token.as_bytes()));
            for (project, owner) in [
                ("other-project", owner.as_str()),
                ("fixture", "foreign-owner"),
            ] {
                let foreign_entry = keystore::lease_entry(origin, project, &foreign_claim).unwrap();
                lifecycle::lease(
                    origin,
                    project,
                    &foreign_claim,
                    &foreign_token,
                    owner,
                    now() + 300,
                )
                .unwrap();
                let managed = broker.managed_leases.as_ref().unwrap();
                assert!(managed.load(&foreign_entry, now()).unwrap().is_none());
                managed.retire(&foreign_entry).unwrap();
                assert_eq!(
                    keystore::load_native_lease(&foreign_entry)
                        .unwrap()
                        .as_deref(),
                    Some(&*foreign_token)
                );
                if project == "fixture" {
                    assert!(
                        managed
                            .save(&foreign_claim, &foreign_token, now(), now() + 300)
                            .is_err()
                    );
                }
                lifecycle::retire_lease(origin, project, &foreign_claim).unwrap();
            }
            let saved = broker.perform(&Action::ReadLease(entry)).unwrap().unwrap();
            assert_eq!(&*saved, &token);
        }
        "unbound" => {
            assert!(
                broker
                    .perform(&Action::ReadLease(entry.clone()))
                    .unwrap()
                    .is_none()
            );
            broker.perform(&Action::DeleteLease(entry)).unwrap();
        }
        "retire" => {
            broker.perform(&Action::DeleteLease(entry.clone())).unwrap();
            assert!(broker.perform(&Action::ReadLease(entry)).unwrap().is_none());
        }
        "sweep" => {
            assert!(broker.perform(&Action::ReadLease(entry)).unwrap().is_none());
            assert_eq!(lifecycle::collect(true).unwrap(), 1);
        }
        _ => panic!("unknown test action"),
    }
}

#[test]
#[ignore = "requires the disposable signed host and input from qa/rdf_stage_lifecycle.py"]
fn staged_rdf_signing_session() {
    let origin = env::var("TIX_TEST_RDF_IPC_ORIGIN").unwrap();
    let transfer = env::var("TIX_TEST_RDF_IPC_UPLOAD").unwrap();
    let input = fs::read(env::var_os("TIX_TEST_RDF_IPC_INPUT").unwrap()).unwrap();
    let part_size = tixology::rdf::packing::MAX_PART_BYTES;
    assert_eq!(input.len(), 2 * part_size);

    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let signer = Signer {
        socket: PathBuf::new(),
        capability: Zeroizing::new(hex::encode([17; 32])),
        profile: Some("fixture".into()),
        public_key: credentials.public_key().unwrap(),
    };
    let mut broker = Broker::new(
        &credentials,
        "fixture",
        &signer.capability,
        Target::new(Some(&origin), Some("rdf-revision-index")).unwrap(),
        false,
    )
    .unwrap();
    let exchange = |broker: &mut Broker<'_>, action: &Action| {
        let (client, server) = UnixStream::pair().unwrap();
        thread::scope(|scope| {
            let task = scope.spawn(|| broker.handle(server, None).unwrap());
            let recovery = recovery::Deadline::new().attempt("signing_socket");
            let result = signer.exchange_connected(
                action,
                &client,
                Instant::now() + Duration::from_secs(5),
                &recovery,
                None,
            );
            task.join().unwrap();
            result
        })
    };
    let route = |index: usize| {
        format!("{origin}/projects/rdf-revision-index/imports/rdf-stage/{transfer}/parts/{index}")
    };
    for (index, part) in input.chunks_exact(part_size).enumerate() {
        let url = route(index);
        let action = Action::Sign {
            url: url.clone(),
            method: "POST".into(),
            body: part.to_vec(),
        };
        let authorization = exchange(&mut broker, &action).unwrap().unwrap();
        let response = ureq::post(&url)
            .header("Authorization", authorization.as_str())
            .header("Content-Type", "application/n-triples")
            .send(part)
            .unwrap();
        assert_eq!(response.status(), 200);
    }

    let over_http_limit = Action::Sign {
        url: route(0),
        method: "POST".into(),
        body: vec![240; MAX_BODY + 1],
    };
    let Err(error) = exchange(&mut broker, &over_http_limit) else {
        panic!("broker accepted a body over its request limit");
    };
    assert_eq!(
        error.1.to_string(),
        "request body exceeds signing session limit"
    );

    let over_frame_limit = Action::Sign {
        url: route(0),
        method: "POST".into(),
        body: vec![240; FRAME_LIMIT / 4 + 1],
    };
    let Err(error) = encode_frame(&Outbound {
        capability: &signer.capability,
        profile: signer.profile.as_deref(),
        action: &over_frame_limit,
    }) else {
        panic!("client accepted a frame over its size limit");
    };
    assert_eq!(
        error.1.to_string(),
        "signing session message exceeds its size limit"
    );
}

mod dropped_exchange {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const OK: &[u8] = b"{\"Ok\":\"reply\"}\n";
    const BODY: &[u8] = b"private-body";
    const STALL: &[u8] = b"delay";

    fn sign() -> Action {
        Action::Sign {
            url: "http://localhost/projects/fixture".into(),
            method: "POST".into(),
            body: BODY.to_vec(),
        }
    }

    fn exchange(
        action: Action,
        first: &[u8],
        second: &[u8],
        replace: bool,
        expected: usize,
    ) -> bool {
        let dir = tempfile::tempdir_in("/tmp").unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let socket = dir.path().join("fixture");
        let mut listener = UnixListener::bind(&socket).unwrap();
        let signer = Signer {
            socket: socket.clone(),
            capability: Zeroizing::new("ab".repeat(32)),
            profile: Some("fixture".into()),
            public_key: String::new(),
        };
        let mut count = 0;
        let result = thread::scope(|scope| {
            let task = scope.spawn(|| {
                if env::var_os("TIX_TEST_DROP_BUDGET").is_some() {
                    crate::execution_trace::begin_recovery(vec!["request".into()], true);
                }
                let limit = (first == STALL).then(|| Instant::now() + Duration::from_millis(150));
                crate::recovery_budget::with_attempt(limit, |_| {
                    signer.exchange(&action).map_err(|(_, e)| e.to_string())
                })
            });
            let end = Instant::now() + Duration::from_secs(4);
            let mut original = None;
            while !task.is_finished() {
                assert!(Instant::now() < end);
                listener.set_nonblocking(true).unwrap();
                let (mut stream, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                configure(&stream).unwrap();
                let request = read_frame::<serde_json::Value>(&stream, end).unwrap();
                if let Some(previous) = original.as_ref() {
                    assert!(previous == &request);
                }
                original = Some(request);
                count += 1;
                if replace && count == 1 {
                    fs::remove_file(&socket).unwrap();
                    listener = UnixListener::bind(&socket).unwrap();
                }
                if first == STALL && count == 1 {
                    thread::sleep(Duration::from_millis(230));
                    continue;
                }
                stream
                    .write_all(match count {
                        1 => first,
                        2 => second,
                        _ => OK,
                    })
                    .unwrap();
            }
            task.join().unwrap()
        });
        assert_eq!(count, expected);
        let debug = format!("{result:?}");
        assert!(!debug.contains(signer.capability.as_str()));
        assert!(!debug.contains("private-body"));
        result.is_ok()
    }

    #[test]
    fn reconnects_once_after_an_empty_reply() {
        for action in [
            sign(),
            Action::PublicKey,
            Action::Check {
                target: "local".into(),
                lease: None,
            },
        ] {
            assert!(exchange(action, b"", OK, false, 2));
        }
    }

    #[test]
    fn two_empty_replies_stop() {
        assert!(!exchange(sign(), b"", b"", false, 2));
    }

    #[test]
    fn rejects_ambiguous_or_permanent_failures() {
        for reply in [&b"{\"Ok\":"[..], b"bad\n", b"{\"Err\":\"denied\"}\n"] {
            assert!(!exchange(sign(), reply, OK, false, 1));
        }
        assert!(!exchange(sign(), b"", OK, true, 1));
        assert!(!exchange(sign(), STALL, OK, false, 1));
        for action in [
            Action::ReadLease("test".into()),
            Action::DeleteLease("test".into()),
            Action::CheckManaged("test".into()),
            Action::SaveLease {
                entry: "test".into(),
                token: "test".into(),
                expires: 1,
            },
            Action::RecoveryLease {
                target: "local".into(),
                entry: "test".into(),
                retire: false,
            },
        ] {
            assert!(!exchange(action, b"", OK, false, 1));
        }
    }

    #[test]
    fn zero_disables_reconnect_and_debug_redacts_requests() {
        const VAR: &str = "TIX_TEST_DROP_BUDGET";
        if let Ok(value) = env::var(VAR) {
            crate::recovery_budget::initialize();
            let enabled = value != "0";
            assert_eq!(
                exchange(sign(), b"", OK, false, if enabled { 2 } else { 1 }),
                enabled
            );
            return;
        }
        const TEST: &str = concat!(
            "session::tests::dropped_exchange::",
            "zero_disables_reconnect_and_debug_redacts_requests"
        );
        let fixture = tempfile::tempdir().unwrap();
        for budget in ["0", "1500"] {
            let out = Process::new(env::current_exe().unwrap())
                .env_clear()
                .env("HOME", fixture.path())
                .current_dir(fixture.path())
                .env(VAR, budget)
                .env("TIXOLOGY_RECOVERY_BUDGET_MS", budget)
                .args(["--exact", TEST, "--nocapture"])
                .output()
                .unwrap();
            assert!(out.status.success());
            let debug = String::from_utf8(out.stderr).unwrap();
            assert!(debug.contains("socket_exchange_failed"));
            assert_eq!(debug.contains(r#""outcome":"retry""#), budget != "0");
            assert_eq!(debug.contains("recovered"), budget != "0");
            assert_eq!(debug.contains("uncertain"), budget == "0");
            assert!(!debug.contains(&"ab".repeat(32)));
            assert!(!debug.contains("private-body"));
            assert!(!debug.contains("localhost"));
        }
    }
}

#[test]
fn interactive_child_can_handle_ctrl_c_and_keep_the_broker() {
    use std::{io::Read, os::fd::FromRawFd, process::Stdio};

    let mut master = -1;
    let mut slave = -1;
    // SAFETY: The first two arguments are writable descriptors, and the other
    // arguments request the default terminal configuration and no slave name.
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        },
        0
    );
    // SAFETY: openpty returned two new owned descriptors.
    let (mut terminal, stdin) = unsafe { (File::from_raw_fd(master), File::from_raw_fd(slave)) };
    // SAFETY: Both descriptors are still open and the attributes are valid after tcgetattr.
    unsafe {
        assert_eq!(libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        let mut attributes = std::mem::zeroed();
        assert_eq!(libc::tcgetattr(slave, &mut attributes), 0);
        attributes.c_lflag |= libc::ISIG | libc::ICANON;
        attributes.c_cc[libc::VINTR] = 3;
        assert_eq!(libc::tcsetattr(slave, libc::TCSANOW, &attributes), 0);
    }

    let script = r#"
        trap '/bin/sleep .1; test -S "$TIXOLOGY_SESSION_SOCKET" && exit 43; exit 44' INT
        echo ready
        read -r line
        exit 45
    "#;
    let mut child = Process::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "session::tests::isolated_exact_claim_session",
            "--nocapture",
        ])
        .env_clear()
        .env("TIX_TEST_SESSION_INTERACTIVE", "1")
        .env(
            "TIX_TEST_SESSION_COMMAND",
            json!(["/bin/sh", "-c", script]).to_string(),
        )
        .env("TIX_TEST_SESSION_KEY", "1")
        .env("TIXOLOGY_PROFILE", "fixture")
        .env("TIXOLOGY_ORIGIN", "http://127.0.0.1")
        .env("TIXOLOGY_PROJECT", "fixture")
        .stdin(Stdio::from(stdin.try_clone().unwrap()))
        .stdout(Stdio::from(stdin.try_clone().unwrap()))
        .stderr(Stdio::from(stdin))
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut output = Vec::new();
    let read_terminal = |mut terminal: &File, output: &mut Vec<u8>| -> io::Result<()> {
        let mut fd = libc::pollfd {
            fd: terminal.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout = remaining(deadline)?.as_millis() as libc::c_int;
        // SAFETY: The descriptor is open and fd points to one valid entry.
        if unsafe { libc::poll(&mut fd, 1, timeout) } <= 0 {
            return Err(io::Error::from(io::ErrorKind::TimedOut));
        }
        let mut bytes = [0; 256];
        let count = terminal.read(&mut bytes)?;
        if count == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
        }
        output.extend_from_slice(&bytes[..count]);
        Ok(())
    };
    let result = (|| {
        while !output.ends_with(b"ready\r\n") {
            read_terminal(&terminal, &mut output)?;
        }
        terminal.write_all(&[3])?;
        while !output.ends_with(b"exit status: 43\r\n") {
            read_terminal(&terminal, &mut output)?;
        }
        Ok::<_, io::Error>(())
    })();
    drop(terminal);
    let _ = child.kill();
    child.wait().unwrap();
    if let Err(error) = result {
        Directory::reap_abandoned();
        panic!("{error}: {}", String::from_utf8_lossy(&output));
    }
}

#[test]
fn identity_daemon_fixture() {
    let Some(script) = env::var_os("DAEMON_SCRIPT") else {
        return;
    };
    let target = Target::new(Some("https://example.com"), Some("project")).unwrap();
    let profile = "fixture";
    let store = PathBuf::from(env::var_os("TIX_TEST_WORKER_STORE").unwrap()).join(profile);
    fs::write(&store, hex::decode(format!("{:064x}", 1)).unwrap()).unwrap();
    let credentials = Credentials::from_env(Some(profile)).unwrap();
    fs::remove_file(store).unwrap();
    assert!(Credentials::from_env(Some(profile)).is_err());
    let public_key = credentials.public_key().unwrap();
    let id = fs::read_to_string("id").unwrap_or_else(|_| {
        if env::var_os("NO_INVENTORY").is_none() {
            let path = lifecycle::inventory_path().unwrap();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let worker = json!({
                "origin":target.origin, "project":target.project, "operation":"fixture",
                "public_key":public_key, "created":1, "processes":{}
            });
            fs::write(
                &path,
                json!({"workers":{profile:worker},"leases":{}}).to_string(),
            )
            .unwrap();
        }
        let created = identity::apply(
            &target,
            identity::Operation::Create {
                credential: identity::Credential::Nostr { public_key },
            },
        )
        .unwrap();
        let id = created["id"].as_str().unwrap();
        fs::write("id", id).unwrap();
        id.into()
    });
    let launch = Launch {
        profile,
        supplied_profile: Some(profile),
        explicit_selection: true,
        identity_file: None,
        site: None,
        target,
        attended_recovery: false,
    };
    let daemon = identity::Daemon {
        id,
        generation: 1,
        count: Some(10),
        restart_on_tempfail: true,
        no_prompt: true,
        interval_ms: if env::var_os("IDLE").is_some() {
            5000
        } else {
            0
        },
        command: vec!["/bin/sh".into(), "-c".into(), script],
    };
    if let Err((code, error)) = daemon.run(launch, &credentials) {
        eprintln!("{error}");
        std::process::exit(code.into());
    }
}

#[test]
fn identity_daemon_repeats_and_fails_closed() {
    let home = tempfile::tempdir().unwrap();
    let spawn = |script: &str| {
        Process::new(env::current_exe().unwrap())
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("TIX_TEST_WORKER_STORE", home.path())
            .env("DAEMON_SCRIPT", script)
            .args(["--exact", "session::tests::identity_daemon_fixture"])
            .spawn()
            .unwrap()
    };
    let start = Instant::now();
    let mut child =
        spawn(r#"exec "$TIXOLOGY_TURN_BINARY" --exact session::tests::identity_daemon_worker"#);
    assert!(child.wait().unwrap().success());
    eprintln!("10 daemon launches {:?}", start.elapsed());
    let launches = fs::read_to_string(home.path().join("launches")).unwrap();
    assert_eq!(
        launches
            .lines()
            .collect::<std::collections::HashSet<_>>()
            .len(),
        10
    );
    let mut retry =
        spawn("if [ ! -f retry ]; then echo retry > retry; exit 75; fi; echo recovered >> retry");
    assert!(retry.wait().unwrap().success());
    assert_eq!(
        fs::read_to_string(home.path().join("retry"))
            .unwrap()
            .lines()
            .count(),
        10
    );
    let other = tempfile::tempdir().unwrap();
    let mut failure = Process::new(env::current_exe().unwrap())
        .current_dir(other.path())
        .env_clear()
        .env("HOME", other.path())
        .env("TIX_TEST_WORKER_STORE", other.path())
        .env("DAEMON_SCRIPT", "echo failed >> result; exit 17")
        .args(["--exact", "session::tests::identity_daemon_fixture"])
        .spawn()
        .unwrap();
    assert_eq!(failure.wait().unwrap().code(), Some(17));
    assert_eq!(
        fs::read_to_string(other.path().join("result")).unwrap(),
        "failed\n"
    );
}

#[test]
fn identity_daemon_stops_active_worker() {
    for (retire, idle) in [(true, false), (false, false), (true, true), (false, true)] {
        let home = tempfile::tempdir().unwrap();
        let mut child = Process::new(env::current_exe().unwrap())
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("TIX_TEST_WORKER_STORE", home.path())
            .envs(idle.then_some(("IDLE", "1")))
            .env(
                "DAEMON_SCRIPT",
                if idle {
                    r#"echo "$TIXOLOGY_SESSION_SOCKET" > endpoint"#
                } else {
                    r#"(trap 'echo stopped > stopped; exit 0' TERM; echo "$TIXOLOGY_SESSION_SOCKET" > endpoint; /bin/sleep 5) & wait"#
                },
            )
            .args(["--exact", "session::tests::identity_daemon_fixture"])
            .spawn()
            .unwrap();
        let file = home.path().join("endpoint");
        let start = Instant::now();
        while !file.exists() && start.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(10));
        }
        if idle {
            thread::sleep(Duration::from_millis(150));
        }
        let second = Process::new(env::current_exe().unwrap())
            .current_dir(home.path())
            .env_clear()
            .env("HOME", home.path())
            .env("TIX_TEST_WORKER_STORE", home.path())
            .env("DAEMON_SCRIPT", "/usr/bin/touch second; exit 4")
            .args(["--exact", "session::tests::identity_daemon_fixture"])
            .output()
            .unwrap();
        assert!(!second.status.success());
        if retire {
            let id = fs::read_to_string(home.path().join("id")).unwrap();
            let output = Process::new(env::current_exe().unwrap())
                .env_clear()
                .env("HOME", home.path())
                .env("TIX_TEST_WORKER_STORE", home.path())
                .env("RETIRE_AGENT", id)
                .args(["--exact", "session::tests::identity_retire_fixture"])
                .output()
                .unwrap();
            assert!(output.status.success());
        } else {
            // SAFETY: child has not been reaped.
            unsafe {
                libc::kill(child.id() as _, libc::SIGTERM);
            }
        }
        assert!(!child.wait().unwrap().success());
        assert!(start.elapsed() < Duration::from_secs(4));
        assert!(!home.path().join("second").exists());
        if !idle {
            assert!(home.path().join("stopped").exists());
        }
        assert!(!Path::new(fs::read_to_string(file).unwrap().trim()).exists());
    }
}

#[test]
fn identity_retire_fixture() {
    if let Ok(id) = env::var("RETIRE_AGENT") {
        let target = Target::new(Some("https://example.com"), Some("project")).unwrap();
        // Queue a valid signing request before retirement. The handle path must
        // still reject it after retirement, regardless of the outer poll loop.
        let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
        let daemon = identity::Daemon {
            id: id.clone(),
            generation: 1,
            count: Some(1),
            interval_ms: 0,
            restart_on_tempfail: false,
            no_prompt: true,
            command: vec!["/bin/true".into()],
        };
        let mut broker =
            Broker::new(&credentials, "fixture", "cap", target.clone(), false).unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        let action = Action::Sign {
            url: target.url.to_string(),
            method: "GET".into(),
            body: vec![],
        };
        write_frame(
            &client,
            Instant::now() + Duration::from_secs(1),
            &Outbound {
                capability: "cap",
                profile: Some("fixture"),
                action: &action,
            },
        )
        .unwrap();
        daemon.check(&target, &broker.public_key).unwrap();
        identity::apply(&target, identity::Operation::Retire { id, generation: 1 }).unwrap();
        assert!(
            broker
                .handle(server, Some(&daemon))
                .unwrap_err()
                .1
                .to_string()
                .contains("retired")
        );
    }
}

#[test]
fn identity_daemon_worker() {
    if !Path::new("id").exists() || !active() {
        return;
    }
    assert!(env::var_os("DAEMON_SCRIPT").is_none());
    assert!(env::var_os("TIXOLOGY_SECRET_KEY").is_none());
    let signer = Signer::connect(Some("fixture")).unwrap();
    let target = Target::new(Some("https://example.com"), Some("project")).unwrap();
    signer.sign(&target.url, "GET", &[]).unwrap();
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("launches")
        .unwrap();
    writeln!(
        file,
        "{}",
        hex::encode(<sha2::Sha256 as sha2::Digest>::digest(
            signer.capability.as_bytes()
        ))
    )
    .unwrap();
}

#[test]
fn identity_daemon_requires_inventory() {
    let home = tempfile::tempdir().unwrap();
    let output = Process::new(env::current_exe().unwrap())
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("TIX_TEST_WORKER_STORE", home.path())
        .env("NO_INVENTORY", "1")
        .env("DAEMON_SCRIPT", "/usr/bin/touch ran")
        .args(["--exact", "session::tests::identity_daemon_fixture"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!home.path().join("ran").exists());
}

#[test]
fn identity_daemon_ignores_unrelated_registry_lock() {
    let home = tempfile::tempdir().unwrap();
    let mut child = Process::new(env::current_exe().unwrap())
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("TIX_TEST_WORKER_STORE", home.path())
        .env(
            "DAEMON_SCRIPT",
            r#"echo ready > ready; /bin/sleep 1.3; exit 17"#,
        )
        .args(["--exact", "session::tests::identity_daemon_fixture"])
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !home.path().join("ready").exists() && start.elapsed() < Duration::from_secs(2) {
        thread::sleep(Duration::from_millis(10));
    }
    let lock = fs::read_dir(home.path().join(".local/state/tixology/credentials"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("agents-")
                && p.extension().unwrap() == "lock"
        })
        .unwrap();
    let guard = fs::File::open(lock).unwrap();
    guard.lock().unwrap();
    thread::sleep(Duration::from_secs(1));
    drop(guard);
    assert_eq!(child.wait().unwrap().code(), Some(17));
}

#[test]
fn identity_daemon_stops_descendants_before_next_launch() {
    let home = tempfile::tempdir().unwrap();
    let output = Process::new(env::current_exe().unwrap())
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("TIX_TEST_WORKER_STORE", home.path())
        .env(
            "DAEMON_SCRIPT",
            r#"
if [ -f ready ]; then
    if [ -f stopped ]; then exit 17; else exit 18; fi
fi
(trap 'echo stopped > stopped; exit 0' TERM; echo ready > ready; /bin/sleep 2) &
while [ ! -f ready ]; do /bin/sleep 0.01; done
exit 0"#,
        )
        .args(["--exact", "session::tests::identity_daemon_fixture"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(17));
}
