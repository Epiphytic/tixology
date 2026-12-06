use super::*;
use std::io::{BufRead, BufReader};

const TEST_CHILD: &str = "session::tests::cli_child";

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
    let result = crate::run(options, explicit_profile, false);
    if let Err((code, error)) = result {
        eprintln!("{error}");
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
        },
        &credentials,
    );
    let _ = fs::remove_file(binding);
    assert_eq!(result.unwrap_err().0, 17);
    server.join().unwrap();
}

#[test]
fn broker_signs_large_rdf_frames_only_for_the_matching_route() {
    let credentials = Credentials::Nostr(Zeroizing::new(format!("{:064x}", 1)));
    let mut broker = Broker {
        credentials: &credentials,
        profile: "fixture",
        capability: "test",
        public_key: credentials.public_key().unwrap(),
        target: Target::new(Some("http://127.0.0.1"), Some("fixture")).unwrap(),
        leases: HashMap::new(),
    };
    let body = br#"{"format":"turtle"}"#;
    let url = "http://127.0.0.1/projects/fixture/imports?source=fixture";
    let request = |url: &str, body: &[u8]| {
        let mut body = body.to_vec();
        body.resize(MAX_RDF_BODY_BYTES, b' ');
        Action::Sign {
            url: url.into(),
            method: "POST".into(),
            body,
        }
    };
    let mut send = |action| {
        let (client, server) = UnixStream::pair().unwrap();
        thread::scope(|scope| {
            let broker = &mut broker;
            let handler = scope.spawn(move || broker.handle(server).unwrap());
            let deadline = Instant::now() + Duration::from_secs(5);
            write_frame(
                &client,
                deadline,
                &Outbound {
                    capability: "test",
                    profile: Some("fixture"),
                    action: &action,
                },
            )
            .unwrap();
            let reply: std::result::Result<Option<String>, String> =
                read_frame(&client, deadline).unwrap();
            handler.join().unwrap();
            reply
        })
    };

    let action = request(url, body);
    let signature = send(action).unwrap().unwrap();
    let mut signed_body = body.to_vec();
    signed_body.resize(MAX_RDF_BODY_BYTES, b' ');
    assert_eq!(
        tixology_identity::verify(&signature, url, "POST", &signed_body, now())
            .unwrap()
            .principal,
        credentials.public_key().unwrap()
    );
    for action in [
        request(url, br#"{"format":"beads"}"#),
        request("http://127.0.0.1/projects/fixture/nodes", body),
    ] {
        assert_eq!(
            send(action).unwrap_err(),
            "request body exceeds signing session limit"
        );
    }
}
