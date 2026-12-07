#![cfg(feature = "workflow-role-preview")]

use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

#[test]
fn hold_checkpoint_acknowledgment_signs_exact_patch_and_scope() {
    let fixture = tempfile::tempdir().unwrap();
    let checkpoint = fixture.path().join("checkpoint.json");
    let patch = "diff --git a/a b/a\n--- a/a\n+++ b/a\n@@ -1 +1 @@\n-old\n+new\n";
    let artifact = json!({
        "base":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "head":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "patch":patch,
        "sha256":hex::encode(<sha2::Sha256 as sha2::Digest>::digest(patch)),
    });
    std::fs::write(&checkpoint, artifact.to_string()).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let url = format!("{origin}/projects/sample/tasks/ticket/workflow/attempts/1/holds/2/ack");
    let reply = json!({"status":"held","resolution":"acknowledged"});
    let receipt = reply.to_string();
    let server = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "missing signed acknowledgment");
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("{error}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(&mut stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(
            line.trim_end(),
            "POST /projects/sample/tasks/ticket/workflow/attempts/1/holds/2/ack HTTP/1.1"
        );
        let mut auth = None;
        let mut length = 0;
        loop {
            line.clear();
            assert_ne!(reader.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            let (key, value) = line.trim_end().split_once(':').unwrap();
            match key.to_ascii_lowercase().as_str() {
                "authorization" => auth = Some(value.trim().to_owned()),
                "content-length" => length = value.trim().parse().unwrap(),
                _ => {}
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        tixology_identity::verify(&auth.unwrap(), &url, "POST", &body, now).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "workflow_digest":"d151effa6349c931b3cc60e27d37c65ab17d7038c6caa060100735699102f582",
                "expected_revision":9,
                "enrollment_grant_id":"enroll",
                "lease_generation":3,
                "idempotency_key":"checkpoint-2",
                "checkpoint":artifact,
            })
        );
        write!(
            stream,
            "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{receipt}",
            receipt.len()
        )
        .unwrap();
    });
    let output = Command::new(env!("CARGO_BIN_EXE_tix"))
        .env_clear()
        .env("HOME", fixture.path())
        .env("XDG_CONFIG_HOME", fixture.path())
        .env("XDG_STATE_HOME", fixture.path())
        .env(
            "TIXOLOGY_SECRET_KEY",
            "0000000000000000000000000000000000000000000000000000000000000003",
        )
        .env("TIXOLOGY_ORIGIN", origin)
        .env("TIXOLOGY_PROJECT", "sample")
        .args([
            "workflow",
            "hold",
            "ack",
            "--task",
            "ticket",
            "--attempt",
            "1",
            "--sequence",
            "2",
            "--work-revision",
            "9",
            "--enrollment-grant",
            "enroll",
            "--lease-generation",
            "3",
            "--key",
            "checkpoint-2",
            "--checkpoint",
        ])
        .arg(checkpoint)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        reply
    );
    server.join().unwrap();
}
