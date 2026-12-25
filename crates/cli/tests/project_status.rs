use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

use serde_json::{Value, json};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_tixology")
}

fn mock_server(
    expected_path: &'static str,
    response_body: Value,
) -> (String, Arc<Mutex<Vec<String>>>, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen);
    let body = response_body.to_string();
    let handle = thread::spawn(move || {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    let mut reader = BufReader::new(stream);
                    let mut request_line = String::new();
                    reader.read_line(&mut request_line).unwrap();
                    let mut content_length = 0usize;
                    loop {
                        let mut line = String::new();
                        reader.read_line(&mut line).unwrap();
                        if line == "\r\n" || line.is_empty() {
                            break;
                        }
                        if let Some(rest) =
                            line.to_ascii_lowercase().strip_prefix("content-length:")
                        {
                            content_length = rest.trim().parse().unwrap_or(0);
                        }
                    }
                    let mut payload = vec![0u8; content_length];
                    if content_length > 0 {
                        reader.read_exact(&mut payload).unwrap();
                    }
                    seen_bg.lock().unwrap().push(request_line.trim().to_owned());
                    assert!(
                        request_line.contains(expected_path),
                        "unexpected request line: {request_line} (expected {expected_path})"
                    );
                    let stream = reader.get_mut();
                    write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                    .unwrap();
                    return;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(_) => return,
            }
        }
    });
    (origin, seen, handle)
}

#[test]
fn project_status_renders_in_process_queued_dwell_age_and_url() {
    let now = 1_798_197_796_i64;
    let payload = json!({
        "version": 1,
        "project": "demo",
        "scope": "/task/",
        "observed_at": now,
        "total": 2,
        "has_more": false,
        "phases": [
            {"id": "phase-a", "path": "/task/phase-a/", "stage": "building",
             "total": 2, "in_process": 1, "queued": 1, "completed": 0, "blocked": 0}
        ],
        "items": [
            {
                "id": "t-claimed", "path": "/task/phase-a/claimed/", "title": "Claimed work",
                "priority": 200, "status": "claimed", "phase_id": "phase-a",
                "created_at": now - 7200, "state_since": now - 600,
                "owner": "worker-1", "blockers": []
            },
            {
                "id": "t-ready", "path": "/task/phase-a/ready/", "title": "Ready work",
                "priority": 150, "status": "ready", "phase_id": "phase-a",
                "created_at": now - 3600, "state_since": now - 300,
                "owner": null, "blockers": []
            }
        ]
    });
    let (origin, seen, handle) = mock_server("/projects/demo/dashboard/status", payload);
    let output = Command::new(bin())
        .current_dir(std::env::temp_dir())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", std::env::temp_dir())
        .args(["--origin", &origin, "--project", "demo", "project-status"])
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .output()
        .unwrap();
    let _ = handle.join();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("In Process (1)"), "stdout: {stdout}");
    assert!(stdout.contains("Queued (1)"), "stdout: {stdout}");
    assert!(stdout.contains("Claimed work"), "stdout: {stdout}");
    assert!(stdout.contains("dwell 10m"), "stdout: {stdout}");
    assert!(stdout.contains("age 2h"), "stdout: {stdout}");
    assert!(stdout.contains("2026-12-25T11:13:16Z"), "stdout: {stdout}");
    assert!(
        stdout.contains(&format!("{origin}/dashboard/")),
        "stdout: {stdout}"
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn project_status_url_only_prints_deep_link_without_network() {
    let output = Command::new(bin())
        .args([
            "--origin",
            "https://tix.example",
            "--project",
            "demo",
            "project-status",
            "--task",
            "task-9",
            "--url",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "https://tix.example/dashboard/#view=task&id=task-9"
    );
}

#[test]
fn project_status_url_only_uses_env_origin_default() {
    let output = Command::new(bin())
        .current_dir(std::env::temp_dir())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", std::env::temp_dir())
        .env("TIXOLOGY_ORIGIN", "https://env.tix.example")
        .args(["project-status", "--phase", "phase-a", "--url"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        "https://env.tix.example/dashboard/#view=phase&id=phase-a"
    );
}

#[test]
fn project_status_renders_unknown_timestamps_and_phase_truncation() {
    let now = 1_798_197_796_i64;
    let payload = json!({
        "version": 1,
        "project": "demo",
        "scope": "/task/",
        "observed_at": now,
        "phase": {"id": "phase-a", "path": "/task/phase-a/", "stage": "building"},
        "counts": {"total": 52, "completed": 0, "in_process": 1, "queued": 51},
        "has_more": true,
        "items": [
            {
                "id": "t-1", "path": "/task/phase-a/t-1/", "title": "Unknown timestamps",
                "priority": 100, "status": "unaccepted", "phase_id": "phase-a",
                "created_at": null, "state_since": null,
                "owner": null, "blockers": []
            }
        ]
    });
    let (origin, _seen, handle) = mock_server("/projects/demo/dashboard/phase", payload);
    let output = Command::new(bin())
        .current_dir(std::env::temp_dir())
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", std::env::temp_dir())
        .args([
            "--origin",
            &origin,
            "--project",
            "demo",
            "project-status",
            "--phase",
            "phase-a",
        ])
        .env("TIXOLOGY_SECRET_KEY", format!("{:064x}", 1))
        .output()
        .unwrap();
    let _ = handle.join();
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("dwell unknown"), "stdout: {stdout}");
    assert!(stdout.contains("age unknown"), "stdout: {stdout}");
    assert!(stdout.contains("since unknown"), "stdout: {stdout}");
    assert!(
        !stdout.contains("n/a"),
        "stdout must not print n/a: {stdout}"
    );
    assert!(
        stdout.contains("subset"),
        "phase output must indicate truncation: {stdout}"
    );
}
