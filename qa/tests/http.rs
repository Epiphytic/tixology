//! Run against a fresh, disposable host with TIXOLOGY_TEST_URL set.
use serde_json::{Value, json};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

fn request(url: &str, body: Option<&Value>) -> (u16, String) {
    let mut cmd = Command::new("curl");
    cmd.args([
        "--silent",
        "--show-error",
        "--max-time",
        "10",
        "--write-out",
        "\n%{http_code}",
    ]);
    if let Some(body) = body {
        cmd.args([
            "--header",
            "Content-Type: application/json",
            "--data-binary",
            &body.to_string(),
        ]);
    }
    let response = cmd.arg(url).output().expect("run curl");
    assert!(
        response.status.success(),
        "curl {url}: {}",
        String::from_utf8_lossy(&response.stderr)
    );
    let output = String::from_utf8(response.stdout).unwrap();
    let (body, status) = output.rsplit_once('\n').unwrap();
    (status.parse().unwrap(), body.to_owned())
}

#[test]
fn create_read_isolate_and_reject_conflicting_nodes() {
    let host = std::env::var("TIXOLOGY_TEST_URL")
        .expect("set TIXOLOGY_TEST_URL to a disposable local runtime");
    let run = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let endpoint = format!("{host}/projects/test-{run}/nodes");
    let other = format!("{host}/projects/other-{run}/nodes");
    let node = json!({"id":"csv","path":"/task/parser/csv/","title":"CSV parser"});
    let (status, body) = request(&endpoint, Some(&node));
    assert_eq!(status, 201, "{body}");
    let (status, body) = request(&format!("{endpoint}/csv"), None);
    assert_eq!(status, 200);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), node);
    assert_eq!(request(&format!("{other}/csv"), None).0, 404);
    let duplicate = json!({"id":"other","path":node["path"],"title":"duplicate path"});
    assert_eq!(request(&endpoint, Some(&duplicate)).0, 409);
    assert_eq!(request(&format!("{endpoint}/other"), None).0, 404);
    let bad = json!({"id":"invalid","path":"/task/../spec/","title":"bad"});
    assert_eq!(request(&endpoint, Some(&bad)).0, 400);
}
