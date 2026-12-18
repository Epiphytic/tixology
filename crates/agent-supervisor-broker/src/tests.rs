use super::*;
use serde_json::{Value, json};

fn dispatch() -> Dispatch {
    serde_json::from_value(json!({
        "project": "project", "task": "task", "operation": "operation", "grant": "grant",
        "issuer":"a".repeat(64), "target":"b".repeat(64), "generation":"c".repeat(64),
        "audience": "host", "command": "build", "expires_at": 6001,
        "payload": "example", "digest": format!("{:x}", Sha256::digest(b"example"))
    }))
    .unwrap()
}

fn receipt(dispatch: &Dispatch) -> Value {
    let mut value = serde_json::to_value(dispatch).unwrap();
    let row = value.as_object_mut().unwrap();
    row.remove("project");
    row.remove("task");
    row.insert("version".into(), json!(1));
    row.insert("updated_at".into(), json!(1));
    row.insert("state".into(), json!("submitted"));
    row.insert("result".into(), Value::Null);
    value
}

#[test]
fn rejects_each_changed_receipt_binding() {
    let request = dispatch();
    let response = receipt(&request);
    assert!(verify(&request, &serde_json::from_value(response.clone()).unwrap()).is_ok());
    for field in [
        "grant",
        "issuer",
        "target",
        "audience",
        "command",
        "generation",
        "operation",
        "expires_at",
        "payload",
        "digest",
    ] {
        let mut changed = response.clone();
        changed[field] = if changed[field].is_number() {
            json!(5555)
        } else {
            json!("changed")
        };
        assert!(
            verify(&request, &serde_json::from_value(changed).unwrap()).is_err(),
            "{field}"
        );
    }
}

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in(std::env::home_dir().unwrap())
        .unwrap();
    let root = directory.path().canonicalize().unwrap();
    let executable = root.join("client");
    let policy = root.join("policy");
    let mut scope = serde_json::to_value(dispatch()).unwrap();
    scope["actor"] = json!("issuer");
    fs::write(&policy, serde_json::to_vec(&scope).unwrap()).unwrap();
    fs::set_permissions(&policy, Permissions::from_mode(0o600)).unwrap();
    (directory, executable, policy)
}

fn script(executable: &Path, body: &str) {
    fs::write(executable, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(executable, Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn lost_submission_replies_are_never_retried_and_result_is_read_only() {
    let (_dir, executable, policy) = fixture();
    let request = dispatch();
    let row = receipt(&request);
    script(
        &executable,
        &format!(
            r#"
set -eu
test "$1" = --policy
test "$3" = --timeout-ms
test "$6" = operation
case "$5" in
  send)
    test "$7" = --payload-file
    test "$(/bin/cat "$8")" = example
    test "$9" = --expires-at
    printf 'send\n' >> invocations
    exit 4
    ;;
  result) printf '%s\n' '{}' ;;
  *) exit 1 ;;
esac
"#,
            row
        ),
    );
    let mut broker = CommandBroker::open(&executable, &policy).unwrap();
    assert!(broker.submit(&request).is_err());
    broker.result(&request).unwrap();
    assert_eq!(
        fs::read_to_string(policy.with_file_name("invocations")).unwrap(),
        "send\n"
    );
}

#[test]
fn invalid_scope_and_policy_permissions_never_execute() {
    let (_dir, executable, policy) = fixture();
    script(&executable, "touch unexpected");
    let mut broker = CommandBroker::open(&executable, &policy).unwrap();
    let mut request = dispatch();
    request.task = "wrong".into();
    assert!(broker.submit(&request).is_err());
    assert!(!policy.with_file_name("unexpected").exists());
    fs::set_permissions(&policy, Permissions::from_mode(0o640)).unwrap();
    assert!(CommandBroker::open(&executable, &policy).is_err());
}

#[test]
fn subprocess_deadline_does_not_wait_for_output() {
    let mut command = Command::new("/bin/sleep");
    command.arg("30");
    let started = Instant::now();
    assert!(run(&mut command, Duration::from_millis(50)).is_err());
    assert!(started.elapsed() < Duration::from_secs(2));
}
