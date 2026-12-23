use std::{
    cell::RefCell,
    fs::{self, Permissions},
    io::Cursor,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::*;
use crate::{
    ledger::{CaptureSummary, Completed, Detail, Outcome, Record},
    policy::Selection,
    process::Completion,
    supervisor::Runtime,
};

const CID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn policy_json() -> Value {
    json!({
        "commands":{"probe":{
            "image":format!("sha256:{CID}"),"workdir":"/app","argv":["/app/probe","fixed"],
            "choices":{"quick":["--quick"],"full":["--full"]},"env":{"LANG":"C"}
        }},
        "timeout_seconds":30,"stdout_bytes":65536,"stderr_bytes":65536,
        "memory_mib":128,"cpus":1,"pids":32,"tmpfs_mib":16,"uid":65532,"gid":65532
    })
}

fn definition() -> Definition {
    Definition::parse(&serde_json::to_vec(&policy_json()).unwrap()).unwrap()
}

fn frame(payload: &str) -> Vec<u8> {
    let mut frame = serde_json::to_vec(&json!({
        "operation":"op1","command":"probe","payload":payload,
        "digest":format!("{:x}", Sha256::digest(payload)),
    }))
    .unwrap();
    frame.push(b'\n');
    frame
}

fn request() -> Request {
    read_request(&mut Cursor::new(frame(r#"{"choice":"quick"}"#))).unwrap()
}

fn private_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

struct Mock<'a> {
    ledger: &'a Ledger,
    request: &'a Request,
    uid: u32,
    calls: RefCell<Vec<&'static str>>,
    fail_cleanup: bool,
    cancel_after_create: bool,
}

impl Runtime for Mock<'_> {
    fn check(&self) -> Result<()> {
        self.calls.borrow_mut().push("check");
        Ok(())
    }

    fn create(
        &self,
        record: &Record,
        _: &Definition,
        selection: Selection<'_>,
        cancelled: &AtomicBool,
    ) -> Result<String> {
        self.calls.borrow_mut().push("create");
        let disk = self.ledger.recover(self.request, self.uid)?;
        assert_eq!(disk.name, record.name);
        assert_eq!(disk.nonce, record.nonce);
        assert!(disk.cid.is_none());
        assert!(!disk.name.contains(&self.request.operation));
        assert_eq!(selection.command.argv, ["/app/probe", "fixed"]);
        assert_eq!(selection.extra, ["--quick"]);
        if self.cancel_after_create {
            cancelled.store(true, Ordering::Release);
        }
        Ok(CID.into())
    }

    fn run(&self, record: &Record, _: &Definition, _: &AtomicBool) -> Result<Completed> {
        self.calls.borrow_mut().push("run");
        let disk = self.ledger.recover(self.request, self.uid)?;
        assert_eq!(disk.cid.as_deref(), Some(CID));
        assert_eq!(record.cid, disk.cid);
        assert!(disk.completed.is_none());
        Ok(Completed {
            outcome: Outcome::Succeeded,
            detail: Detail::Completed,
            capture: Some(CaptureSummary {
                stdout_bytes: 9,
                stderr_bytes: 2,
                stdout_sha256: [7; 32],
                stderr_sha256: [8; 32],
                stdout_truncated: false,
                stderr_truncated: false,
            }),
        })
    }

    fn cleanup(&self, record: &Record) -> Result<()> {
        self.calls.borrow_mut().push("cleanup");
        let disk = self.ledger.recover(self.request, self.uid)?;
        assert_eq!(record.name, disk.name);
        assert_eq!(record.nonce, disk.nonce);
        if self.fail_cleanup {
            return Err(Error("foreign container"));
        }
        Ok(())
    }
}

fn open(path: &Path) -> (Ledger, u32) {
    let uid = unsafe { libc::geteuid() };
    (
        Ledger::open(&path.canonicalize().unwrap(), uid).unwrap(),
        uid,
    )
}

#[test]
fn exact_envelope_and_named_choices_only() {
    let def = definition();
    let req = request();
    let selection = def.select(&req).unwrap();
    assert_eq!(selection.extra, ["--quick"]);
    for text in [
        r#"{"choice":"../../bin/sh"}"#,
        r#"{"choice":"quick","argv":["/bin/sh"]}"#,
        r#"{"choice":"quick","env":{"TOKEN":"secret"}}"#,
    ] {
        let bad = read_request(&mut Cursor::new(frame(text))).unwrap();
        assert!(def.select(&bad).is_err());
    }
    let mut corrupt = frame(r#"{"choice":"quick"}"#);
    let last = corrupt.len() - 1;
    corrupt[last] = 0;
    assert!(read_request(&mut Cursor::new(corrupt)).is_err());
    assert!(read_request(&mut Cursor::new(vec![b' '; MAX_FRAME + 1])).is_err());
    let mut oversized = "a".repeat(2049);
    oversized.push('\n');
    assert!(read_request(&mut Cursor::new(frame(&oversized))).is_err());
}

#[test]
fn unsafe_operator_definitions_are_rejected() {
    for (key, bad) in [
        ("workdir", json!("/app/../tmp")),
        ("argv", json!(["/bin/sh", "-c", "echo nope"])),
        ("image", json!("busybox:latest")),
        ("env", json!({"HTTP_PROXY":"secret"})),
    ] {
        let mut policy = policy_json();
        policy["commands"]["probe"][key] = bad;
        assert!(Definition::parse(&serde_json::to_vec(&policy).unwrap()).is_err());
    }
    let mut policy = policy_json();
    policy["uid"] = json!(0);
    assert!(Definition::parse(&serde_json::to_vec(&policy).unwrap()).is_err());
}

#[test]
fn durable_fence_precedes_create_and_known_result_replays_without_run() {
    let state = private_dir();
    let (ledger, uid) = open(state.path());
    let request = request();
    let runtime = Mock {
        ledger: &ledger,
        request: &request,
        uid,
        calls: RefCell::default(),
        fail_cleanup: false,
        cancel_after_create: false,
    };
    let mut phases = Vec::new();
    let result = supervisor::execute(
        &runtime,
        &ledger,
        &request,
        &definition(),
        uid,
        &AtomicBool::new(false),
        |phase| {
            phases.push(phase);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(result.outcome, Outcome::Succeeded);
    assert_eq!(phases, ["reserved", "created", "running"]);
    let persisted = ledger.recover(&request, uid).unwrap().capture.unwrap();
    assert_eq!(
        (
            persisted.stdout_bytes,
            persisted.stderr_bytes,
            persisted.stdout_sha256
        ),
        (9, 2, [7; 32])
    );
    assert_eq!(
        *runtime.calls.borrow(),
        ["check", "create", "run", "cleanup"]
    );
    drop(ledger);

    let (ledger, uid) = open(state.path());
    let runtime = Mock {
        ledger: &ledger,
        request: &request,
        uid,
        calls: RefCell::default(),
        fail_cleanup: false,
        cancel_after_create: false,
    };
    assert_eq!(
        supervisor::execute(
            &runtime,
            &ledger,
            &request,
            &definition(),
            uid,
            &AtomicBool::new(false),
            |_| panic!("operation replay must not launch")
        )
        .unwrap_err()
        .0,
        "operation already consumed"
    );
    assert_eq!(
        supervisor::recover(&runtime, &ledger, &request, uid)
            .unwrap()
            .outcome,
        Outcome::Succeeded
    );
    assert_eq!(*runtime.calls.borrow(), ["check", "check", "cleanup"]);
}

#[test]
fn cancellation_and_unverified_cleanup_never_report_success() {
    let state = private_dir();
    let (ledger, uid) = open(state.path());
    let request = request();
    let runtime = Mock {
        ledger: &ledger,
        request: &request,
        uid,
        calls: RefCell::default(),
        fail_cleanup: true,
        cancel_after_create: true,
    };
    let result = supervisor::execute(
        &runtime,
        &ledger,
        &request,
        &definition(),
        uid,
        &AtomicBool::new(false),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(result.outcome, Outcome::Unknown);
    assert_eq!(result.detail.text(), Detail::CleanupUncertain.text());
    assert_eq!(*runtime.calls.borrow(), ["check", "create", "cleanup"]);
    assert!(ledger.recover(&request, uid).unwrap().completed.is_none());
}

#[test]
fn recovery_of_reserved_operation_does_not_create_or_run() {
    let state = private_dir();
    let (ledger, uid) = open(state.path());
    let request = request();
    ledger.reserve(&request, uid).unwrap();
    let runtime = Mock {
        ledger: &ledger,
        request: &request,
        uid,
        calls: RefCell::default(),
        fail_cleanup: false,
        cancel_after_create: false,
    };
    let rejected = read_request(&mut Cursor::new(frame(r#"{"choice":"full"}"#))).unwrap();
    assert!(supervisor::recover(&runtime, &ledger, &rejected, uid).is_err());
    assert!(runtime.calls.borrow().is_empty());
    let recovered = supervisor::recover(&runtime, &ledger, &request, uid).unwrap();
    assert_eq!(recovered.outcome, Outcome::Unknown);
    assert_eq!(
        recovered.detail.text(),
        Detail::RecoveredWithoutResult.text()
    );
    assert_eq!(*runtime.calls.borrow(), ["check", "cleanup"]);
}

#[test]
fn state_refuses_shared_mode_competing_owner_and_symlinked_record() {
    let state = private_dir();
    let path = state.path().canonicalize().unwrap();
    let (ledger, uid) = open(&path);
    assert!(Ledger::open(&path, uid).is_err());
    let request = request();
    let record = ledger.reserve(&request, uid).unwrap();
    let entry = path.join(format!("{}.json", record.name));
    let prior = path.join("original");
    fs::rename(&entry, &prior).unwrap();
    std::os::unix::fs::symlink(&prior, &entry).unwrap();
    assert!(ledger.recover(&request, uid).is_err());
    drop(ledger);
    fs::set_permissions(&path, Permissions::from_mode(0o750)).unwrap();
    assert!(Ledger::open(&path, uid).is_err());
}

#[test]
fn process_hides_raw_output_and_limits_both_pipes() {
    for (command, stderr) in [
        ("printf '%8192s' x", false),
        ("printf '%8192s' x >&2", true),
    ] {
        let output = process::run(
            Command::new("/bin/sh").args(["-c", command]),
            Duration::from_secs(2),
            None,
            if stderr { 10000 } else { 20 },
            if stderr { 20 } else { 10000 },
            false,
        )
        .unwrap();
        let Completion::Interrupted(Detail::OutputLimit, capture) = output else {
            panic!("expected process output limit");
        };
        assert_eq!(capture.stdout_truncated, !stderr);
        assert_eq!(capture.stderr_truncated, stderr);
        let count = if stderr {
            capture.stderr_bytes
        } else {
            capture.stdout_bytes
        };
        assert!(count > 20);
    }
    let output = process::run(
        Command::new("/bin/sh").args(["-c", "printf 'private'"]),
        Duration::from_secs(2),
        None,
        1024,
        1024,
        false,
    )
    .unwrap();
    let Completion::Exited(output) = output else {
        panic!("expected process completion")
    };
    assert!(output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(output.summary.stdout_bytes, 7);
    assert_eq!(output.summary.stderr_bytes, 0);
    let expected: [u8; 32] = Sha256::digest("private").into();
    assert_eq!(output.summary.stdout_sha256, expected);
}

#[test]
fn uncertain_cleanup_preserves_capture_without_committing_success() {
    let state = private_dir();
    let (ledger, uid) = open(state.path());
    let request = request();
    let runtime = Mock {
        ledger: &ledger,
        request: &request,
        uid,
        calls: RefCell::default(),
        fail_cleanup: true,
        cancel_after_create: false,
    };
    let result = supervisor::execute(
        &runtime,
        &ledger,
        &request,
        &definition(),
        uid,
        &AtomicBool::new(false),
        |_| Ok(()),
    )
    .unwrap();
    assert_eq!(result.outcome, Outcome::Unknown);
    assert_eq!(
        *runtime.calls.borrow(),
        ["check", "create", "run", "cleanup"]
    );
    let journal = ledger.recover(&request, uid).unwrap();
    assert!(journal.completed.is_none());
    assert_eq!(journal.capture.unwrap().stdout_bytes, 9);
}

#[test]
fn pinned_build_definition_is_checked_again_at_the_executor() {
    let mut input = policy_json();
    input["commands"]["probe"]["argv"] = json!(["/usr/bin/cargo", "test"]);
    let data = serde_json::to_vec(&input).unwrap();
    let payload =
        json!({"choice":"quick","definition_sha256":format!("{:x}", Sha256::digest(&data))});
    let request = read_request(&mut Cursor::new(frame(&payload.to_string()))).unwrap();
    let valid = Definition::parse(&data).unwrap();
    assert!(valid.select(&request).is_ok());
    assert!(valid.check_recovery_binding(&request).is_ok());

    input["commands"]["probe"]["argv"] = json!(["/usr/bin/env", "cargo", "test"]);
    let replacement = serde_json::to_vec(&input).unwrap();
    let replaced = Definition::parse(&replacement).unwrap();
    assert!(replaced.select(&request).is_err());
    assert!(replaced.check_recovery_binding(&request).is_err());
    let payload =
        json!({"choice":"quick","definition_sha256":format!("{:x}", Sha256::digest(&replacement))});
    let request = read_request(&mut Cursor::new(frame(&payload.to_string()))).unwrap();
    assert!(replaced.select(&request).is_err());
}
