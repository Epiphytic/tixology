use std::{
    fs::{self, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::UnixStream,
        process::ExitStatusExt,
    },
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use tixology_agent_host::{ControlAction, DesiredState};

use super::*;
use crate::lifecycle::{self, LifecycleStatus};

#[path = "../tests/lifecycle_fixture/mod.rs"]
mod fixture;

const CHILD_ROOT: &str = "TIX_AGENTD_CRASH_TEST_ROOT";
const CHILD_BARRIER: &str = "TIX_AGENTD_CRASH_TEST_BARRIER";
pub(super) const EPOCH_PERSISTED: &str = "epoch-persisted";
pub(super) const CONTROL_COMMITTED: &str = "control-committed";
const WAIT: Duration = Duration::from_secs(5);

pub(super) fn barrier(root: &Root, name: &str) {
    if std::env::var(CHILD_BARRIER).as_deref() == Ok(name) {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.socket().with_file_name(name))
            .unwrap();
        loop {
            thread::park();
        }
    }
}

#[test]
fn child() {
    if let Some(path) = std::env::var_os(CHILD_ROOT) {
        let root = Root::open(path.as_ref()).unwrap();
        crate::runtime().unwrap().block_on(run(&root)).unwrap();
    }
}

struct Process(Child);

impl Process {
    fn start(root: &Root, barrier: &str) -> Self {
        Self(
            Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "daemon::crash_tests::child", "--nocapture"])
                .env(CHILD_ROOT, root.socket().parent().unwrap())
                .env(CHILD_BARRIER, barrier)
                .spawn()
                .unwrap(),
        )
    }

    fn wait_for(&mut self, description: &str, ready: impl Fn() -> bool) {
        let deadline = Instant::now() + WAIT;
        while !ready() {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "daemon exited before {description}"
            );
            assert!(
                Instant::now() < deadline,
                "timed out waiting for {description}"
            );
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn await_barrier(&mut self, root: &Root, name: &str) {
        let path = root.socket().with_file_name(name);
        self.wait_for(name, || path.exists());
    }

    fn stop(&mut self, root: &Root) {
        assert!(matches!(
            request(root, Request::Stop).unwrap(),
            Reply::Success(_)
        ));
        let deadline = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success());
                return;
            }
            assert!(Instant::now() < deadline, "daemon did not stop");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn kill(&mut self) {
        self.0.kill().unwrap();
        assert_eq!(self.0.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn root() -> (tempfile::TempDir, Root) {
    let dir = tempfile::Builder::new()
        .prefix("tad-crash-")
        .permissions(Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .unwrap();
    for (name, bytes) in [
        ("config.json", br#"{"agents":[{"id":"builder"}]}"#.to_vec()),
        (
            "lifecycle-policy.json",
            serde_json::to_vec(&fixture::policy()).unwrap(),
        ),
    ] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(dir.path().join(name))
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    }
    let root = Root::open(dir.path()).unwrap();
    lifecycle::initialize(&root).unwrap();
    (dir, root)
}

fn request(root: &Root, command: Request) -> Result<Reply> {
    crate::runtime()
        .unwrap()
        .block_on(protocol::client(root, command))
}

fn status(root: &Root, process: &mut Process) -> LifecycleStatus {
    process.wait_for("a listening socket", || {
        request(root, Request::Status).is_ok()
    });
    let Reply::Lifecycle(status) = request(
        root,
        Request::LifecycleStatus {
            id: "builder".into(),
        },
    )
    .unwrap() else {
        panic!("expected lifecycle status");
    };
    *status
}

fn control(epoch: u64, sequence: u64, action: ControlAction) -> Request {
    Request::LifecycleControl {
        signed: Box::new(fixture::signed_control(epoch, 1, sequence, action)),
    }
}

fn registered(root: &Root) -> LifecycleStatus {
    let mut process = Process::start(root, "");
    let initial = status(root, &mut process);
    let Reply::Lifecycle(registered) = request(
        root,
        control(
            initial.epoch,
            1,
            ControlAction::Register {
                desired_revision: 1,
                assignment: None,
            },
        ),
    )
    .unwrap() else {
        panic!("expected registration receipt");
    };
    process.stop(root);
    *registered
}

#[test]
fn killed_after_persisting_epoch_and_before_binding_socket() {
    let (dir, root) = root();
    let before = registered(&root);
    let mut interrupted = Process::start(&root, EPOCH_PERSISTED);
    interrupted.await_barrier(&root, EPOCH_PERSISTED);
    assert!(!root.socket().exists());
    let ledger: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.path().join("lifecycle-ledger.json")).unwrap())
            .unwrap();
    assert_eq!(ledger["epoch"], before.epoch + 1);
    interrupted.kill();
    assert!(!root.socket().exists());

    let mut restarted = Process::start(&root, "");
    let after = status(&root, &mut restarted);
    assert_eq!(after.epoch, before.epoch + 2);
    assert_eq!(after.control_sequence, before.control_sequence);
    assert_eq!(after.agent, before.agent);
    let burned = control(
        before.epoch + 1,
        before.control_sequence + 1,
        ControlAction::Hold,
    );
    assert_eq!(
        request(&root, burned).err().unwrap().to_string(),
        "Generation"
    );
    assert_eq!(
        status(&root, &mut restarted).control_sequence,
        before.control_sequence
    );
}

#[test]
fn killed_after_committing_control_and_before_reply() {
    let (_dir, root) = root();
    let before = registered(&root);
    let mut interrupted = Process::start(&root, CONTROL_COMMITTED);
    let active = status(&root, &mut interrupted);
    let sequence = before.control_sequence + 1;
    let mut socket = UnixStream::connect(root.socket()).unwrap();
    socket.set_read_timeout(Some(WAIT)).unwrap();
    serde_json::to_writer(
        &mut socket,
        &control(active.epoch, sequence, ControlAction::Hold),
    )
    .unwrap();
    socket.write_all(b"\n").unwrap();
    interrupted.await_barrier(&root, CONTROL_COMMITTED);
    interrupted.kill();
    let mut abandoned_reply = Vec::new();
    socket.read_to_end(&mut abandoned_reply).unwrap();
    assert!(abandoned_reply.is_empty());

    let mut restarted = Process::start(&root, "");
    let after = status(&root, &mut restarted);
    assert_eq!(after.epoch, active.epoch + 1);
    assert_eq!(after.control_sequence, sequence);
    let agent = after.agent.unwrap();
    assert_eq!(agent.generation, before.agent.unwrap().generation);
    assert_eq!(agent.desired, DesiredState::Held);
    let retry = control(after.epoch, sequence, ControlAction::Hold);
    assert_eq!(request(&root, retry).err().unwrap().to_string(), "Sequence");
    let final_status = status(&root, &mut restarted);
    assert_eq!(final_status.control_sequence, sequence);
    assert_eq!(final_status.agent, Some(agent));
}
