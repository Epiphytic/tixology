mod ops_support;

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    process::{Child, Command},
    thread,
    time::{Duration, Instant},
};

use ops_support::*;
use tixology_agent_journal::{
    Journal,
    ops::{DeliveryVerdict, EffectStatus, OpsError},
};
use tixology_workflow::managed_events::CommandResult;

const PHASE: &str = "TIX_JOURNAL_TEST_CRASH_PHASE";
const DIRECTORY: &str = "TIX_JOURNAL_TEST_CRASH_DIRECTORY";

fn add_marker(directory: &Path, name: &str, value: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(directory.join(name))
        .unwrap();
    file.write_all(value).unwrap();
    file.sync_all().unwrap();
}

fn crash_checkpoint(directory: &Path) -> ! {
    add_marker(directory, "checkpoint", b"reached");
    loop {
        thread::park();
    }
}

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn kill_at_boundary(directory: &Path, phase: &str) {
    let mut child = KillOnDrop(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "crash_child", "--nocapture"])
            .env(PHASE, phase)
            .env(DIRECTORY, directory)
            .spawn()
            .unwrap(),
    );
    let started = Instant::now();
    while !directory.join("checkpoint").exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "child exited early at {phase}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "checkpoint timeout at {phase}"
        );
        thread::sleep(Duration::from_millis(4));
    }
    child.0.kill().unwrap();
    assert!(!child.0.wait().unwrap().success());
}

#[test]
fn crash_child() {
    let Some(phase) = std::env::var_os(PHASE) else {
        return;
    };
    let path = std::path::PathBuf::from(std::env::var_os(DIRECTORY).unwrap());
    let mut journal = open(&path.join("journal.db"));
    let fixture = Fixture::new(1, "exactly-one-effect");
    let result = CommandResult::Succeeded;
    let receipt = fixture.receipt(2, result);

    if phase == "before-intent" {
        crash_checkpoint(&path);
    }
    journal.admit(policy(), fixture.admission(), NOW).unwrap();
    if phase == "before-claim" {
        crash_checkpoint(&path);
    }
    let effect = journal
        .claim_effect(policy(), fixture.admission(), NOW)
        .unwrap();
    if phase == "before-launch" {
        crash_checkpoint(&path);
    }
    add_marker(&path, "launched", b"external effect call");
    if phase == "before-terminal" {
        crash_checkpoint(&path);
    }
    add_marker(&path, "terminal", b"external definitive result");
    if phase == "before-receipt" {
        // The callback runs while the receipt transaction is open.
        let _ = journal.confirm_effect(&effect, &receipt, result, PROOF, NOW, |_, _, _, _| {
            crash_checkpoint(&path);
        });
        unreachable!("the verifier must pause the child");
    }
    let id = journal
        .confirm_effect(&effect, &receipt, result, PROOF, NOW, |_, _, _, _| true)
        .unwrap();
    if phase == "after-receipt" {
        crash_checkpoint(&path);
    }
    let delivery = journal.claim_delivery(id).unwrap();
    if phase == "before-send" {
        crash_checkpoint(&path);
    }
    add_marker(&path, "delivered", &delivery.message_id());
    if phase == "before-ack" {
        crash_checkpoint(&path);
    }
    journal
        .reconcile_delivery(
            &delivery,
            DeliveryVerdict::Acknowledged,
            PROOF,
            |_, _, _| true,
        )
        .unwrap();
    assert_eq!(phase, "after-ack");
    crash_checkpoint(&path);
}

#[test]
fn hard_process_death_at_each_boundary_never_blindly_reapplies_effect_or_delivery() {
    for (index, phase) in [
        "before-intent",
        "before-claim",
        "before-launch",
        "before-terminal",
        "before-receipt",
        "after-receipt",
        "before-send",
        "before-ack",
        "after-ack",
    ]
    .into_iter()
    .enumerate()
    {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal.db");
        drop(create(&path));
        kill_at_boundary(directory.path(), phase);
        let mut journal = open(&path);
        let fixture = Fixture::new(1, "exactly-one-effect");
        let result = CommandResult::Succeeded;
        let receipt = fixture.receipt(2, result);
        let flag = |name| directory.path().join(name).exists();

        let expected_watermark = match phase {
            "before-intent" => 0,
            "before-claim" => 1,
            "before-launch" | "before-terminal" | "before-receipt" => 2,
            "after-receipt" => 3,
            "before-send" | "before-ack" => 4,
            "after-ack" => 5,
            _ => unreachable!(),
        };
        assert_eq!(journal.watermark().unwrap(), expected_watermark, "{phase}");
        if expected_watermark > 0 {
            assert!(Journal::open(&path, INSTANCE, GENERATION, expected_watermark + 1).is_err());
        }

        if index == 0 {
            assert!(matches!(journal.effect_status(1), Err(OpsError::Missing)));
            journal.admit(policy(), fixture.admission(), NOW).unwrap();
        }
        let id = if index < 5 {
            assert!(journal.next_pending_delivery().unwrap().is_none());
            if (2..=4).contains(&index) {
                assert_eq!(journal.effect_status(1).unwrap(), EffectStatus::Held);
                assert!(matches!(
                    journal.claim_effect(policy(), fixture.admission(), NOW),
                    Err(OpsError::Held)
                ));
            }
            let fence = if index < 2 {
                journal
                    .claim_effect(policy(), fixture.admission(), NOW)
                    .unwrap()
            } else if !flag("launched") {
                let held = journal.held_effect(1).unwrap();
                journal
                    .reconcile_effect(&held, PROOF, |fence, _| fence.attempt() == 1)
                    .unwrap();
                let retry = journal
                    .claim_effect(policy(), fixture.admission(), NOW)
                    .unwrap();
                assert_eq!(retry.attempt(), 2);
                retry
            } else {
                journal.held_effect(1).unwrap()
            };
            if !flag("launched") {
                add_marker(directory.path(), "launched", b"external effect call");
            }
            // A live adapter obtains definitive evidence from the effect
            // authority. The fixture provides that observation independently.
            if !flag("terminal") {
                add_marker(directory.path(), "terminal", b"external definitive result");
            }
            journal
                .confirm_effect(&fence, &receipt, result, PROOF, NOW, |_, _, _, _| true)
                .unwrap()
        } else {
            assert_eq!(journal.effect_status(1).unwrap(), EffectStatus::Terminal);
            assert!(matches!(
                journal.claim_effect(policy(), fixture.admission(), NOW),
                Err(OpsError::Terminal)
            ));
            journal
                .next_pending_delivery()
                .unwrap()
                .or(journal.next_held_delivery().unwrap())
                .unwrap_or_else(|| {
                    fs::read(directory.path().join("delivered"))
                        .unwrap()
                        .try_into()
                        .unwrap()
                })
        };

        if index < 8 {
            let delivery = if let Some(held) = journal.next_held_delivery().unwrap() {
                assert_eq!(held, id);
                assert!(matches!(journal.claim_delivery(id), Err(OpsError::Held)));
                let held = journal.held_delivery(id).unwrap();
                if flag("delivered") {
                    held
                } else {
                    journal
                        .reconcile_delivery(&held, DeliveryVerdict::Absent, PROOF, |_, _, _| true)
                        .unwrap();
                    journal.claim_delivery(id).unwrap()
                }
            } else {
                journal.claim_delivery(id).unwrap()
            };
            if !flag("delivered") {
                add_marker(directory.path(), "delivered", &delivery.message_id());
            }
            assert_eq!(fs::read(directory.path().join("delivered")).unwrap(), id);
            journal
                .reconcile_delivery(
                    &delivery,
                    DeliveryVerdict::Acknowledged,
                    PROOF,
                    |_, _, _| true,
                )
                .unwrap();
        }
        assert!(matches!(
            journal.claim_delivery(id),
            Err(OpsError::Terminal)
        ));
        assert!(journal.next_pending_delivery().unwrap().is_none());
        assert!(journal.next_held_delivery().unwrap().is_none());
        assert!(flag("launched") && flag("terminal") && flag("delivered"));
    }
}
