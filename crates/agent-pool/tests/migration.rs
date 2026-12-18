#[allow(dead_code)]
mod common;
#[path = "migration/support.rs"]
mod support;

use std::{
    fs::{self, File, OpenOptions},
    os::{fd::AsRawFd, unix::fs::OpenOptionsExt},
    path::Path,
    process::Command,
};

use common::{NOW, accepted, signed_proof};
use support::*;
use tixology_agent_host::placement::{ClaimOutcome, ClaimRequest, LiveView};
use tixology_agent_pool::{
    Broker, Error, IdentityMode, Pool, ProofKind, Ticket,
    migration::{Owner, OwnershipAnchor, OwnershipAuthority, Slot},
};

#[test]
fn migration_pool_refuses_direct_pickup_and_shadow_has_no_effect() {
    let (_serial, fixture) = fixture();
    let (root, _, slot, mut ownership, mut pool) = setup(&fixture);
    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, TASK, IdentityMode::Pooled, NOW);
    assert!(matches!(
        fixture.pickup_with(&mut pool, &ticket, TASK, 1, &mut NoBroker),
        Err(Error::Held)
    ));
    let snapshot = fs::read(root.join("pool/state.json")).unwrap();
    assert_eq!(slot.owner(&mut ownership).unwrap(), Owner::Guardian);
    assert_eq!(fs::read(root.join("pool/state.json")).unwrap(), snapshot);
    assert!(!root.join("slot-4/managed-owner.json").exists());
    assert!(matches!(
        fixture.place(&ticket, TASK, 1, |placement, view| slot.pickup(
            &mut ownership,
            &mut pool,
            &ticket,
            placement,
            view,
            &mut NoBroker
        )),
        Err(Error::Held)
    ));
}

#[test]
fn ambiguous_ownership_commit_uses_the_exact_retained_transfer_after_reopen() {
    let (_serial, fixture) = fixture();
    let (root, pin, slot, mut ownership, pool) = setup(&fixture);
    let transfer = signed(&pin, &pool, OwnershipAnchor::genesis(), Owner::Rust, NOW);
    ownership.fail_after = true;
    assert!(matches!(
        slot.transfer(
            &mut ownership,
            &pool,
            &transfer,
            || Ok(INVENTORY.into()),
            NOW
        ),
        Err(Error::Storage)
    ));
    assert!(root.join("slot-4/managed-owner.json").is_file());
    let expected = OwnershipAuthority::anchor(&mut ownership, &pin).unwrap();
    drop(pool);
    let pool = Pool::open(
        &root.join("pool"),
        fixture.policy.clone(),
        Files::new(root.join("pool-anchor")),
        NOW + 1,
    )
    .unwrap();
    let slot = Slot::open(&root, pin).unwrap();
    assert_eq!(
        slot.reconcile(&mut ownership, &pool, NOW + 1).unwrap(),
        expected
    );
    assert_eq!(slot.owner(&mut ownership).unwrap(), Owner::Rust);
    assert!(
        slot.transfer(
            &mut ownership,
            &pool,
            &transfer,
            || Ok(INVENTORY.into()),
            NOW + 1
        )
        .is_err()
    );
}

fn assert_locked(path: &Path) {
    let lock = File::open(path).unwrap();
    // SAFETY: File owns the descriptor. This tests the same flock used by
    // a competing launcher without touching any installed guardian.
    assert_ne!(
        unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    assert_eq!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn failed_cas_keeps_both_schedulers_fenced_until_the_exact_transfer_is_retried() {
    let (_serial, fixture) = fixture();
    let (root, pin, slot, mut ownership, pool) = setup(&fixture);
    let original = signed(&pin, &pool, OwnershipAnchor::genesis(), Owner::Rust, NOW);
    let mut tampered = original.clone();
    tampered.value.pin.generation += 1;
    assert!(
        slot.transfer(
            &mut ownership,
            &pool,
            &tampered,
            || panic!("unauthorized inventory read"),
            NOW
        )
        .is_err()
    );
    let mut tampered = original.clone();
    tampered.value.inventory_digest = "b".repeat(64);
    assert!(matches!(
        slot.transfer(
            &mut ownership,
            &pool,
            &tampered,
            || panic!("unauthorized inventory read"),
            NOW
        ),
        Err(Error::Signature)
    ));
    assert!(matches!(
        slot.transfer(&mut ownership, &pool, &original, || Ok("c".repeat(64)), NOW),
        Err(Error::Integrity)
    ));
    assert!(!root.join(BARRIER).exists());
    ownership.fail_before = true;
    assert!(matches!(
        slot.transfer(
            &mut ownership,
            &pool,
            &original,
            || {
                assert_locked(&root.join("guardian.lock"));
                assert_locked(&root.join(LAUNCH_LOCK));
                Ok(INVENTORY.into())
            },
            NOW
        ),
        Err(Error::Storage)
    ));
    assert!(root.join(BARRIER).exists());
    assert!(matches!(slot.owner(&mut ownership), Err(Error::Held)));
    python_guard(&root, false);
    assert!(matches!(
        slot.reconcile(&mut ownership, &pool, NOW + 1),
        Err(Error::Held)
    ));
    ownership.fail_before = false;
    let different = signed(
        &pin,
        &pool,
        OwnershipAnchor::genesis(),
        Owner::Rust,
        NOW + 1,
    );
    assert!(matches!(
        slot.transfer(
            &mut ownership,
            &pool,
            &different,
            || panic!("unsettled competing transfer"),
            NOW + 1
        ),
        Err(Error::Integrity)
    ));
    slot.transfer(
        &mut ownership,
        &pool,
        &original,
        || Ok(INVENTORY.into()),
        NOW + 1,
    )
    .unwrap();
    assert_eq!(slot.owner(&mut ownership).unwrap(), Owner::Rust);
}

fn python_guard(root: &Path, allowed: bool) {
    let Some(path) = std::env::var_os("TIX_MS06_PYTHON_GUARD") else {
        return;
    };
    let output = Command::new("python3")
        .args([
            "-I",
            "-B",
            "-c",
            r#"
import importlib.util, pathlib, sys
spec = importlib.util.spec_from_file_location('scheduler_guard', sys.argv[1])
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)
slot = pathlib.Path(sys.argv[2])
expected = sys.argv[3] == 'true'
assert guard.guardian_owns(slot) == expected
try:
    with guard.lock_guardian_launch(slot):
        assert expected
except PermissionError:
    assert not expected
"#,
        ])
        .arg(path)
        .arg(root.join("slot-4"))
        .arg(allowed.to_string())
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

struct CrashBroker<'a>(&'a Path);

impl Broker for CrashBroker<'_> {
    fn live(&mut self, _: &str) -> LiveView {
        LiveView {
            now_ms: NOW + 1,
            connected: true,
            quarantined: false,
        }
    }

    fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome {
        assert_locked(&self.0.join(LAUNCH_LOCK));
        let snapshot: serde_json::Value = read(&self.0.join("pool/state.json"));
        let lease = &snapshot["state"]["slots"][0]["custody"];
        assert_eq!(lease["phase"], "pending");
        assert_eq!(
            lease["binding"]["exact"]["operation_id"],
            request.exact.operation_id
        );
        let mut log = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.0.join("claim"))
            .unwrap();
        serde_json::to_writer(&mut log, &request.exact.operation_id).unwrap();
        log.sync_all().unwrap();
        File::open(self.0).unwrap().sync_all().unwrap();
        std::process::exit(44)
    }
}

#[test]
fn canary_claim_crash_retains_custody_then_rolls_back_after_verified_settlement() {
    let (_serial, fixture) = fixture();
    if let Some(path) = std::env::var_os(CHILD) {
        let root = Path::new(&path);
        assert!(
            root.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with(".slot-canary-"))
        );
        // SAFETY: getppid has no arguments or memory preconditions.
        assert_eq!(
            read::<u32>(&root.join("parent")),
            unsafe { libc::getppid() } as u32
        );
        let mut pool = Pool::open(
            &root.join("pool"),
            fixture.policy.clone(),
            Files::new(root.join("pool-anchor")),
            NOW + 1,
        )
        .unwrap();
        let slot = Slot::open(root, pin(&fixture)).unwrap();
        let ticket: Ticket = read(&root.join("ticket"));
        let mut ownership = Files::new(root.join(OWNER_ANCHOR));
        fixture
            .place(&ticket, TASK, 1, |placement, view| {
                slot.pickup(
                    &mut ownership,
                    &mut pool,
                    &ticket,
                    placement,
                    view,
                    &mut CrashBroker(root),
                )
            })
            .unwrap();
        panic!("canary did not reach the crash boundary");
    }

    let (root, pin, slot, mut ownership, mut pool) = setup(&fixture);
    write(&root.join("parent"), &std::process::id());
    python_guard(&root, true);
    assert_eq!(slot.owner(&mut ownership).unwrap(), Owner::Guardian);
    assert!(!root.join("claim").exists());
    let takeover = signed(&pin, &pool, OwnershipAnchor::genesis(), Owner::Rust, NOW);
    let rust = slot
        .transfer(
            &mut ownership,
            &pool,
            &takeover,
            || Ok(INVENTORY.into()),
            NOW,
        )
        .unwrap();
    python_guard(&root, false);

    pool.scale(1, NOW).unwrap();
    let ticket = fixture.ticket(&mut pool, TASK, IdentityMode::Pooled, NOW);
    write(&root.join("ticket"), &ticket);
    let barrier: serde_json::Value = read(&root.join(BARRIER));
    fs::remove_file(root.join(BARRIER)).unwrap();
    assert!(slot.owner(&mut ownership).is_err());
    python_guard(&root, false);
    write(&root.join(BARRIER), &barrier);
    drop(pool);
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "canary_claim_crash_retains_custody_then_rolls_back_after_verified_settlement",
        ])
        .env_clear()
        .env(CHILD, &root)
        .env("TMPDIR", &root)
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(44),
        "{}\n{}",
        String::from_utf8_lossy(&child.stdout),
        String::from_utf8_lossy(&child.stderr)
    );
    let operation: String = read(&root.join("claim"));
    assert_eq!(operation, ticket.operation_id());

    let now = NOW + 2;
    let mut pool = Pool::open(
        &root.join("pool"),
        fixture.policy.clone(),
        Files::new(root.join("pool-anchor")),
        now,
    )
    .unwrap();
    let slot = Slot::open(&root, pin.clone()).unwrap();
    assert_eq!(pool.status(now).unwrap().held, 1);
    let premature = signed(&pin, &pool, rust.clone(), Owner::Guardian, now);
    assert!(matches!(
        slot.transfer(
            &mut ownership,
            &pool,
            &premature,
            || Ok(INVENTORY.into()),
            now
        ),
        Err(Error::Held)
    ));
    let unresolved = pool.custody(&operation).unwrap().clone();
    let request = pool.held_request(&unresolved).unwrap();
    assert_eq!(request.exact.operation_id, operation);
    let binding = pool
        .reconcile_claim(&unresolved, accepted(&request, NOW + 1), now)
        .unwrap();
    let proofs = [
        ProofKind::Revoked,
        ProofKind::NeverStartedAndSettled,
        ProofKind::Cleaned,
    ]
    .map(|kind| signed_proof(&binding, kind, now));
    let mut wrong = [
        ProofKind::Revoked,
        ProofKind::NeverStartedAndSettled,
        ProofKind::Cleaned,
    ]
    .map(|kind| signed_proof(&binding, kind, now));
    wrong.swap(0, 1);
    assert!(pool.finish(&binding, &wrong, now).is_err());
    assert!(pool.custody(&operation).is_some());
    pool.finish(&binding, &proofs, now).unwrap();
    pool.scale(0, now).unwrap();
    assert!(pool.custody(&operation).is_none());
    let rollback = signed(&pin, &pool, rust, Owner::Guardian, now);
    ownership.fail_after = true;
    assert!(matches!(
        slot.transfer(
            &mut ownership,
            &pool,
            &rollback,
            || Ok(INVENTORY.into()),
            now
        ),
        Err(Error::Storage)
    ));
    assert!(root.join(BARRIER).exists());
    python_guard(&root, false);
    let settled = slot.reconcile(&mut ownership, &pool, now).unwrap();
    assert_eq!(settled, rollback.anchor().unwrap());
    assert!(!root.join(BARRIER).exists());
    assert_eq!(
        read::<OwnershipAnchor>(&root.join("slot-4/guardian-owner.json")),
        settled
    );
    python_guard(&root, true);
    assert_eq!(slot.owner(&mut ownership).unwrap(), Owner::Guardian);
    assert!(matches!(
        fixture.place(&ticket, TASK, 1, |placement, view| slot.pickup(
            &mut ownership,
            &mut pool,
            &ticket,
            placement,
            view,
            &mut NoBroker
        )),
        Err(Error::Held)
    ));
}
