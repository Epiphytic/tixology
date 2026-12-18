use tixology_agent_rollout::{Rollout, Scope};

#[test]
fn a_new_rollout_has_no_launch_attempts_or_verified_baseline() {
    use std::{fs, os::unix::fs::PermissionsExt as _};
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let scope = Scope {
        host: "host-a".into(),
        session: "session-a".into(),
    };
    let rollout = Rollout::create(&root.path().join("rollout"), &scope).unwrap();
    assert!(rollout.status().unwrap().attempts.is_empty());
    assert!(rollout.status().unwrap().preferred.is_none());
}

use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt, path::PathBuf};
use tixology_agent_rollout::*;

struct Fixture {
    _root: tempfile::TempDir,
    db: PathBuf,
    scope: Scope,
}
impl Fixture {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        Self {
            db: root.path().join("rollout"),
            _root: root,
            scope: Scope {
                host: "host-a".into(),
                session: "session-a".into(),
            },
        }
    }
    fn create(&self) -> Rollout {
        Rollout::create(&self.db, &self.scope).unwrap()
    }
}

struct Trusted {
    version: u8,
    reject_startup: bool,
    stale_environment: bool,
    lose_reservation: bool,
    reject_verification: bool,
    response: Option<Selection>,
    calls: Vec<u64>,
}
impl Trusted {
    fn new() -> Self {
        Self {
            version: 1,
            reject_startup: false,
            stale_environment: false,
            lose_reservation: false,
            reject_verification: false,
            response: None,
            calls: Vec::new(),
        }
    }
    fn selection(&self, id: u64) -> Selection {
        Selection {
            native: NativePin {
                engine: Engine::Codex,
                version: format!("1.{}", self.version),
                artifact_digest: [self.version; 32],
                model: "gpt-6.2".into(),
                plugins: BTreeMap::from([("agent-turn@tix".into(), [self.version; 32])]),
                trust: Trust::InstalledStable,
            },
            reservation: Reservation::Codex {
                receipt: CodexReservation {
                    commit: format!("{:040x}", self.version),
                    manifest_sha256: format!("{:064x}", self.version),
                    reference: format!("{id:032x}"),
                },
            },
        }
    }
}
impl Resolver for Trusted {
    fn reserve(&mut self, _: &Scope, attempt: u64, _: &SelectionRequest) -> Result<Selection> {
        self.calls.push(attempt);
        if self.lose_reservation {
            return Err(Error::Trust);
        }
        Ok(self
            .response
            .clone()
            .unwrap_or_else(|| self.selection(attempt)))
    }
    fn verify(&mut self, _: &Scope, _: &Selection) -> Result<()> {
        if self.reject_verification {
            Err(Error::Trust)
        } else {
            Ok(())
        }
    }
    fn environment(&mut self, _: &Scope, _: &Selection, now_ms: u64) -> Result<Environment> {
        Ok(Environment {
            references: BTreeMap::from([("runtime-token-ref".into(), u64::from(self.version))]),
            issued_at_ms: now_ms - 1,
            expires_at_ms: if self.stale_environment {
                now_ms
            } else {
                now_ms + 100
            },
        })
    }
    fn verify_startup(&mut self, _: &LaunchPlan, _: &StartupReceipt) -> Result<()> {
        if self.reject_startup {
            Err(Error::Trust)
        } else {
            Ok(())
        }
    }
}

#[derive(Default)]
struct Evidence {
    exit: bool,
    handoffs: bool,
    release: bool,
    absent: bool,
}
impl Settlement for Evidence {
    fn verify_exit(&mut self, _: &Attempt) -> Result<()> {
        self.exit.then_some(()).ok_or(Error::State)
    }
    fn verify_handoffs_settled(&mut self, _: &Attempt) -> Result<()> {
        self.handoffs.then_some(()).ok_or(Error::State)
    }
    fn verify_reservation_absent(&mut self, _: &Attempt) -> Result<()> {
        self.absent.then_some(()).ok_or(Error::Trust)
    }
    fn verify_released(&mut self, _: &Attempt) -> Result<()> {
        self.release.then_some(()).ok_or(Error::State)
    }
}

fn startup(plan: &LaunchPlan, at: u64) -> StartupReceipt {
    StartupReceipt {
        attempt: plan.attempt,
        scope: plan.scope.clone(),
        native_session: format!("native-{}", plan.attempt),
        started_at_ms: at,
        observed: plan.selection.native.clone(),
        environment_digest: plan.environment.digest().unwrap(),
    }
}
fn default_selection() -> SelectionRequest {
    SelectionRequest::Default {
        engine: Engine::Codex,
    }
}
fn safe() -> Gate {
    Gate {
        safe_boundary: true,
        ..Gate::default()
    }
}

#[test]
fn closure_of_old_process_and_handoffs_are_both_required_to_release() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    let first = rollout
        .stage(default_selection(), Policy::Idle, &mut trusted)
        .unwrap();
    assert_eq!(
        rollout.begin(first, safe(), &mut trusted, 1000),
        Err(Error::Gate)
    );
    let plan = rollout
        .begin(
            first,
            Gate {
                idle: true,
                ..safe()
            },
            &mut trusted,
            1000,
        )
        .unwrap();
    rollout
        .accept(startup(&plan, 1001), &mut trusted, 1002)
        .unwrap();
    let preferred = rollout.status().unwrap().preferred;
    trusted.version = 2;
    let second = rollout
        .stage(default_selection(), Policy::AfterAssignment, &mut trusted)
        .unwrap();
    assert_eq!(
        rollout.begin(second, safe(), &mut trusted, 2000),
        Err(Error::State)
    );
    let mut evidence = Evidence::default();
    assert_eq!(rollout.mark_exited(first, &mut evidence), Err(Error::State));
    assert_eq!(
        rollout.mark_handoffs_settled(first, &mut evidence),
        Err(Error::State)
    );
    assert_eq!(
        rollout.ack_released(first, &mut evidence),
        Err(Error::State)
    );
    evidence.exit = true;
    rollout.mark_exited(first, &mut evidence).unwrap();
    assert!(rollout.release_candidates().unwrap().is_empty());
    assert_eq!(
        rollout.begin(second, safe(), &mut trusted, 2000),
        Err(Error::Gate)
    );
    let plan = rollout
        .begin(
            second,
            Gate {
                assignment_complete: true,
                ..safe()
            },
            &mut trusted,
            2000,
        )
        .unwrap();
    let mut wrong = startup(&plan, 2001);
    wrong.observed.artifact_digest = [200; 32];
    assert_eq!(
        rollout.accept(wrong, &mut trusted, 2005),
        Err(Error::Receipt)
    );
    assert_eq!(rollout.status().unwrap().preferred, preferred);
    assert_eq!(rollout.status().unwrap().attempts[1].phase, Phase::Held);
    evidence.handoffs = true;
    rollout.mark_handoffs_settled(first, &mut evidence).unwrap();
    assert_eq!(rollout.release_candidates().unwrap()[0].id, first);
    assert_eq!(
        rollout.ack_released(first, &mut evidence),
        Err(Error::State)
    );
    evidence.release = true;
    rollout.ack_released(first, &mut evidence).unwrap();
    assert!(rollout.release_candidates().unwrap().is_empty());
}

#[test]
fn ambiguous_registry_and_launch_reopen_never_repeat_dispatch() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    trusted.lose_reservation = true;
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::Trust)
    );
    assert_eq!(
        rollout.status().unwrap().attempts[0].phase,
        Phase::Reserving
    );
    let id = rollout.status().unwrap().attempts[0].id;
    drop(rollout);
    let mut rollout = Rollout::open(&fixture.db, &fixture.scope).unwrap();
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::State)
    );
    trusted.lose_reservation = false;
    rollout.resume_reservation(id, &mut trusted).unwrap();
    assert_eq!(trusted.calls, [id, id]);
    trusted.stale_environment = true;
    assert_eq!(
        rollout.begin(id, safe(), &mut trusted, 1000),
        Err(Error::Trust)
    );
    assert_eq!(rollout.status().unwrap().attempts[0].phase, Phase::Staged);
    trusted.stale_environment = false;
    let plan = rollout.begin(id, safe(), &mut trusted, 1000).unwrap();
    drop(rollout);
    let mut rollout = Rollout::open(&fixture.db, &fixture.scope).unwrap();
    assert_eq!(
        rollout.begin(id, safe(), &mut trusted, 1001),
        Err(Error::State)
    );
    assert_eq!(rollout.status().unwrap().attempts[0].phase, Phase::Starting);
    let receipt = startup(&plan, 1001);
    rollout.accept(receipt.clone(), &mut trusted, 1002).unwrap();
    rollout.accept(receipt, &mut trusted, 1003).unwrap();
    assert_eq!(rollout.status().unwrap().attempts[0].phase, Phase::Verified);
}

#[test]
fn exact_registry_pin_and_canary_are_persisted() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    let selection = trusted.selection(1);
    let Reservation::Codex { receipt } = selection.reservation.clone() else {
        panic!()
    };
    let pinned = SelectionRequest::Exact {
        engine: Engine::Codex,
        target: selection.target_digest().unwrap(),
        codex: Some(CodexPin {
            commit: receipt.commit,
            manifest_sha256: receipt.manifest_sha256,
        }),
    };
    let first = rollout
        .stage(
            pinned.clone(),
            Policy::Canary {
                basis_points: 10_000,
            },
            &mut trusted,
        )
        .unwrap();
    let cohort = rollout.status().unwrap().attempts[0].cohort.unwrap();
    drop(rollout);
    let mut rollout = Rollout::open(&fixture.db, &fixture.scope).unwrap();
    assert_eq!(rollout.status().unwrap().attempts[0].cohort, Some(cohort));
    rollout.cancel_staged(first).unwrap();
    let second = rollout
        .stage(
            pinned,
            Policy::Canary {
                basis_points: cohort.max(1),
            },
            &mut trusted,
        )
        .unwrap();
    assert_eq!(rollout.status().unwrap().attempts[1].cohort, Some(cohort));
    if cohort > 0 {
        assert_eq!(
            rollout.begin(second, safe(), &mut trusted, 1000),
            Err(Error::Gate)
        );
    }
    assert_eq!(rollout.release_candidates().unwrap()[0].id, first);
    assert!(matches!(
        Rollout::open(&fixture.db, &fixture.scope),
        Err(Error::Busy)
    ));
    drop(rollout);
    let wrong = Scope {
        host: "wrong-host".into(),
        ..fixture.scope.clone()
    };
    assert!(matches!(
        Rollout::open(&fixture.db, &wrong),
        Err(Error::Invalid)
    ));
}

#[test]
fn supervisor_death_after_start_fence_awaits_native_settlement() {
    const CHILD_DB: &str = "TIX_TEST_ROLLOUT_DB";
    let fixture = Fixture::new();
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let mut rollout = Rollout::open(&PathBuf::from(path), &fixture.scope).unwrap();
        rollout.begin(1, safe(), &mut Trusted::new(), 1000).unwrap();
        std::process::exit(42);
    }
    let mut rollout = fixture.create();
    let id = rollout
        .stage(default_selection(), Policy::Immediate, &mut Trusted::new())
        .unwrap();
    assert_eq!(id, 1);
    drop(rollout);
    let exit = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "supervisor_death_after_start_fence_awaits_native_settlement",
        ])
        .env(CHILD_DB, &fixture.db)
        .output()
        .unwrap();
    assert_eq!(exit.status.code(), Some(42));
    let mut rollout = Rollout::open(&fixture.db, &fixture.scope).unwrap();
    assert_eq!(rollout.status().unwrap().attempts[0].phase, Phase::Starting);
    assert_eq!(
        rollout.begin(id, safe(), &mut Trusted::new(), 1001),
        Err(Error::State)
    );
    assert!(rollout.release_candidates().unwrap().is_empty());
    let mut evidence = Evidence {
        exit: true,
        handoffs: true,
        release: true,
        ..Evidence::default()
    };
    rollout.mark_exited(id, &mut evidence).unwrap();
    assert_eq!(rollout.status().unwrap().attempts[0].phase, Phase::Held);
    rollout.mark_handoffs_settled(id, &mut evidence).unwrap();
    rollout.ack_released(id, &mut evidence).unwrap();
    rollout.ack_released(id, &mut Evidence::default()).unwrap();
}

#[test]
fn outstanding_retentions_are_bounded_without_implicit_release() {
    let fixture = Fixture::new();
    let mut rollout = fixture.create();
    let mut trusted = Trusted::new();
    let start = std::time::Instant::now();
    for _ in 0..MAX_ATTEMPTS {
        let id = rollout
            .stage(default_selection(), Policy::Immediate, &mut trusted)
            .unwrap();
        rollout.cancel_staged(id).unwrap();
    }
    assert_eq!(
        rollout.stage(default_selection(), Policy::Immediate, &mut trusted),
        Err(Error::Limit)
    );
    let releasable = rollout.release_candidates().unwrap();
    assert_eq!(releasable.len(), MAX_ATTEMPTS);
    let mut evidence = Evidence {
        release: true,
        ..Evidence::default()
    };
    rollout
        .ack_released(releasable[0].id, &mut evidence)
        .unwrap();
    let next = rollout
        .stage(default_selection(), Policy::Immediate, &mut trusted)
        .unwrap();
    assert_eq!(next, MAX_ATTEMPTS as u64 + 1);
    eprintln!(
        "Fill/reclaim {MAX_ATTEMPTS} durable retentions in {:?}; database {} bytes",
        start.elapsed(),
        fs::metadata(&fixture.db).unwrap().len()
    );
}

mod reservations;
