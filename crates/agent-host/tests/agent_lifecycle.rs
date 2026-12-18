use tixology_agent_host::*;
use tixology_identity::public_key;

const NOW: u64 = 10_000;

fn key(number: u8) -> String {
    format!("{number:064x}")
}

fn policy() -> LedgerPolicy {
    LedgerPolicy {
        operator: public_key(&key(1)).unwrap(),
        enrollment: sign_enrollment(
            &key(1),
            Enrollment {
                project: "project".into(),
                host: HostSpec {
                    id: "host".into(),
                    dedicated_account: "fixture-worker".into(),
                    public_key: public_key(&key(2)).unwrap(),
                    os: Os::Linux,
                    arch: Arch::Aarch64,
                    maximum: Budget {
                        slots: 2,
                        cpu_millis: 1000,
                        memory_mib: 1024,
                    },
                    sandboxes: [Sandbox::Container].into(),
                    runtimes: [(Runtime::Sol, "1.2.3".into())].into(),
                    capabilities: [Capability::Test].into(),
                    operations: [Operation::Admit].into(),
                },
            },
        )
        .unwrap(),
        cadence_ms: 1_000,
        ttl_ms: 5_000,
        max_recovery_attempts: 2,
    }
}

fn assignment() -> AgentAssignment {
    AgentAssignment {
        task: "task-a".into(),
        runtime: Runtime::Sol,
        lease: LeaseEvidence {
            id: "lease-a".into(),
            generation: 42,
            expires_at: NOW + 20_000,
        },
    }
}

fn control(epoch: u64, generation: u64, sequence: u64, action: ControlAction) -> AgentControl {
    AgentControl {
        project: "project".into(),
        host: "host".into(),
        agent: "agent".into(),
        epoch,
        generation,
        sequence,
        issued_at: NOW,
        expires_at: NOW + 5_000,
        action,
    }
}

fn announce(epoch: u64, generation: u64, sequence: u64, progress: u64) -> AgentReport {
    AgentReport {
        project: "project".into(),
        host: "host".into(),
        agent: "agent".into(),
        epoch,
        generation,
        sequence,
        progress,
        state: ObservedState::Working,
        runtime_versions: [(Runtime::Sol, "1.2.3".into())].into(),
        acked_revision: 1,
        issued_at: NOW,
        expires_at: NOW + 5_000,
    }
}

fn registered() -> AgentLedger {
    let mut ledger = AgentLedger::new(policy(), NOW).unwrap();
    apply(
        &mut ledger,
        control(
            1,
            1,
            1,
            ControlAction::Register {
                desired_revision: 1,
                assignment: Some(assignment()),
            },
        ),
    )
    .unwrap();
    ledger
}

fn apply(ledger: &mut AgentLedger, value: AgentControl) -> tixology_agent_host::Result<()> {
    ledger.apply_control(&sign_agent_control(&key(1), value).unwrap(), NOW)
}

#[test]
fn liveness_and_progress_do_not_change_authoritative_assignment() {
    let mut ledger = registered();
    let first = sign_agent_report(&key(2), announce(1, 1, 1, 7)).unwrap();
    let before = ledger.checkpoint().unwrap();
    ledger.apply_report(&first, NOW).unwrap();
    assert_eq!(ledger.checkpoint().unwrap(), before);
    assert_eq!(
        ledger.status(NOW).unwrap().agents[0].liveness,
        Liveness::Fresh
    );
    assert_eq!(
        ledger.status(NOW + 1_000).unwrap().agents[0].liveness,
        Liveness::Late
    );
    let status = ledger.status(NOW + 5_000).unwrap();
    assert_eq!(status.agents[0].liveness, Liveness::Uncertain);
    assert_eq!(status.agents[0].assignment, Some(assignment()));
    assert!(status.agents[0].lease_live);
    assert_eq!(status.agents[0].generation, 1);
    assert_eq!(status.agents[0].desired_revision, 1);
    assert_eq!(ledger.apply_report(&first, NOW), Err(Error::Sequence));
    let stationary = sign_agent_report(&key(2), announce(1, 1, 2, 7)).unwrap();
    assert!(ledger.apply_report(&stationary, NOW).is_ok());
    let backwards = sign_agent_report(&key(2), announce(1, 1, 3, 6)).unwrap();
    assert_eq!(ledger.apply_report(&backwards, NOW), Err(Error::Stale));
}

#[test]
fn only_operator_controls_generation_and_invalid_report_cannot_modify_state() {
    let mut ledger = registered();
    let hold = control(1, 1, 2, ControlAction::Hold);
    assert_eq!(
        ledger.apply_control(&sign_agent_control(&key(2), hold.clone()).unwrap(), NOW),
        Err(Error::Signature)
    );
    let mut wrong_runtime = announce(1, 1, 1, 0);
    wrong_runtime
        .runtime_versions
        .insert(Runtime::Sol, "other".into());
    assert_eq!(
        ledger.apply_report(&sign_agent_report(&key(2), wrong_runtime).unwrap(), NOW),
        Err(Error::Unsupported)
    );
    assert_eq!(
        ledger.apply_report(
            &sign_agent_report(&key(2), announce(1, 2, 1, 0)).unwrap(),
            NOW
        ),
        Err(Error::Generation)
    );
    assert_eq!(
        ledger.apply_report(
            &sign_agent_report(&key(1), announce(1, 1, 1, 0)).unwrap(),
            NOW
        ),
        Err(Error::Signature)
    );
    let mut over_ack = announce(1, 1, 1, 0);
    over_ack.acked_revision = 2;
    assert_eq!(
        ledger.apply_report(&sign_agent_report(&key(2), over_ack).unwrap(), NOW),
        Err(Error::Conflict)
    );
    apply(&mut ledger, hold.clone()).unwrap();
    assert_eq!(apply(&mut ledger, hold), Err(Error::Sequence));
    assert_eq!(
        ledger.status(NOW).unwrap().agents[0].desired,
        DesiredState::Held
    );
}

#[test]
fn restart_fences_epoch_and_preserves_recovery_budget_and_current_assignment() {
    let mut ledger = registered();
    let recover = |epoch, generation, sequence| {
        control(
            epoch,
            generation,
            sequence,
            ControlAction::Recover {
                desired_revision: 1,
                assignment: Some(assignment()),
            },
        )
    };
    apply(&mut ledger, recover(1, 2, 2)).unwrap();
    let old_report = sign_agent_report(&key(2), announce(1, 2, 1, 0)).unwrap();
    ledger.apply_report(&old_report, NOW).unwrap();
    let checkpoint = ledger.checkpoint().unwrap();
    let mut restarted = AgentLedger::recover(policy(), &checkpoint, NOW).unwrap();
    assert_eq!(restarted.epoch(), 2);
    let status = restarted.status(NOW).unwrap();
    assert_eq!(status.control_sequence, 2);
    assert_eq!(status.agents[0].liveness, Liveness::Uncertain);
    assert_eq!(status.agents[0].observed, None);
    assert_eq!(status.agents[0].recovery_attempts, 1);
    assert_eq!(
        restarted.apply_report(&old_report, NOW),
        Err(Error::Generation)
    );
    assert_eq!(
        apply(&mut restarted, recover(1, 3, 3)),
        Err(Error::Generation)
    );
    apply(&mut restarted, recover(2, 3, 3)).unwrap();
    let mut restarted =
        AgentLedger::recover(policy(), &restarted.checkpoint().unwrap(), NOW).unwrap();
    apply(&mut restarted, recover(3, 4, 4)).unwrap();
    let status = restarted.status(NOW).unwrap();
    assert_eq!(status.agents[0].desired, DesiredState::Held);
    assert_eq!(status.agents[0].generation, 3);
    assert_eq!(status.agents[0].assignment, Some(assignment()));
    assert_eq!(status.agents[0].recovery_attempts, 2);
    assert_eq!(status.control_sequence, 4);
}
