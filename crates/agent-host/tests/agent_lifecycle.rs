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

#[test]
fn ledger_capacity_matches_the_daemon_and_preserves_every_agent_on_restart() {
    use std::time::Instant;

    let mut ledger = AgentLedger::new(policy(), NOW).unwrap();
    let start = Instant::now();
    for sequence in 1..=501 {
        let mut assignment = assignment();
        assignment.task = format!("task-{sequence:059}");
        assignment.lease.id = format!("lease-{sequence:058}");
        assignment.lease.generation = u64::MAX;
        assignment.lease.expires_at = u64::MAX;
        let mut value = control(
            1,
            1,
            sequence,
            ControlAction::Register {
                desired_revision: u64::MAX,
                assignment: Some(assignment),
            },
        );
        value.agent = format!("agent-{sequence:058}");
        if sequence == 501 {
            assert_eq!(apply(&mut ledger, value), Err(Error::Limit));
        } else {
            apply(&mut ledger, value).unwrap();
        }
    }
    let enrollment = start.elapsed();
    let snapshot = ledger.checkpoint().unwrap();
    let start = Instant::now();
    let mut ledger = AgentLedger::recover(policy(), &snapshot, NOW).unwrap();
    let recovery = start.elapsed();
    assert_eq!(ledger.status(NOW).unwrap().agents.len(), 500);
    assert_eq!(ledger.status(NOW).unwrap().control_sequence, 500);
    let start = Instant::now();
    for sequence in 1..=500 {
        let mut report = announce(2, 1, 1, 0);
        report.agent = format!("agent-{sequence:058}");
        ledger
            .apply_report(&sign_agent_report(&key(2), report).unwrap(), NOW)
            .unwrap();
    }
    eprintln!(
        "500 maximum-ID agents: signed registration {enrollment:?}, {}-byte checkpoint recovery {recovery:?}, 500 signed reports {:?}",
        snapshot.len(),
        start.elapsed()
    );
}

#[test]
fn stale_lease_evidence_cannot_be_reissued_in_a_new_agent_generation() {
    let mut ledger = registered();
    let mut stale = assignment();
    stale.lease.generation -= 1;
    let stale = control(
        1,
        2,
        2,
        ControlAction::Release {
            desired_revision: 2,
            assignment: Some(stale),
        },
    );
    assert_eq!(apply(&mut ledger, stale), Err(Error::Generation));
    assert_eq!(ledger.status(NOW).unwrap().agents[0].generation, 1);

    let release = control(
        1,
        1,
        2,
        ControlAction::Release {
            desired_revision: 2,
            assignment: Some(assignment()),
        },
    );
    apply(&mut ledger, release).unwrap();
    assert_eq!(ledger.status(NOW).unwrap().agents[0].desired_revision, 2);
    assert_eq!(ledger.status(NOW).unwrap().agents[0].generation, 1);
    assert_eq!(
        ledger.status(NOW).unwrap().agents[0].assignment,
        Some(assignment())
    );
}

#[test]
fn ledger_rejects_wrong_policy_corrupt_checkpoint_and_invalid_report_windows() {
    let mut ledger = registered();
    let checkpoint = ledger.checkpoint().unwrap();
    let mut changed = policy();
    changed.cadence_ms += 1;
    assert!(matches!(
        AgentLedger::recover(changed, &checkpoint, NOW),
        Err(Error::Scope)
    ));
    assert!(matches!(
        AgentLedger::recover(policy(), &checkpoint, NOW - 1),
        Err(Error::Clock)
    ));
    let mut broken: serde_json::Value = serde_json::from_slice(&checkpoint).unwrap();
    broken["agents"]["agent"]["recovery_attempts"] = 3.into();
    assert!(matches!(
        AgentLedger::recover(policy(), &serde_json::to_vec(&broken).unwrap(), NOW),
        Err(Error::InvalidCheckpoint)
    ));

    let normal = announce(1, 1, 1, 0);
    let signed = sign_agent_report(&key(2), normal.clone()).unwrap();
    assert_eq!(
        ledger.apply_report(&signed, NOW + 5_000),
        Err(Error::Expired)
    );
    let mut overlong = normal;
    overlong.expires_at += 1;
    assert_eq!(
        ledger.apply_report(&sign_agent_report(&key(2), overlong).unwrap(), NOW),
        Err(Error::Clock)
    );
    ledger.apply_report(&signed, NOW).unwrap();
    assert!(ledger.status(NOW - 1).is_err());
}

#[test]
fn retired_id_churn_does_not_consume_active_slots_and_fences_survive_restart() {
    let mut ledger = AgentLedger::new(policy(), NOW).unwrap();
    let mut sequence = 1;
    let retired_limit = MAX_RETIRED_AGENTS;
    let mut evidence = assignment();
    evidence.task = "t".repeat(64);
    evidence.lease.id = "l".repeat(64);
    evidence.lease.generation = u64::MAX;
    evidence.lease.expires_at = u64::MAX;
    for index in 0..retired_limit {
        let id = format!("retired-{index:056}");
        for action in [
            ControlAction::Register {
                desired_revision: u64::MAX,
                assignment: Some(evidence.clone()),
            },
            ControlAction::Retire,
        ] {
            let mut value = control(1, 1, sequence, action);
            value.agent.clone_from(&id);
            apply(&mut ledger, value).unwrap();
            sequence += 1;
        }
    }
    for index in 0..MAX_LEDGER_AGENTS {
        let mut value = control(
            1,
            1,
            sequence,
            ControlAction::Register {
                desired_revision: u64::MAX,
                assignment: Some(evidence.clone()),
            },
        );
        value.agent = format!("active-{index:057}");
        apply(&mut ledger, value).unwrap();
        sequence += 1;
    }
    let snapshot = ledger.checkpoint().unwrap();
    assert!(snapshot.len() <= MAX_LEDGER_BYTES);
    eprintln!(
        "full active and retired ledger checkpoint: {} bytes",
        snapshot.len()
    );
    let mut recovered = AgentLedger::recover(policy(), &snapshot, NOW).unwrap();
    let old_id = format!("retired-{:056}", 0);
    let mut stale = control(1, 1, sequence, ControlAction::Hold);
    stale.agent.clone_from(&old_id);
    assert_eq!(apply(&mut recovered, stale), Err(Error::Generation));
    let mut reuse = control(
        2,
        1,
        sequence,
        ControlAction::Register {
            desired_revision: 2,
            assignment: None,
        },
    );
    reuse.agent = old_id.clone();
    assert_eq!(apply(&mut recovered, reuse), Err(Error::Conflict));
    let mut overflow = control(2, 1, sequence, ControlAction::Retire);
    overflow.agent = format!("active-{:057}", 0);
    let before = recovered.checkpoint().unwrap();
    assert_eq!(apply(&mut recovered, overflow), Err(Error::Limit));
    assert_eq!(recovered.checkpoint().unwrap(), before);
    let status = recovered.status(NOW).unwrap();
    assert_eq!(status.control_sequence, sequence - 1);
    assert_eq!(status.agents.len(), MAX_LEDGER_AGENTS + retired_limit);
    let retired = status
        .agents
        .iter()
        .find(|agent| agent.agent == old_id)
        .unwrap();
    assert_eq!(retired.desired, DesiredState::Retired);
    assert_eq!(retired.assignment, Some(evidence));
    assert!(retired.observed.is_none());
}

#[test]
fn older_snapshots_with_inline_retired_records_keep_their_evidence() {
    let mut ledger = registered();
    apply(&mut ledger, control(1, 1, 2, ControlAction::Retire)).unwrap();
    let encoded = ledger.checkpoint().unwrap();
    let mut old: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    if let Some(retired) = old.as_object_mut().unwrap().remove("retired") {
        let mut entry = retired["agent"].clone();
        entry["desired"] = serde_json::json!("retired");
        entry["generation_started_at"] = serde_json::json!(NOW);
        old["agents"]["agent"] = entry;
    }
    let recovered =
        AgentLedger::recover(policy(), &serde_json::to_vec(&old).unwrap(), NOW).unwrap();
    let status = recovered.status(NOW).unwrap();
    assert_eq!(status.agents[0].desired, DesiredState::Retired);
    assert_eq!(status.agents[0].assignment, Some(assignment()));
    let checkpoint: serde_json::Value =
        serde_json::from_slice(&recovered.checkpoint().unwrap()).unwrap();
    assert!(checkpoint["agents"].as_object().unwrap().is_empty());
    assert_eq!(
        checkpoint["retired"]["agent"]["assignment"]["lease"]["id"],
        assignment().lease.id
    );
}
