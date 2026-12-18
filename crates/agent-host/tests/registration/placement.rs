use sha2::{Digest, Sha256};
use std::sync::{
    Arc, Barrier,
    atomic::{AtomicBool, Ordering},
};
use tixology::execution_capabilities::eligibility::{Field, Matching, Mode, Policy, ValueType};
use tixology_agent_host::placement::*;

use super::*;

const TASK: &str = "plan-1111111111111111111111111111111111111111111111111111111111111111";

struct Broker {
    live: LiveView,
    lost_after_dispatch: bool,
    uncertain: bool,
    corrupt_receipt: bool,
    replay: bool,
    pending: Option<serde_json::Value>,
    server_receipt: Option<serde_json::Value>,
    dedicated: bool,
    reduced_capacity: bool,
    ineligible: bool,
    fail_persistence: bool,
    phases: Vec<&'static str>,
    shared: Arc<AtomicBool>,
    race: Option<Arc<Barrier>>,
}

impl ClaimAdapter for Broker {
    fn live(&mut self, _: &str) -> LiveView {
        self.live
    }

    fn persist(&mut self, _: &Checkpoint, entry: JournalEntry<'_>) -> bool {
        match &entry {
            JournalEntry::Pending(reservation) => {
                self.pending = Some(serde_json::to_value(reservation).unwrap())
            }
            JournalEntry::Accepted(..) | JournalEntry::Released(..) => self.pending = None,
        }
        self.phases.push(match entry {
            JournalEntry::Pending(_) => "pending",
            JournalEntry::Accepted(_, _) => "accepted",
            JournalEntry::Released(_) => "released",
        });
        !self.fail_persistence
    }

    fn is_pending(&mut self, reservation: &Reservation) -> bool {
        self.pending.as_ref() == Some(&serde_json::to_value(reservation).unwrap())
    }

    fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome {
        assert!(self.phases == ["pending"] || (self.replay && self.phases == ["pending", "claim"]));
        self.phases.push("claim");
        assert_eq!(request.route(), format!("/tasks/{TASK}/claim"));
        assert_eq!(
            serde_json::to_value(request).unwrap()["exact"]["previous_generation"],
            serde_json::Value::Null
        );
        if let Some(race) = &self.race {
            race.wait();
        }
        self.live.connected = !self.lost_after_dispatch;
        if self.replay
            && let Some(receipt) = &self.server_receipt
        {
            return ClaimOutcome::Accepted(serde_json::from_value(receipt.clone()).unwrap());
        }
        if self.shared.swap(true, Ordering::AcqRel) {
            return ClaimOutcome::Rejected;
        }
        let token = "d".repeat(64);
        let receipt = ClaimReceipt {
            task: ClaimedTask {
                id: request.task.clone(),
                path: request.exact.path.clone(),
            },
            generation: "a".repeat(64),
            claim_id: format!("{:x}", Sha256::digest(token.as_bytes())),
            token,
            claim_grant_id: if self.corrupt_receipt {
                "foreign".into()
            } else {
                request.exact.grant.clone()
            },
            expires_at: 6,
        };
        if self.uncertain {
            self.server_receipt = Some(serde_json::to_value(receipt).unwrap());
            ClaimOutcome::Uncertain
        } else {
            ClaimOutcome::Accepted(receipt)
        }
    }
}

fn execute(id: &str, broker: &mut Broker) -> (bool, Option<Refusal>, Budget) {
    let mut registry = Registry::new("fleet", &public_key(&secret(1)).unwrap()).unwrap();
    let mut target = None;
    for (seed, name, account) in [(2, "host-a", "user-a"), (3, "host-b", "user-b")] {
        let record = enrollment(seed, name, account, Os::Linux, Arch::X86_64);
        registry
            .enroll(&sign_enrollment(&secret(1), record.clone()).unwrap())
            .unwrap();
        let mut report = capacity(&record, 1, 1, 1000);
        if broker.reduced_capacity {
            report.total.slots = 3;
        }
        registry
            .update_capacity(&sign_capacity(&secret(seed), report).unwrap(), 1000)
            .unwrap();
        if name == id {
            target = Some(record);
        }
    }
    let target = target.unwrap();
    let allowed: std::collections::BTreeSet<_> = if broker.dedicated {
        [id.to_owned()].into()
    } else {
        ["host-a".to_string(), "host-b".to_string()].into()
    };
    let policy = Policy::new(
        1,
        [(
            "project.host".into(),
            Field {
                value_type: ValueType::Label,
                matching: Matching::Any,
                mode: Mode::Mandatory,
                allowed_values: Some(vec!["host-a".into(), "host-b".into()]),
            },
        )]
        .into(),
    )
    .unwrap();
    let requirements =
        serde_json::from_value(serde_json::json!({"project.host": allowed})).unwrap();
    let capabilities = serde_json::from_value(serde_json::json!({"project.host": id})).unwrap();
    let request = ExactClaim {
        operation_id: "b".repeat(64),
        path: "/task/task/".into(),
        signer: public_key(&secret(4)).unwrap(),
        grant: "grant".into(),
        version: 1,
        previous_generation: None,
    };
    let view = ReadyView {
        project: "fleet",
        task: TASK,
        host: id,
        worker: &target.host.public_key,
        session: &request.signer,
        host_generation: 1,
        branch: "/task/",
        expires_ms: 5000,
        policy_revision: 1,
        eligible: !broker.ineligible,
        capabilities: &capabilities,
        exact: &request,
    };
    let requirement = Requirement {
        budget: Budget {
            slots: 1,
            cpu_millis: 200,
            memory_mib: 128,
        },
        os: Os::Linux,
        arch: Arch::X86_64,
        sandbox: Sandbox::Namespaces,
        runtime: Runtime::Codex,
        capabilities: [Capability::Build].into(),
    };
    let placement = Placement {
        project: "fleet",
        task: TASK,
        requirement: &requirement,
        requirements: &requirements,
        eligibility: &policy,
        allowed_hosts: &allowed,
        affinity: if broker.dedicated {
            Affinity::Dedicated(id)
        } else {
            Affinity::Any
        },
        lease_seconds: 5,
    };
    let mut result = placement.acquire(&mut registry, &view, broker);
    if broker.replay {
        assert!(matches!(result, Err(Refusal::Uncertain)));
        assert_eq!(registry.available(id, 1000).unwrap().slots, 3);
        let pending = serde_json::from_value(broker.pending.clone().unwrap()).unwrap();
        broker.uncertain = false;
        result = placement.replay_pending(&mut registry, &view, pending, broker);
    }
    (
        result.is_ok(),
        result.err(),
        registry.available(id, 1000).unwrap(),
    )
}

fn broker() -> Broker {
    Broker {
        live: LiveView {
            now_ms: 1000,
            connected: true,
            quarantined: false,
        },
        lost_after_dispatch: false,
        corrupt_receipt: false,
        replay: false,
        pending: None,
        server_receipt: None,
        dedicated: false,
        reduced_capacity: false,
        ineligible: false,
        fail_persistence: false,
        uncertain: false,
        phases: Vec::new(),
        shared: Arc::new(AtomicBool::new(false)),
        race: None,
    }
}

#[test]
fn placement_races_independent_hosts_with_one_authoritative_winner() {
    let mut first = broker();
    let mut second = broker();
    second.shared = first.shared.clone();
    let race = Arc::new(Barrier::new(2));
    first.race = Some(race.clone());
    second.race = Some(race);
    let first = std::thread::spawn(move || execute("host-a", &mut first));
    let second = std::thread::spawn(move || execute("host-b", &mut second));
    let mut results = [first.join().unwrap(), second.join().unwrap()];
    results.sort_by_key(|result| result.0);
    assert_eq!(results[0].1, Some(Refusal::BrokerRejected));
    assert_eq!(results[0].2.slots, 4);
    assert!(results[1].0);
    assert_eq!(results[1].2.slots, 3);
}

#[test]
fn placement_retains_reservation_after_uncertain_or_unsafe_claim() {
    for (lost, corrupt, uncertain, expected) in [
        (true, false, false, Refusal::Disconnected),
        (false, true, false, Refusal::Uncertain),
        (false, false, true, Refusal::Uncertain),
    ] {
        let mut adapter = broker();
        adapter.lost_after_dispatch = lost;
        adapter.corrupt_receipt = corrupt;
        adapter.uncertain = uncertain;
        let (wakes, failure, capacity) = execute("host-a", &mut adapter);
        assert!(!wakes);
        assert_eq!(failure, Some(expected));
        assert_eq!(capacity.slots, 3);
        assert!(adapter.phases.contains(&"claim"));
        assert!(!adapter.phases.contains(&"released"));
    }
}

#[test]
fn placement_refuses_disconnected_or_quarantined_before_reserving() {
    for (connected, quarantined, expected) in [
        (false, false, Refusal::Disconnected),
        (true, true, Refusal::Quarantined),
    ] {
        let mut adapter = broker();
        adapter.live.connected = connected;
        adapter.live.quarantined = quarantined;
        let (wakes, failure, capacity) = execute("host-a", &mut adapter);
        assert!(!wakes);
        assert_eq!(failure, Some(expected));
        assert_eq!(capacity.slots, 4);
        assert!(adapter.phases.is_empty());
    }
}

#[test]
fn placement_requires_fresh_eligible_capacity_and_durable_pending_before_dispatch() {
    let mut stale = broker();
    stale.live.now_ms = 1060;
    let (_, failure, budget) = execute("host-a", &mut stale);
    assert_eq!(failure, Some(Refusal::Registry(Error::Stale)));
    assert_eq!(budget.slots, 4);
    assert!(stale.phases.is_empty());

    let mut ineligible = broker();
    ineligible.ineligible = true;
    let (_, failure, budget) = execute("host-a", &mut ineligible);
    assert_eq!(failure, Some(Refusal::Ineligible));
    assert_eq!(budget.slots, 4);
    assert!(ineligible.phases.is_empty());

    let mut storage_failure = broker();
    storage_failure.fail_persistence = true;
    let (_, failure, budget) = execute("host-a", &mut storage_failure);
    assert_eq!(failure, Some(Refusal::Persistence));
    assert_eq!(budget.slots, 3);
    assert_eq!(storage_failure.phases, ["pending"]);
}

#[test]
fn placement_replays_uncertain_request_without_second_admission() {
    let mut adapter = broker();
    adapter.uncertain = true;
    adapter.replay = true;
    let (wakes, failure, budget) = execute("host-a", &mut adapter);
    assert!(wakes, "{failure:?}");
    assert_eq!(budget.slots, 3);
    assert_eq!(adapter.phases, ["pending", "claim", "claim", "accepted"]);
}

#[test]
fn dedicated_placement_requires_and_consumes_enrolled_maximum() {
    let mut insufficient = broker();
    insufficient.dedicated = true;
    insufficient.reduced_capacity = true;
    let (_, failure, budget) = execute("host-a", &mut insufficient);
    assert_eq!(failure, Some(Refusal::Registry(Error::Capacity)));
    assert_eq!(budget.slots, 3);
    assert!(insufficient.phases.is_empty());

    let mut full = broker();
    full.dedicated = true;
    let (wakes, failure, budget) = execute("host-a", &mut full);
    assert!(wakes, "{failure:?}");
    assert_eq!(budget.slots, 0);
}
