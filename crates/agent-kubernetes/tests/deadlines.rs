#[allow(dead_code)]
mod support;

use std::time::{Duration, Instant};

use tixology_agent_kubernetes::*;
use tixology_agent_provider::{
    Action, Adapter, Effect, EffectRequest, Enrollment, Error, Ledger, Phase, Presence,
};
use tixology_identity::managed_authority::sign_request;

use support::*;

#[derive(Default)]
struct TimedCluster {
    cluster: Cluster,
    deadlines: Vec<Instant>,
    late_create: bool,
    late_lookup: bool,
}

fn wait_until(deadline: Instant) {
    while let Some(remaining) = deadline.checked_duration_since(Instant::now()) {
        std::thread::sleep(remaining);
    }
}

impl KubernetesApi for TimedCluster {
    fn cluster(&self) -> &str {
        self.cluster.cluster()
    }

    fn create(&mut self, request: &CreatePod, deadline: Instant) -> Option<Snapshot> {
        self.deadlines.push(deadline);
        let reply = self.cluster.create(request, deadline);
        if self.late_create {
            wait_until(deadline);
        }
        reply
    }

    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Snapshot> {
        self.deadlines.push(deadline);
        let reply = self.cluster.lookup(request, deadline);
        if self.late_lookup {
            wait_until(deadline);
        }
        reply
    }

    fn delete(&mut self, request: &DeletePod, deadline: Instant) -> Option<Snapshot> {
        self.cluster.delete(request, deadline)
    }
}

#[test]
fn transport_deadlines_use_the_smaller_of_five_seconds_and_the_call_budget() {
    let (_dir, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let reserved = ledger
        .reserve(
            &auth(
                &policy,
                "deadline",
                "reserve",
                Action::Reserve(demand("deadline", 4)),
                NOW,
            ),
            NOW,
        )
        .unwrap();
    let pin = definition.digest().unwrap();
    let mut adapter =
        Kubernetes::new(definition, pin, TimedCluster::default(), Scopes::default()).unwrap();
    let mut request = EffectRequest {
        fence: reserved.fence,
        resource: None,
        operation: "a".repeat(64),
        now_ms: NOW,
        timeout: Duration::from_secs(30),
        effect: Effect::Create { units: 1 },
        inspection: None,
    };

    let create_started = Instant::now();
    let created = adapter.apply(&request).unwrap();
    let create_ended = Instant::now();
    assert!(matches!(created.presence, Presence::Present(_)));

    let capped_lookup_started = Instant::now();
    assert_eq!(
        adapter.observe(&request).unwrap().presence,
        created.presence
    );
    let capped_lookup_ended = Instant::now();
    request.timeout = Duration::from_millis(400);
    let lookup_started = Instant::now();
    assert_eq!(
        adapter.observe(&request).unwrap().presence,
        created.presence
    );
    let lookup_ended = Instant::now();

    let (cluster, _) = adapter.into_transports();
    let [create_deadline, capped_lookup_deadline, lookup_deadline] = cluster.deadlines[..] else {
        panic!("expected one create and two lookups");
    };
    let cap = Duration::from_secs(5);
    assert!((create_started + cap..=create_ended + cap).contains(&create_deadline));
    assert!(
        (capped_lookup_started + cap..=capped_lookup_ended + cap).contains(&capped_lookup_deadline)
    );
    assert!(
        (lookup_started + request.timeout..=lookup_ended + request.timeout)
            .contains(&lookup_deadline)
    );
}

#[test]
fn an_applied_create_with_a_late_reply_requires_observation() {
    let (_dir, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let pin = definition.digest().unwrap();
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let work = "late-created";
    ledger
        .reserve(
            &auth(
                &policy,
                work,
                "reserve",
                Action::Reserve(demand(work, 4)),
                NOW,
            ),
            NOW,
        )
        .unwrap();
    let cluster = TimedCluster {
        late_create: true,
        ..TimedCluster::default()
    };
    let mut adapter = Kubernetes::new(definition, pin, cluster, Scopes::default()).unwrap();
    let authorize = auth(&policy, work, "create", Action::Create, NOW);
    assert!(matches!(
        ledger.provision(&authorize, authorize.intent.expires_at - 20, &mut adapter),
        Err(Error::Unknown)
    ));
    assert_eq!(
        ledger.allocation(work).unwrap().unwrap().phase,
        Phase::Creating
    );
    let now = authorize.intent.expires_at;
    let reconciled = ledger
        .reconcile(
            &auth(&policy, work, "seen", Action::Reconcile, now),
            now,
            &mut adapter,
        )
        .unwrap();
    assert_eq!(reconciled.phase, Phase::Created);
    let (cluster, _) = adapter.into_transports();
    assert_eq!(cluster.cluster.creates.len(), 1);
    assert_eq!(cluster.cluster.pods.len(), 1);
    assert_eq!(cluster.deadlines.len(), 2);
}

#[test]
fn expired_enrollment_skips_transport_and_a_late_ready_reply_is_discarded() {
    let (_dir, path) = fixture();
    let definition = definition();
    let policy = policy(&definition);
    let mut ledger = Ledger::create(&path, &policy).unwrap();
    let pin = definition.digest().unwrap();
    let mut adapter = Kubernetes::new(
        definition.clone(),
        pin,
        TimedCluster::default(),
        Scopes::default(),
    )
    .unwrap();
    let work = "late-ready";
    ledger
        .reserve(
            &auth(
                &policy,
                work,
                "reserve",
                Action::Reserve(demand(work, 4)),
                NOW,
            ),
            NOW,
        )
        .unwrap();
    let created = ledger
        .provision(
            &auth(&policy, work, "create", Action::Create, NOW),
            NOW,
            &mut adapter,
        )
        .unwrap();
    let worker = adapter.worker(&created).unwrap();
    let enrollment = Enrollment {
        fence: worker.owner.clone(),
        resource_id: worker.uid.clone(),
        capabilities: created.demand.capabilities.clone(),
        expires_at: NOW + 8_000,
    };
    let signed = sign_request(&key(4), enrollment.request().unwrap()).unwrap();
    let authorize = auth(&policy, work, "enroll", Action::Enroll, NOW);
    let expired = authorize.intent.expires_at;
    let (mut cluster, mut scopes) = adapter.into_transports();
    cluster.deadlines.clear();
    cluster
        .cluster
        .pods
        .get_mut(&worker.address.name)
        .unwrap()
        .status = PodStatus::Ready;
    assert!(scopes.install(
        &worker,
        Claim {
            task: work.into(),
            operation: "claim".into(),
            grant: "grant".into(),
            generation: "b".repeat(64),
            expires_at: NOW + 7_000,
        },
        enrollment.expires_at
    ));
    let mut adapter = Kubernetes::new(definition.clone(), pin, cluster, scopes).unwrap();
    assert!(matches!(
        adapter.enroll(&mut ledger, &authorize, &enrollment, &signed, expired),
        Err(Error::Authority)
    ));
    let (mut cluster, scopes) = adapter.into_transports();
    assert!(cluster.deadlines.is_empty());
    cluster.late_lookup = true;
    let mut adapter = Kubernetes::new(definition.clone(), pin, cluster, scopes).unwrap();
    assert!(matches!(
        adapter.enroll(&mut ledger, &authorize, &enrollment, &signed, expired - 20),
        Err(Error::Unknown)
    ));
    assert_eq!(ledger.allocation(work).unwrap(), Some(created));
    let (mut cluster, scopes) = adapter.into_transports();
    assert_eq!(cluster.deadlines.len(), 1);
    assert!(Instant::now() >= cluster.deadlines[0]);

    cluster.late_lookup = false;
    let mut adapter = Kubernetes::new(definition, pin, cluster, scopes).unwrap();
    assert_eq!(
        adapter
            .enroll(&mut ledger, &authorize, &enrollment, &signed, expired - 20)
            .unwrap()
            .phase,
        Phase::Enrolled
    );
}
