use super::*;
use tixology_agent_kubernetes::*;

pub(super) fn definition() -> Definition {
    Definition {
        provider: "kube".into(),
        project: "conformance".into(),
        operator: public_key(&key(1)).unwrap(),
        cluster: "cluster".into(),
        namespace: "fixture".into(),
        worker_account: "worker".into(),
        controller_account: "controller".into(),
        image: format!("registry.test/fixture@sha256:{}", "a".repeat(64)),
        cpu_millis_per_unit: 100,
        memory_mib_per_unit: 128,
        storage_mib_per_unit: 128,
        max_units: 1,
        max_concurrency: 1,
        unit_cost: 1,
        max_cost: 1,
        max_active_seconds: 60,
        provision_until_ms: 2_000,
        capabilities: ["kube".into()].into(),
    }
}

#[derive(Default)]
pub(super) struct Transport {
    pub creates: u32,
    pending: Option<Lookup>,
}

impl KubernetesApi for Transport {
    fn cluster(&self) -> &str {
        "cluster"
    }
    fn create(&mut self, request: &CreatePod, _: Instant) -> Option<Snapshot> {
        self.creates += 1;
        self.pending = Some(request.lookup.clone());
        None
    }
    fn lookup(&mut self, request: &Lookup, _: Instant) -> Option<Snapshot> {
        assert_eq!(self.pending.as_ref(), Some(request));
        Some(Snapshot {
            lookup: request.clone(),
            evidence: Evidence::NeverCreated,
        })
    }
    fn delete(&mut self, _: &DeletePod, _: Instant) -> Option<Snapshot> {
        panic!("no pod created")
    }
}

pub(super) struct Scopes;
impl ScopeApi for Scopes {
    fn inspect(&mut self, _: &Worker, _: Instant) -> Option<ScopeEvidence> {
        panic!("no worker enrolled")
    }
    fn revoke(&mut self, _: &Revoke, _: Instant) -> Option<ScopeEvidence> {
        panic!("no worker enrolled")
    }
}
