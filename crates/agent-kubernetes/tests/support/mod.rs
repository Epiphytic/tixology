use std::{
    collections::{BTreeMap, BTreeSet},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Instant,
};

use tixology_agent_kubernetes::*;
use tixology_agent_provider::*;
use tixology_identity::{
    managed_authority::{sign_grant, sign_request},
    public_key,
};

pub const NOW: u64 = 1_000;
pub const PROVIDER: &str = "fixture-kube";

pub fn key(index: u8) -> String {
    format!("{index:064x}")
}
pub fn actor(index: u8) -> String {
    public_key(&key(index)).unwrap()
}

pub fn definition() -> Definition {
    Definition {
        provider: PROVIDER.into(),
        project: "fixture-project".into(),
        operator: actor(1),
        cluster: "fixture-cluster".into(),
        namespace: "managed-workers".into(),
        worker_account: "worker".into(),
        controller_account: "pod-controller".into(),
        image: format!(
            "registry.example.test/team/worker@sha256:{}",
            "a".repeat(64)
        ),
        cpu_millis_per_unit: 250,
        memory_mib_per_unit: 128,
        storage_mib_per_unit: 64,
        max_units: 4,
        max_concurrency: 2,
        unit_cost: 1,
        max_cost: 8,
        max_active_seconds: 300,
        provision_until_ms: 10_000,
        capabilities: ["linux".into()].into(),
    }
}

pub fn policy(definition: &Definition) -> Policy {
    Policy {
        project: definition.project.clone(),
        operator: definition.operator.clone(),
        generation: 1,
        providers: [(definition.provider.clone(), definition.provider().unwrap())].into(),
        statics: Vec::new(),
    }
}

pub fn auth(
    policy: &Policy,
    shortage: &str,
    nonce: &str,
    action: Action,
    now: u64,
) -> Authorization {
    auth_for(policy, PROVIDER, shortage, nonce, action, now)
}

pub fn auth_for(
    policy: &Policy,
    provider: &str,
    shortage: &str,
    nonce: &str,
    action: Action,
    now: u64,
) -> Authorization {
    let intent = Intent {
        provider: provider.into(),
        shortage: shortage.into(),
        nonce: nonce.into(),
        issued_at: now,
        expires_at: now + 2_000,
        action,
    };
    let grant = sign_grant(
        &key(1),
        Grant {
            issuer: policy.operator.clone(),
            recipient: actor(2),
            scope: intent.scope(&policy.project, policy.generation),
            permissions: [Permission::Provision].into(),
            issued_at: 1,
            expires_at: 100_000,
            parent: None,
        },
    )
    .unwrap();
    let signed = sign_request(&key(2), intent.request(&grant).unwrap()).unwrap();
    Authorization {
        intent,
        grant,
        signed,
    }
}

pub fn demand(shortage: &str, key_index: u8) -> Demand {
    Demand {
        shortage: shortage.into(),
        capabilities: ["linux".into()].into(),
        units: 1,
        host_key: actor(key_index),
    }
}

pub fn fixture() -> (tempfile::TempDir, PathBuf) {
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(Path::new("/tmp").canonicalize().unwrap())
        .unwrap();
    let path = root.path().join("provider.sqlite");
    (root, path)
}

#[derive(Default)]
pub struct Cluster {
    pub pods: BTreeMap<String, Pod>,
    pub gone: BTreeMap<String, Worker>,
    pub creates: Vec<CreatePod>,
    pub deletes: Vec<DeletePod>,
    next_uid: u64,
    pub drop_create: bool,
    pub reject_create: bool,
    pub drop_delete: bool,
    pub hide_gone: bool,
}

impl KubernetesApi for Cluster {
    fn cluster(&self) -> &str {
        "fixture-cluster"
    }
    fn create(&mut self, req: &CreatePod, deadline: Instant) -> Option<Snapshot> {
        assert!(Instant::now() < deadline);
        self.creates.push(req.clone());
        if self.reject_create {
            return None;
        }
        self.next_uid += 1;
        let pod = Pod {
            worker: Worker {
                address: req.lookup.address.clone(),
                owner: req.lookup.owner.clone(),
                uid: format!("pod-uid-{}", self.next_uid),
                units: req.lookup.units,
            },
            create_operation: req.lookup.operation.clone(),
            resource_version: "1".into(),
            status: PodStatus::Pending,
            execution_stopped: false,
            manifest: req.manifest.clone(),
        };
        assert!(
            self.pods
                .insert(req.lookup.address.name.clone(), pod.clone())
                .is_none()
        );
        (!self.drop_create).then_some(Snapshot {
            lookup: req.lookup.clone(),
            evidence: Evidence::Pod(Box::new(pod)),
        })
    }
    fn lookup(&mut self, req: &Lookup, deadline: Instant) -> Option<Snapshot> {
        assert!(Instant::now() < deadline);
        let evidence = match self.pods.get(&req.address.name) {
            Some(pod) => Evidence::Pod(Box::new(pod.clone())),
            None if self.reject_create
                && self.creates.iter().any(|create| create.lookup == *req) =>
            {
                Evidence::NeverCreated
            }
            None if !self.hide_gone => match self.gone.get(&req.address.name) {
                Some(worker)
                    if req.uid.as_ref() == Some(&worker.uid) && worker.owner == req.owner =>
                {
                    Evidence::Gone {
                        uid: worker.uid.clone(),
                    }
                }
                _ => Evidence::Missing,
            },
            None => Evidence::Missing,
        };
        Some(Snapshot {
            lookup: req.clone(),
            evidence,
        })
    }
    fn delete(&mut self, req: &DeletePod, deadline: Instant) -> Option<Snapshot> {
        assert!(Instant::now() < deadline);
        self.deletes.push(req.clone());
        let pod = self.pods.get(&req.lookup.address.name)?;
        if pod.worker.uid != req.uid || pod.resource_version != req.resource_version {
            return None;
        }
        assert!(pod.execution_stopped);
        let pod = self.pods.remove(&req.lookup.address.name).unwrap();
        let uid = pod.worker.uid.clone();
        self.gone
            .insert(req.lookup.address.name.clone(), pod.worker);
        (!self.drop_delete).then_some(Snapshot {
            lookup: req.lookup.clone(),
            evidence: Evidence::Gone { uid },
        })
    }
}

#[derive(Default)]
pub struct Scopes {
    pub active: BTreeMap<String, ScopeEvidence>,
    revoked: BTreeMap<String, (String, Worker)>,
    known_keys: BTreeSet<String>,
    pub revokes: usize,
}

impl Scopes {
    pub fn install(&mut self, worker: &Worker, claim: Claim, expires_at: u64) -> bool {
        if !self.known_keys.insert(worker.owner.host_key.clone()) {
            return false;
        }
        let previous = self.active.insert(
            worker.uid.clone(),
            ScopeEvidence {
                worker: worker.clone(),
                state: ScopeState::Enabled {
                    grant: claim.grant.clone(),
                    expires_at,
                    claim: Some(claim),
                },
            },
        );
        assert!(previous.is_none());
        true
    }
}

impl ScopeApi for Scopes {
    fn inspect(&mut self, worker: &Worker, deadline: Instant) -> Option<ScopeEvidence> {
        assert!(Instant::now() < deadline);
        if let Some((_, exact)) = self.revoked.get(&worker.uid) {
            return Some(ScopeEvidence {
                worker: exact.clone(),
                state: ScopeState::Revoked,
            });
        }
        self.active.get(&worker.uid).cloned()
    }
    fn revoke(&mut self, request: &Revoke, deadline: Instant) -> Option<ScopeEvidence> {
        assert!(Instant::now() < deadline);
        let worker = &request.retirement.worker;
        if let Some((operation, exact)) = self.revoked.get(&worker.uid) {
            assert_eq!(operation, &request.operation);
            assert_eq!(exact, worker);
        } else {
            assert_eq!(&self.active.remove(&worker.uid)?.worker, worker);
            self.revoked.insert(
                worker.uid.clone(),
                (request.operation.clone(), worker.clone()),
            );
            self.revokes += 1;
        }
        self.inspect(worker, deadline)
    }
}
