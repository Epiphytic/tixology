use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::PermissionsExt,
    sync::{Arc, Mutex},
};
use tixology::execution_capabilities::{
    ExecutionRequirements, WorkerCapabilities,
    eligibility::{Field, Matching, Mode, Policy as Eligibility, ValueType},
};
use tixology_agent_host::{
    Arch, Budget, Capacity, Checkpoint, Enrollment, HostSpec, Operation, Os, Registry, Requirement,
    Runtime, Sandbox, Signed,
    placement::{
        Affinity, ClaimOutcome, ClaimReceipt, ClaimRequest, ClaimedTask, ExactClaim, LiveView,
        Placement, ReadyView,
    },
    sign_capacity, sign_checkpoint, sign_enrollment,
};
use tixology_agent_pool::*;
use tixology_identity::{managed_authority::sign_request, public_key};

pub const NOW: u64 = 1_000_000;
const HOST: &str = "fixture-host";

pub fn key(n: u8) -> String {
    format!("{n:064x}")
}
pub fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

#[derive(Clone, Copy)]
pub enum AnchorFailure {
    Before,
    After,
    DelayedPrevious,
}

#[derive(Clone, Default)]
pub struct Authority {
    anchor: Arc<Mutex<Option<Anchor>>>,
    failure: Arc<Mutex<Option<AnchorFailure>>>,
    pending: Arc<Mutex<Option<Anchor>>>,
}
impl DurableAuthority for Authority {
    fn anchor(&mut self) -> Result<Option<Anchor>> {
        Ok(self.anchor.lock().unwrap().clone())
    }
    fn sign_checkpoint(&mut self, checkpoint: Checkpoint) -> Result<Signed<Checkpoint>> {
        sign_checkpoint(&key(1), checkpoint).map_err(|_| Error::Signature)
    }
    fn advance_anchor(&mut self, previous: Option<&Anchor>, next: &Anchor) -> Result<()> {
        let mut anchor = self.anchor.lock().unwrap();
        if anchor.as_ref() != previous {
            return Err(Error::Integrity);
        }
        let failure = self.failure.lock().unwrap().take();
        match failure {
            Some(AnchorFailure::Before) => {
                *self.pending.lock().unwrap() = Some(next.clone());
                Err(Error::Storage)
            }
            Some(AnchorFailure::DelayedPrevious) => {
                let delayed = self.pending.lock().unwrap().take().unwrap();
                assert_eq!(delayed.sequence, next.sequence);
                assert_ne!(delayed.snapshot_digest, next.snapshot_digest);
                *anchor = Some(delayed);
                Err(Error::Storage)
            }
            Some(AnchorFailure::After) => {
                *anchor = Some(next.clone());
                Err(Error::Storage)
            }
            None => {
                *anchor = Some(next.clone());
                Ok(())
            }
        }
    }
}

pub struct Fixture {
    pub root: tempfile::TempDir,
    pub policy: Policy,
    authority: Authority,
    eligibility: Eligibility,
    requirements: ExecutionRequirements,
    capabilities: WorkerCapabilities,
    required: Requirement,
}
impl Fixture {
    pub fn new() -> Self {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let policy = Policy {
            project: "fixture".into(),
            operator: actor(1),
            host: HOST.into(),
            min_slots: 0,
            max_slots: 8,
            cooldown_ms: 100,
            rate_window_ms: 5_000,
            max_starts: 10,
            models: BTreeMap::from([
                (
                    "model".into(),
                    ModelBudget {
                        runtime: Runtime::Codex,
                        max_active: 8,
                        max_starts: 8,
                    },
                ),
                (
                    "other".into(),
                    ModelBudget {
                        runtime: Runtime::Codex,
                        max_active: 2,
                        max_starts: 2,
                    },
                ),
            ]),
        };
        let eligible = serde_json::json!({"project.host":HOST});
        let requirements = serde_json::from_value(eligible.clone()).unwrap();
        let capabilities = serde_json::from_value(eligible).unwrap();
        let eligibility = Eligibility::new(
            1,
            BTreeMap::from([(
                "project.host".into(),
                Field {
                    value_type: ValueType::Label,
                    matching: Matching::Any,
                    mode: Mode::Mandatory,
                    allowed_values: Some(vec![HOST.into()]),
                },
            )]),
        )
        .unwrap();
        let required = Requirement {
            budget: Budget {
                slots: 1,
                cpu_millis: 100,
                memory_mib: 256,
            },
            os: Os::Linux,
            arch: Arch::X86_64,
            sandbox: Sandbox::Namespaces,
            runtime: Runtime::Codex,
            capabilities: Default::default(),
        };
        Self {
            root,
            policy,
            authority: Authority::default(),
            eligibility,
            requirements,
            capabilities,
            required,
        }
    }

    pub fn registry(&self) -> Registry {
        let mut registry = Registry::new(&self.policy.project, &self.policy.operator).unwrap();
        let budget = Budget {
            slots: 8,
            cpu_millis: 800,
            memory_mib: 2048,
        };
        registry
            .enroll(
                &sign_enrollment(
                    &key(1),
                    Enrollment {
                        project: self.policy.project.clone(),
                        host: HostSpec {
                            id: HOST.into(),
                            dedicated_account: "fixture-account".into(),
                            public_key: actor(2),
                            os: Os::Linux,
                            arch: Arch::X86_64,
                            maximum: budget,
                            sandboxes: [Sandbox::Namespaces].into(),
                            runtimes: [(Runtime::Codex, "1".into())].into(),
                            capabilities: Default::default(),
                            operations: [Operation::Admit].into(),
                        },
                    },
                )
                .unwrap(),
            )
            .unwrap();
        registry
            .update_capacity(
                &sign_capacity(
                    &key(2),
                    Capacity {
                        project: self.policy.project.clone(),
                        host: HOST.into(),
                        generation: 1,
                        sequence: 1,
                        issued_at: NOW,
                        expires_at: NOW + 60_000,
                        total: budget,
                    },
                )
                .unwrap(),
                NOW,
            )
            .unwrap();
        registry
    }

    pub fn create(&self) -> Pool<Authority> {
        Pool::create(
            &self.root.path().canonicalize().unwrap(),
            self.policy.clone(),
            self.registry(),
            self.authority.clone(),
            NOW,
        )
        .unwrap()
    }

    pub fn ticket(
        &self,
        pool: &mut Pool<impl DurableAuthority>,
        task: &str,
        identity: IdentityMode,
        now: u64,
    ) -> Ticket {
        pool.enqueue(
            Candidate {
                task: task.into(),
                model: "model".into(),
                identity,
                expires_ms: NOW + 30_000,
            },
            now,
        )
        .unwrap()
    }

    pub fn pickup(
        &self,
        pool: &mut Pool<Authority>,
        ticket: &Ticket,
        task: &str,
        ordinal: u8,
        now: u64,
        uncertain: bool,
    ) -> Result<Pickup> {
        self.pickup_with(
            pool,
            ticket,
            task,
            ordinal,
            &mut FixtureBroker { now, uncertain },
        )
    }

    pub fn pickup_with(
        &self,
        pool: &mut Pool<impl DurableAuthority>,
        ticket: &Ticket,
        task: &str,
        ordinal: u8,
        broker: &mut impl Broker,
    ) -> Result<Pickup> {
        self.place(ticket, task, ordinal, |placement, view| {
            pool.pickup(ticket, placement, view, broker)
        })
    }

    pub fn place<T>(
        &self,
        ticket: &Ticket,
        task: &str,
        ordinal: u8,
        apply: impl FnOnce(&Placement<'_>, &ReadyView<'_>) -> Result<T>,
    ) -> Result<T> {
        let host = [HOST.to_owned()].into();
        let worker = actor(2);
        let signer = actor(ordinal + 3);
        let exact = ExactClaim {
            operation_id: ticket.operation_id().into(),
            path: format!("/task/{task}/"),
            signer: signer.clone(),
            grant: format!("grant-{ordinal}"),
            version: 1,
            previous_generation: None,
        };
        let view = ReadyView {
            project: &self.policy.project,
            task,
            host: HOST,
            worker: &worker,
            session: &signer,
            host_generation: 1,
            branch: "/task/",
            expires_ms: NOW + 30_000,
            policy_revision: 1,
            eligible: true,
            capabilities: &self.capabilities,
            exact: &exact,
        };
        let placement = Placement {
            project: &self.policy.project,
            task,
            requirement: &self.required,
            requirements: &self.requirements,
            eligibility: &self.eligibility,
            allowed_hosts: &host,
            affinity: Affinity::Required(HOST),
            lease_seconds: 20,
        };
        apply(&placement, &view)
    }

    pub fn fail_anchor(&self, failure: impl Into<Option<AnchorFailure>>) {
        *self.authority.failure.lock().unwrap() = failure.into();
    }

    pub fn open(&self, now: u64) -> Result<Pool<Authority>> {
        Pool::open(
            &self.root.path().canonicalize().unwrap(),
            self.policy.clone(),
            self.authority.clone(),
            now,
        )
    }
}

pub struct FixtureBroker {
    pub now: u64,
    pub uncertain: bool,
}
impl Broker for FixtureBroker {
    fn live(&mut self, _: &str) -> LiveView {
        LiveView {
            now_ms: self.now,
            connected: true,
            quarantined: false,
        }
    }
    fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome {
        if self.uncertain {
            return ClaimOutcome::Uncertain;
        }
        ClaimOutcome::Accepted(accepted(request, self.now))
    }
}

pub fn accepted(request: &ClaimRequest, now: u64) -> ClaimReceipt {
    let token = format!(
        "{:x}",
        Sha256::digest(request.exact.operation_id.as_bytes())
    );
    ClaimReceipt {
        task: ClaimedTask {
            id: request.task.clone(),
            path: request.exact.path.clone(),
        },
        generation: format!("{:x}", Sha256::digest(request.exact.grant.as_bytes())),
        claim_id: format!("{:x}", Sha256::digest(token.as_bytes())),
        token,
        claim_grant_id: request.exact.grant.clone(),
        expires_at: now / 1000 + 15,
    }
}

pub fn proofs(binding: &Binding, now: u64) -> [SignedProof; 3] {
    (if binding.claim.is_some() {
        [ProofKind::Completed, ProofKind::Revoked, ProofKind::Cleaned]
    } else {
        [
            ProofKind::Revoked,
            ProofKind::ClaimAbsent,
            ProofKind::Cleaned,
        ]
    })
    .map(|kind| signed_proof(binding, kind, now))
}

pub fn signed_proof(binding: &Binding, kind: ProofKind, at_ms: u64) -> SignedProof {
    let value = Proof {
        binding: binding.clone(),
        kind,
        at_ms,
    };
    let n = if kind == ProofKind::Cleaned { 2 } else { 1 };
    let authorization = sign_request(&key(n), value.request(&actor(n)).unwrap()).unwrap();
    SignedProof {
        value,
        authorization,
    }
}
