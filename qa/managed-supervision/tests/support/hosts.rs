use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use tixology::execution_capabilities::eligibility::{
    Field, Matching, Mode, Policy as Eligibility, ValueType,
};
use tixology_agent_host::{
    AgentAssignment, AgentControl, AgentLedger, AgentReport, Arch, Budget, Capacity, Checkpoint,
    ControlAction, Enrollment, HostSpec, LeaseEvidence, LedgerPolicy, Liveness, ObservedState,
    Operation, Os, Registry, Requirement, Runtime, Sandbox, Signed,
    placement::{
        Affinity, ClaimOutcome, ClaimReceipt, ClaimRequest, ClaimedTask, ExactClaim, LiveView,
        Placement, ReadyView,
    },
    sign_agent_control, sign_agent_report, sign_capacity, sign_checkpoint, sign_enrollment,
};
use tixology_agent_pool::{
    Anchor, Binding, Broker, Candidate, DurableAuthority, Error, IdentityMode, ModelBudget, Pickup,
    Policy, Pool, Proof, ProofKind, Result, SignedProof, Ticket,
};
use tixology_workflow::managed_events::digest;

use crate::local::*;

#[derive(Clone, Copy)]
pub struct Host {
    pub id: &'static str,
    pub signer: u8,
    pub slots: u16,
}

pub const BUILD_HOST: Host = Host {
    id: "build-host",
    signer: 2,
    slots: 2,
};
pub const REVIEW_HOST: Host = Host {
    id: "review-host",
    signer: 3,
    slots: 1,
};

const ONE: Budget = Budget {
    slots: 1,
    cpu_millis: 100,
    memory_mib: 256,
};

impl Host {
    fn budget(self) -> Budget {
        Budget {
            slots: self.slots,
            cpu_millis: u32::from(self.slots) * 100,
            memory_mib: u32::from(self.slots) * 256,
        }
    }

    pub fn enroll(self) -> Signed<Enrollment> {
        sign_enrollment(
            &key(INFRASTRUCTURE),
            Enrollment {
                project: PROJECT.into(),
                host: HostSpec {
                    id: self.id.into(),
                    dedicated_account: format!("fixture-{}", self.id),
                    public_key: actor(self.signer),
                    os: Os::Linux,
                    arch: Arch::X86_64,
                    maximum: self.budget(),
                    sandboxes: [Sandbox::Namespaces].into(),
                    runtimes: [(Runtime::Codex, "1".into())].into(),
                    capabilities: Default::default(),
                    operations: [Operation::Admit].into(),
                },
            },
        )
        .unwrap()
    }

    fn policy(self) -> Policy {
        Policy {
            project: PROJECT.into(),
            operator: actor(INFRASTRUCTURE),
            host: self.id.into(),
            min_slots: self.slots,
            max_slots: self.slots,
            cooldown_ms: 0,
            rate_window_ms: 5_000,
            max_starts: 8,
            models: [(
                "fixture".into(),
                ModelBudget {
                    runtime: Runtime::Codex,
                    max_active: self.slots,
                    max_starts: 8,
                },
            )]
            .into(),
        }
    }

    fn ledger_policy(self) -> LedgerPolicy {
        LedgerPolicy {
            operator: actor(INFRASTRUCTURE),
            enrollment: self.enroll(),
            cadence_ms: 1_000,
            ttl_ms: 10_000,
            max_recovery_attempts: 2,
        }
    }

    fn pool_path(self, root: &Path) -> PathBuf {
        root.join(self.id)
    }
    fn anchor_path(self, root: &Path) -> PathBuf {
        root.join(format!("{}.anchor", self.id))
    }
    fn ledger_path(self, root: &Path) -> PathBuf {
        root.join(format!("{}.ledger", self.id))
    }

    pub fn create(self, root: &Path, registry: Registry) -> AgentLedger {
        let path = self.pool_path(root);
        directory(&path);
        let mut pool = Pool::create(
            &path,
            self.policy(),
            registry,
            Authority(self.anchor_path(root)),
            NOW,
        )
        .unwrap();
        if self.id == BUILD_HOST.id {
            pool.register_named("supervisor", NOW).unwrap();
        }
        AgentLedger::new(self.ledger_policy(), NOW).unwrap()
    }

    pub fn pool(self, root: &Path, now: u64) -> Pool<Authority> {
        Pool::open(
            &self.pool_path(root),
            self.policy(),
            Authority(self.anchor_path(root)),
            now,
        )
        .unwrap()
    }

    pub fn recover(self, root: &Path, now: u64) -> AgentLedger {
        let checkpoint: Vec<u8> = load(&self.ledger_path(root));
        AgentLedger::recover(self.ledger_policy(), &checkpoint, now).unwrap()
    }

    pub fn checkpoint(self, root: &Path, ledger: &AgentLedger) {
        replace(&self.ledger_path(root), &ledger.checkpoint().unwrap());
    }

    pub fn control(self, ledger: &mut AgentLedger, agent: &str, action: ControlAction, now: u64) {
        let control = AgentControl {
            project: PROJECT.into(),
            host: self.id.into(),
            agent: agent.into(),
            epoch: ledger.epoch(),
            generation: 1,
            sequence: ledger.control_sequence() + 1,
            action,
            issued_at: now,
            expires_at: now + 1_000,
        };
        ledger
            .apply_control(
                &sign_agent_control(&key(INFRASTRUCTURE), control).unwrap(),
                now,
            )
            .unwrap();
    }

    pub fn report(self, ledger: &mut AgentLedger, agent: &str, now: u64, state: ObservedState) {
        let report = AgentReport {
            project: PROJECT.into(),
            host: self.id.into(),
            agent: agent.into(),
            epoch: ledger.epoch(),
            generation: 1,
            sequence: now - NOW + 1,
            progress: 1,
            state,
            runtime_versions: BTreeMap::from([(Runtime::Codex, "1".into())]),
            acked_revision: 1,
            issued_at: now,
            expires_at: now + 5_000,
        };
        ledger
            .apply_report(&sign_agent_report(&key(self.signer), report).unwrap(), now)
            .unwrap();
        assert_eq!(
            ledger.agent_status(agent, now).unwrap().unwrap().liveness,
            Liveness::Fresh
        );
    }

    pub fn register_claim(
        self,
        ledger: &mut AgentLedger,
        agent: &str,
        binding: &Binding,
        now: u64,
    ) {
        let claim = binding.claim.as_ref().unwrap();
        self.control(
            ledger,
            agent,
            ControlAction::Register {
                desired_revision: 1,
                assignment: Some(AgentAssignment {
                    task: binding.task.clone(),
                    runtime: Runtime::Codex,
                    lease: LeaseEvidence {
                        id: claim.id.clone(),
                        generation: 1,
                        expires_at: claim.expires_ms,
                    },
                }),
            },
            now,
        );
        self.report(ledger, agent, now, ObservedState::Working);
    }

    pub fn pickup(
        self,
        pool: &mut Pool<Authority>,
        broker: &mut ClaimBroker<'_>,
        task: &str,
        signer: u8,
        identity: IdentityMode,
    ) -> Pickup {
        self.pickup_using(
            pool,
            broker,
            task,
            signer,
            identity,
            |pool, ticket, placement, view, broker| {
                pool.pickup(ticket, placement, view, broker).unwrap()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn pickup_using<T>(
        self,
        pool: &mut Pool<Authority>,
        broker: &mut ClaimBroker<'_>,
        task: &str,
        signer: u8,
        identity: IdentityMode,
        claim: impl FnOnce(
            &mut Pool<Authority>,
            &Ticket,
            &Placement<'_>,
            &ReadyView<'_>,
            &mut ClaimBroker<'_>,
        ) -> T,
    ) -> T {
        let now = broker.now;
        let ticket = pool
            .enqueue(
                Candidate {
                    task: task.into(),
                    identity,
                    model: "fixture".into(),
                    expires_ms: DEADLINE,
                },
                now,
            )
            .unwrap();
        let worker = actor(self.signer);
        let session = actor(signer);
        let exact = ExactClaim {
            operation_id: ticket.operation_id().into(),
            path: format!("/task/{task}/"),
            signer: session.clone(),
            grant: format!("grant-{task}"),
            version: 1,
            previous_generation: None,
        };
        let allowed = [self.id.to_string()].into();
        let labels = serde_json::json!({"project.host": self.id});
        let placement = Placement {
            project: PROJECT,
            task,
            requirement: &Requirement {
                budget: ONE,
                os: Os::Linux,
                arch: Arch::X86_64,
                sandbox: Sandbox::Namespaces,
                runtime: Runtime::Codex,
                capabilities: Default::default(),
            },
            requirements: &serde_json::from_value(labels.clone()).unwrap(),
            eligibility: &Eligibility::new(
                1,
                [(
                    "project.host".into(),
                    Field {
                        value_type: ValueType::Label,
                        matching: Matching::Any,
                        mode: Mode::Mandatory,
                        allowed_values: Some(vec![self.id.into()]),
                    },
                )]
                .into(),
            )
            .unwrap(),
            allowed_hosts: &allowed,
            affinity: Affinity::Required(self.id),
            lease_seconds: 20,
        };
        let view = ReadyView {
            project: PROJECT,
            task,
            host: self.id,
            worker: &worker,
            session: &session,
            host_generation: 1,
            branch: "/task/",
            expires_ms: DEADLINE,
            policy_revision: 1,
            eligible: true,
            capabilities: &serde_json::from_value(labels).unwrap(),
            exact: &exact,
        };
        claim(pool, &ticket, &placement, &view, broker)
    }

    pub fn settle(self, pool: &mut Pool<Authority>, binding: &Binding, now: u64) {
        let proofs = [ProofKind::Completed, ProofKind::Revoked, ProofKind::Cleaned].map(|kind| {
            let signer = if kind == ProofKind::Cleaned {
                self.signer
            } else {
                INFRASTRUCTURE
            };
            let value = Proof {
                binding: binding.clone(),
                kind,
                at_ms: now,
            };
            SignedProof {
                authorization: sign(signer, value.request(&actor(signer)).unwrap()),
                value,
            }
        });
        pool.finish(binding, &proofs, now).unwrap();
        assert!(pool.custody(&binding.work_id).is_none());
        assert!(matches!(
            pool.finish(binding, &proofs, now),
            Err(Error::Held)
        ));
    }
}

pub fn enrolled_registries() -> (Registry, Registry) {
    assert_ne!(actor(BUILD_HOST.signer), actor(REVIEW_HOST.signer));
    assert_ne!(actor(OPERATOR), actor(INFRASTRUCTURE));
    let mut registry = Registry::new(PROJECT, &actor(INFRASTRUCTURE)).unwrap();
    for host in [BUILD_HOST, REVIEW_HOST] {
        registry.enroll(&host.enroll()).unwrap();
        registry
            .update_capacity(
                &sign_capacity(
                    &key(host.signer),
                    Capacity {
                        project: PROJECT.into(),
                        host: host.id.into(),
                        generation: 1,
                        sequence: 1,
                        issued_at: NOW,
                        expires_at: NOW + 60_000,
                        total: host.budget(),
                    },
                )
                .unwrap(),
                NOW,
            )
            .unwrap();
    }
    let checkpoint = registry.checkpoint();
    let anchor = checkpoint.anchor().unwrap();
    let bytes =
        serde_json::to_vec(&sign_checkpoint(&key(INFRASTRUCTURE), checkpoint).unwrap()).unwrap();
    let replica =
        Registry::restore(PROJECT, &actor(INFRASTRUCTURE), &anchor, Some(&bytes), NOW).unwrap();
    (registry, replica)
}

pub struct Authority(PathBuf);

impl DurableAuthority for Authority {
    fn anchor(&mut self) -> Result<Option<Anchor>> {
        Ok(try_load(&self.0))
    }
    fn sign_checkpoint(&mut self, checkpoint: Checkpoint) -> Result<Signed<Checkpoint>> {
        sign_checkpoint(&key(INFRASTRUCTURE), checkpoint).map_err(|_| Error::Signature)
    }
    fn advance_anchor(&mut self, previous: Option<&Anchor>, next: &Anchor) -> Result<()> {
        if self.anchor()?.as_ref() != previous
            || next.sequence != previous.map_or(1, |anchor| anchor.sequence + 1)
        {
            return Err(Error::Integrity);
        }
        // The pool lock and single fixture process are the sole writer per anchor.
        replace(&self.0, next);
        Ok(())
    }
}

pub struct ClaimBroker<'a> {
    pub root: &'a Path,
    pub now: u64,
    pub calls: u32,
}

impl Broker for ClaimBroker<'_> {
    fn live(&mut self, _: &str) -> LiveView {
        self.calls += 1;
        LiveView {
            now_ms: self.now,
            connected: true,
            quarantined: false,
        }
    }

    fn claim(&mut self, request: &ClaimRequest) -> ClaimOutcome {
        self.calls += 1;
        once(
            &self.root.join("claims").join(&request.task),
            &request.exact.operation_id,
        );
        let token = hex::encode(digest(request.exact.operation_id.as_bytes()));
        ClaimOutcome::Accepted(ClaimReceipt {
            task: ClaimedTask {
                id: request.task.clone(),
                path: request.exact.path.clone(),
            },
            generation: hex::encode(digest(request.exact.grant.as_bytes())),
            claim_id: hex::encode(digest(token.as_bytes())),
            token,
            claim_grant_id: request.exact.grant.clone(),
            expires_at: self.now / 1000 + 15,
        })
    }
}
