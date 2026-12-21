#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_must_correlate_native_completion_and_handoff() {
        let digest = "a".repeat(64);
        let input = WarmInput {
            generation: 7,
            digest: &digest,
            engine: Engine::OpenCode,
            model: "synthetic",
            provider_port: 4000,
            prompt: "reviewed work".into(),
        };
        let mut wire = serde_json::json!({
            "generation": 7, "digest": digest, "engine": "opencode", "model": "synthetic",
            "pid": 42, "provider_port":4000, "startup": {"session":"session-7"},
            "completion": {"session":"session-7","turn":"turn-7"},
            "handoff": {"session":"session-7","turn":"turn-7","status":"completed"}
        });
        assert!(input.check(&serde_json::to_vec(&wire).unwrap()).is_some());
        for (pointer, change) in [
            ("/pid", serde_json::json!(0)),
            ("/provider_port", serde_json::json!(443)),
            ("/generation", serde_json::json!(6)),
            ("/model", serde_json::json!("unknown")),
            ("/digest", serde_json::json!("stale")),
            ("/completion/session", serde_json::json!("wrong")),
            ("/handoff/turn", serde_json::json!("wrong")),
            ("/handoff/status", serde_json::json!("failed")),
        ] {
            let field = wire.pointer_mut(pointer).unwrap();
            let previous = std::mem::replace(field, change);
            assert!(input.check(&serde_json::to_vec(&wire).unwrap()).is_none());
            *wire.pointer_mut(pointer).unwrap() = previous;
        }
    }
}

use std::time::Instant;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_adapters::{Engine, Gate, SignedBrief};
use tixology_agent_localvm::{
    Evidence, Hypervisor, Key, Lima, Lookup, Query, WarmAssignment, WarmIsolation,
};
use tixology_agent_pool::{Binding, DurableAuthority, Pool};
use tixology_agent_provider::{
    AbandonedEnvironment, CleanupBinding, CleanupOutcome, CleanupSettlement, EnvironmentClaim,
    Ledger, SignedCleanup, SignedRequest,
};
use tixology_agent_session::TixAuthority;

use super::ReservedAssignment;
use crate::Isolation;

#[derive(Serialize)]
struct WarmInput<'a> {
    generation: u64,
    digest: &'a str,
    engine: Engine,
    model: &'a str,
    provider_port: u16,
    prompt: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmCompletion {
    pub generation: u64,
    pub digest: String,
    pub engine: Engine,
    pub model: String,
    pub provider_port: u16,
    pub pid: u32,
    pub startup: WarmStartup,
    pub completion: WarmTurn,
    pub handoff: WarmHandoff,
    /// Only the host sets this after settlement. Pending custody blocks reuse.
    #[serde(skip)]
    pub cleanup_pending: bool,
    #[serde(skip)]
    pub output_sha256: [u8; 32],
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmStartup {
    pub session: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmTurn {
    pub session: String,
    pub turn: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmHandoff {
    pub session: String,
    pub turn: String,
    pub status: String,
}

impl WarmInput<'_> {
    fn check(&self, output: &[u8]) -> Option<WarmCompletion> {
        let mut result: WarmCompletion = serde_json::from_slice(output).ok()?;
        result.output_sha256 = Sha256::digest(output).into();
        let identifier = |value: &str| {
            (1..=128).contains(&value.len())
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
        };
        (result.generation == self.generation
            && result.digest == self.digest
            && result.engine == self.engine
            && result.model == self.model
            && result.provider_port == self.provider_port
            && result.pid != 0
            && identifier(&result.startup.session)
            && identifier(&result.completion.turn)
            && result.completion.session == result.startup.session
            && result.handoff.session == result.startup.session
            && result.handoff.turn == result.completion.turn
            && result.handoff.status == "completed")
            .then_some(result)
    }
}

impl ReservedAssignment {
    fn warm_token(&self) -> String {
        let mut hash = Sha256::new();
        hash.update(b"tixology/environment/warm-slot/v1\0");
        hash.update(self.lease.environment_generation);
        hash.update(self.lease.slot.to_be_bytes());
        format!("warm-{:x}", hash.finalize())
    }

    /// Derive the exact provider cleanup pin for an accepted pool assignment.
    /// Obtain operator approval over its request before dispatching.
    pub fn pooled_warm_binding<A: DurableAuthority>(
        &self,
        pool: &Pool<A>,
        binding: &Binding,
        authority: &TixAuthority,
    ) -> tixology_agent_pool::Result<CleanupBinding> {
        let pin = authority.binding();
        let accepted = binding
            .claim
            .as_ref()
            .ok_or(tixology_agent_pool::Error::Held)?;
        if !matches!(self.isolation, Isolation::Process | Isolation::Worktree)
            || binding.project != pin.project
            || binding.task != pin.task
            || binding.exact.path != pin.task_path
            || binding.exact.signer != pin.signer
            || binding.exact.grant != pin.grant
            || accepted.id != pin.claim_id
            || accepted.generation != pin.lease_generation
        {
            return Err(tixology_agent_pool::Error::Held);
        }
        pool.environment_cleanup_binding(binding, &self.lease, super::usage(self.isolation))
    }

    /// Pin an accepted pool claim from its operator approval and execute the
    /// one permitted warm attempt. Use the returned handoff for cleanup.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_pooled_warm<A: DurableAuthority>(
        &self,
        pool: &Pool<A>,
        binding: &Binding,
        approval: &SignedRequest,
        ledger: &mut Ledger,
        lima: &mut Lima,
        lookup: &Lookup,
        authority: &mut TixAuthority,
        brief: &SignedBrief,
        deadline: Instant,
        settle: impl FnOnce(&WarmCompletion) -> bool,
    ) -> Option<WarmCompletion> {
        let exact = self.pooled_warm_binding(pool, binding, authority).ok()?;
        if exact.host != lookup.host {
            return None;
        }
        pool.bind_provider_cleanup(ledger, binding, &self.lease, exact.mode, approval)
            .ok()?;
        self.execute_warm(ledger, lima, lookup, authority, brief, deadline, settle)
    }

    /// Use the signed brief request's envelope digest as the reservation's
    /// assignment generation. The runner receives only the approved prompt
    /// and public launch pins. Settle verified output durably before returning
    /// true from the callback. Any uncertain result preserves ledger custody.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_warm(
        &self,
        ledger: &mut Ledger,
        lima: &mut Lima,
        lookup: &Lookup,
        authority: &mut TixAuthority,
        brief: &SignedBrief,
        deadline: Instant,
        settle: impl FnOnce(&WarmCompletion) -> bool,
    ) -> Option<WarmCompletion> {
        self.execute_warm_with(
            ledger,
            lookup,
            authority,
            brief,
            settle,
            |token, image, slots| lima.start_warm_container(lookup, token, image, slots, deadline),
            |token, expected, assignment, bytes, check| {
                lima.exec_warm_assignment_checked(
                    lookup, token, expected, assignment, bytes, deadline, check,
                )
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_warm_with<T>(
        &self,
        ledger: &mut Ledger,
        lookup: &Lookup,
        authority: &mut TixAuthority,
        brief: &SignedBrief,
        settle: impl FnOnce(&WarmCompletion) -> bool,
        start: impl FnOnce(&str, &str, u32) -> Option<T>,
        execute: impl FnOnce(
            &str,
            &T,
            WarmAssignment<'_>,
            &[u8],
            &mut dyn FnMut(&[u8]) -> bool,
        ) -> Option<Vec<u8>>,
    ) -> Option<WarmCompletion> {
        let isolation = match self.isolation {
            Isolation::Process => WarmIsolation::Process,
            Isolation::Worktree => WarmIsolation::Worktree,
            _ => return None,
        };
        let Key::Guest(id) = &lookup.key else {
            return None;
        };
        let pin = &brief.brief.assignment;
        let engine = match pin.launch.engine {
            Engine::Codex => "codex",
            Engine::OpenCode => "opencode",
            _ => return None,
        };
        let signed_digest = brief.brief.request().ok()?.envelope_digest;
        if id != &self.lease.environment
            || pin.id != self.lease.assignment
            || pin.project != self.request.compatibility.project
            || lookup.owner.project != pin.project
            || self.request.compatibility.engine != engine
            || signed_digest != self.lease.assignment_generation
        {
            return None;
        }
        let digest = signed_digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let endpoint = authority.warm_endpoint()?;
        if endpoint.ip() != &std::net::Ipv4Addr::LOCALHOST {
            return None;
        }
        let input = WarmInput {
            generation: pin.generation,
            provider_port: endpoint.port(),
            digest: &digest,
            engine: pin.launch.engine,
            model: &pin.launch.model,
            prompt: format!("{}\n\n{}", brief.brief.role_prompt, brief.brief.tix_brief),
        };
        let bytes = serde_json::to_vec(&input).ok()?;
        if bytes.len() > 65_536 {
            return None;
        }
        let image = self
            .request
            .compatibility
            .image
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let token = self.warm_token();
        authority.authorize_warm(brief, Gate::Startup).ok()?;
        let claim_id = authority.binding().claim_id.clone();
        let claim_generation = authority.binding().lease_generation.clone();
        let task = authority.binding().task.clone();
        ledger
            .with_bound_environment_claim(
                &self.lease,
                super::usage(self.isolation),
                EnvironmentClaim {
                    host: &lookup.host,
                    task: &task,
                    claim_id: &claim_id,
                    generation: &claim_generation,
                },
                || {
                    authority.authorize_warm(brief, Gate::Startup).ok()?;
                    let expected = start(&token, &format!("sha256:{image}"), self.slots)?;
                    authority.authorize_warm(brief, Gate::Bootstrap).ok()?;
                    let mut accepted = None;
                    let mut settle = Some(settle);
                    let cleanup = execute(
                        &token,
                        &expected,
                        WarmAssignment {
                            generation: pin.generation,
                            digest: &digest,
                            isolation,
                        },
                        &bytes,
                        &mut |output| {
                            let Some(mut receipt) = input.check(output) else {
                                return false;
                            };
                            receipt.cleanup_pending = true;
                            if authority.authorize_warm(brief, Gate::Turn).is_err()
                                || !settle.take().is_some_and(|persist| persist(&receipt))
                            {
                                return false;
                            }
                            accepted = Some(receipt);
                            true
                        },
                    );
                    accepted.map(|mut receipt| {
                        receipt.cleanup_pending = cleanup.is_none();
                        receipt
                    })
                },
            )
            .ok()
            .flatten()
    }
    /// Reconcile pending runtime cleanup from an already durable settlement.
    /// This grants no release authority and never invokes the assignment.
    #[allow(clippy::too_many_arguments)]
    pub fn recover_warm_cleanup(
        &self,
        ledger: &mut Ledger,
        lima: &Lima,
        lookup: &Lookup,
        brief: &SignedBrief,
        settlement: &CleanupSettlement,
        operator: &SignedRequest,
        deadline: Instant,
        verify_settled: impl FnOnce([u8; 32]) -> bool,
    ) -> tixology_agent_provider::Result<()> {
        let (token, digest, isolation) =
            self.warm_recovery_pin(lookup, brief, &settlement.binding)?;
        ledger.recover_environment_cleanup(settlement, operator, |stored| {
            Self::verify_runtime_cleanup(
                lima,
                lookup,
                &token,
                WarmAssignment {
                    generation: brief.brief.assignment.generation,
                    digest: &digest,
                    isolation,
                },
                deadline,
                |observed| stored == observed && verify_settled(observed),
            )
        })
    }

    fn warm_recovery_pin(
        &self,
        lookup: &Lookup,
        brief: &SignedBrief,
        binding: &CleanupBinding,
    ) -> tixology_agent_provider::Result<(String, String, WarmIsolation)> {
        use tixology_agent_provider::Error;
        let isolation = match self.isolation {
            Isolation::Process => WarmIsolation::Process,
            Isolation::Worktree => WarmIsolation::Worktree,
            _ => return Err(Error::State),
        };
        let pin = &brief.brief.assignment;
        let digest = brief
            .brief
            .request()
            .map_err(|_| Error::Authority)?
            .envelope_digest;
        if digest != self.lease.assignment_generation
            || pin.id != self.lease.assignment
            || binding.lease != self.lease
            || binding.mode != super::usage(self.isolation)
            || binding.host != lookup.host
            || !matches!(&lookup.key, Key::Guest(id) if *id == self.lease.environment)
            || lookup.owner.project != self.request.compatibility.project
        {
            return Err(Error::State);
        }
        let digest = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Ok((self.warm_token(), digest, isolation))
    }

    fn verify_runtime_cleanup(
        lima: &Lima,
        lookup: &Lookup,
        token: &str,
        assignment: WarmAssignment<'_>,
        deadline: Instant,
        check: impl FnOnce([u8; 32]) -> bool,
    ) -> bool {
        let Some(container) = lima.inspect_container(lookup, token, deadline) else {
            return false;
        };
        lima.recover_warm_assignment(lookup, token, &container, assignment, deadline, check)
            .is_some()
    }

    /// Recheck runtime cleanup and release provider capacity after the
    /// operator and the pinned host independently sign the final state.
    #[allow(clippy::too_many_arguments)]
    pub fn release_warm_after_cleanup(
        &self,
        ledger: &mut Ledger,
        lima: &Lima,
        lookup: &Lookup,
        brief: &SignedBrief,
        proof: &SignedCleanup,
        deadline: Instant,
        verify_settled: impl FnOnce([u8; 32]) -> bool,
    ) -> tixology_agent_provider::Result<CleanupOutcome> {
        let (token, digest, isolation) =
            self.warm_recovery_pin(lookup, brief, &proof.evidence.binding)?;
        ledger.settle_environment_cleanup(proof, |stored| {
            Self::verify_runtime_cleanup(
                lima,
                lookup,
                &token,
                WarmAssignment {
                    generation: brief.brief.assignment.generation,
                    digest: &digest,
                    isolation,
                },
                deadline,
                |observed| stored == observed && verify_settled(observed),
            )
        })
    }
    /// Retire, without reuse, the exact guest after an uncertain execution.
    /// A missing or unverifiable Lima observation is not disposal evidence.
    #[allow(clippy::too_many_arguments)]
    pub fn abandon_warm_guest(
        &self,
        ledger: &mut Ledger,
        lima: &mut Lima,
        lookup: &Lookup,
        evidence: &AbandonedEnvironment,
        operator: &SignedRequest,
        host: &SignedRequest,
        deadline: Instant,
    ) -> tixology_agent_provider::Result<CleanupOutcome> {
        let binding = &evidence.binding;
        if binding.lease != self.lease
            || binding.mode != super::usage(self.isolation)
            || binding.host != lookup.host
            || evidence.guest_owner != lookup.owner
            || lookup.owner.project != self.request.compatibility.project
            || !matches!(&lookup.key, Key::Guest(id) if *id == self.lease.environment)
            || lookup.query != Query::Settle
        {
            return Err(tixology_agent_provider::Error::State);
        }
        ledger.abandon_environment(evidence, operator, host, || {
            lima.lookup(lookup, deadline)
                .is_some_and(|seen| seen.lookup == *lookup && seen.evidence == Evidence::Disposed)
        })
    }
}

#[cfg(test)]
mod composed;
