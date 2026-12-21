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
            prompt: "reviewed work".into(),
        };
        let mut wire = serde_json::json!({
            "generation": 7, "digest": digest, "engine": "opencode", "model": "synthetic",
            "pid": 42, "startup": {"session":"session-7"},
            "completion": {"session":"session-7","turn":"turn-7"},
            "handoff": {"session":"session-7","turn":"turn-7","status":"completed"}
        });
        assert!(input.check(&serde_json::to_vec(&wire).unwrap()).is_some());
        for (pointer, change) in [
            ("/pid", serde_json::json!(0)),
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
use tixology_agent_localvm::{Key, Lima, Lookup, WarmAssignment, WarmIsolation};
use tixology_agent_provider::Ledger;
use tixology_agent_session::TixAuthority;

use super::ReservedAssignment;
use crate::Isolation;

#[derive(Serialize)]
struct WarmInput<'a> {
    generation: u64,
    digest: &'a str,
    engine: Engine,
    model: &'a str,
    prompt: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WarmCompletion {
    pub generation: u64,
    pub digest: String,
    pub engine: Engine,
    pub model: String,
    pub pid: u32,
    pub startup: WarmStartup,
    pub completion: WarmTurn,
    pub handoff: WarmHandoff,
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
        let result: WarmCompletion = serde_json::from_slice(output).ok()?;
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
        let input = WarmInput {
            generation: pin.generation,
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
        self.active(ledger, || {
            authority.authorize_warm(brief, Gate::Startup).ok()?;
            let expected = lima.start_warm_container(
                lookup,
                &token,
                &format!("sha256:{image}"),
                self.slots,
                deadline,
            )?;
            authority.authorize_warm(brief, Gate::Bootstrap).ok()?;
            let mut accepted = None;
            lima.exec_warm_assignment_checked(
                lookup,
                &token,
                &expected,
                WarmAssignment {
                    generation: pin.generation,
                    digest: &digest,
                    isolation,
                },
                &bytes,
                deadline,
                |output| {
                    let Some(receipt) = input.check(output) else {
                        return false;
                    };
                    if authority.authorize_warm(brief, Gate::Turn).is_err() || !settle(&receipt) {
                        return false;
                    }
                    accepted = Some(receipt);
                    true
                },
            )?;
            accepted
        })
        .ok()
        .flatten()
    }
}
