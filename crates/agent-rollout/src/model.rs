use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Error, Result};

pub type Digest32 = [u8; 32];

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub host: String,
    pub session: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Codex,
    Sol,
    Claude,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Trust {
    InstalledStable,
    TrustedLocal,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativePin {
    pub engine: Engine,
    pub version: String,
    pub artifact_digest: Digest32,
    pub model: String,
    pub plugins: BTreeMap<String, Digest32>,
    pub trust: Trust,
}

/// The existing Codex registry receipt's exact retained identity. The trusted
/// resolver validates its scope, manifest and reference against that registry.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexReservation {
    pub commit: String,
    pub manifest_sha256: String,
    pub reference: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Reservation {
    Codex { receipt: CodexReservation },
    Local { reference: String },
}

impl Reservation {
    pub fn reference(&self) -> &str {
        match self {
            Self::Codex { receipt } => &receipt.reference,
            Self::Local { reference } => reference,
        }
    }
    pub(crate) fn addressable(&self) -> bool {
        match self {
            Self::Codex { receipt } => {
                hex(&receipt.commit, 40)
                    && hex(&receipt.manifest_sha256, 64)
                    && hex(&receipt.reference, 32)
            }
            Self::Local { reference } => token(reference),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub native: NativePin,
    pub reservation: Reservation,
}

impl Selection {
    /// Stable target excludes a particular launch's retention reference.
    pub fn target_digest(&self) -> Result<Digest32> {
        let pin = match &self.reservation {
            Reservation::Codex { receipt } => Some((&receipt.commit, &receipt.manifest_sha256)),
            Reservation::Local { .. } => None,
        };
        hash("tix-agent-rollout-target-v1", &(&self.native, pin))
    }

    pub(crate) fn validate(&self, request: &SelectionRequest) -> Result<()> {
        let native = &self.native;
        let reference = self.reservation.reference();
        if !token(reference)
            || !token(&native.version)
            || !token(&native.model)
            || native.artifact_digest == [0; 32]
            || native.plugins.len() > 64
            || native.plugins.iter().any(|(id, digest)| {
                *digest == [0; 32]
                    || !id
                        .split_once('@')
                        .is_some_and(|(name, origin)| token(name) && token(origin))
            })
            || (native.engine == Engine::Sol && native.model != "gpt-6.2-sol")
        {
            return Err(Error::Invalid);
        }
        if let Reservation::Codex { receipt } = &self.reservation
            && (!matches!(native.engine, Engine::Codex | Engine::Sol)
                || !hex(&receipt.commit, 40)
                || !hex(&receipt.manifest_sha256, 64)
                || !hex(&receipt.reference, 32))
        {
            return Err(Error::Invalid);
        }
        match request {
            SelectionRequest::Default { engine } if *engine == native.engine => Ok(()),
            SelectionRequest::Exact {
                engine,
                target,
                codex,
            } if *engine == native.engine
                && *target == self.target_digest()?
                && match (&self.reservation, codex) {
                    (Reservation::Codex { receipt }, Some(pin)) => {
                        receipt.commit == pin.commit
                            && receipt.manifest_sha256 == pin.manifest_sha256
                    }
                    (Reservation::Local { .. }, None) => true,
                    _ => false,
                } =>
            {
                Ok(())
            }
            _ => Err(Error::Trust),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SelectionRequest {
    Default {
        engine: Engine,
    },
    Exact {
        engine: Engine,
        target: Digest32,
        codex: Option<CodexPin>,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CodexPin {
    pub commit: String,
    pub manifest_sha256: String,
}

impl SelectionRequest {
    pub(crate) fn validate(&self) -> Result<()> {
        if let Self::Exact {
            engine,
            target,
            codex,
        } = self
            && (*target == [0; 32]
                || codex.as_ref().is_some_and(|pin| {
                    *engine == Engine::Claude
                        || !hex(&pin.commit, 40)
                        || !hex(&pin.manifest_sha256, 64)
                }))
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Policy {
    Immediate,
    Idle,
    AfterAssignment,
    Canary { basis_points: u16 },
}

/// Current trusted supervisor state. Even Immediate and Canary require a
/// safe boundary, independent of the persisted old-attempt fences.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Gate {
    pub safe_boundary: bool,
    pub idle: bool,
    pub assignment_complete: bool,
}

impl Policy {
    pub(crate) fn permits(self, gate: Gate, cohort: u16) -> bool {
        gate.safe_boundary
            && match self {
                Self::Immediate => true,
                Self::Idle => gate.idle,
                Self::AfterAssignment => gate.assignment_complete,
                Self::Canary { basis_points } => cohort < basis_points,
            }
    }
}

/// Environment broker handles only. The numeric version is an immutable
/// reference version, never environment-variable contents.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub references: BTreeMap<String, u64>,
    pub issued_at_ms: u64,
    pub expires_at_ms: u64,
}

impl Environment {
    pub(crate) fn validate(&self, now: u64) -> Result<()> {
        if self.references.len() > 64
            || self
                .references
                .iter()
                .any(|(id, version)| !token(id) || *version == 0)
            || !(self.issued_at_ms..self.expires_at_ms).contains(&now)
            || self.expires_at_ms - self.issued_at_ms > 60_000
        {
            return Err(Error::Trust);
        }
        Ok(())
    }

    pub fn digest(&self) -> Result<Digest32> {
        hash("tix-agent-rollout-environment-v1", self)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchPlan {
    pub attempt: u64,
    pub scope: Scope,
    pub selection: Selection,
    pub environment: Environment,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StartupReceipt {
    pub attempt: u64,
    pub scope: Scope,
    pub native_session: String,
    pub started_at_ms: u64,
    pub observed: NativePin,
    pub environment_digest: Digest32,
}

/// Trusted connector. Use existing inventory and retention APIs. Default
/// resolution prefers the latest verified installed stable release, falling
/// back only to an explicitly trusted local version. Each reservation must
/// have a fresh durable reference that survives connector/supervisor death.
pub trait Resolver {
    /// Repeated calls for the same scope and attempt must recover the existing
    /// reservation or fail closed if their registry outcome is uncertain.
    fn reserve(
        &mut self,
        scope: &Scope,
        attempt: u64,
        request: &SelectionRequest,
    ) -> Result<Selection>;
    fn verify(&mut self, scope: &Scope, selection: &Selection) -> Result<()>;
    fn environment(
        &mut self,
        scope: &Scope,
        selection: &Selection,
        now_ms: u64,
    ) -> Result<Environment>;
    /// Verify the receipt against actual runtime and environment observations.
    fn verify_startup(&mut self, plan: &LaunchPlan, receipt: &StartupReceipt) -> Result<()>;
}

/// Trusted independent evidence. A successful observation must identify the
/// exact attempt and show the native process cannot resume (possibly after a
/// crash before native identity was known). Handoff checks must account for
/// all assignment transfers and reconciliation work.
pub trait Settlement {
    fn verify_exit(&mut self, attempt: &crate::Attempt) -> Result<()>;
    fn verify_handoffs_settled(&mut self, attempt: &crate::Attempt) -> Result<()>;
    /// Prove that the scoped reservation operation has no outstanding
    /// reference, including any out-of-band settlement of a malformed reply.
    fn verify_reservation_absent(&mut self, _attempt: &crate::Attempt) -> Result<()> {
        Err(Error::Trust)
    }

    /// Confirm the exact dependency lease was released through its owner.
    fn verify_released(&mut self, attempt: &crate::Attempt) -> Result<()>;
}

pub(crate) fn cohort(scope: &Scope, target: Digest32) -> Result<u16> {
    let bytes = hash("tix-agent-rollout-cohort-v1", &(scope, target))?;
    let sample = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::Storage)?);
    Ok((sample % 10_000) as u16)
}

pub(crate) fn token(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

fn hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn hash(domain: &str, value: &impl Serialize) -> Result<Digest32> {
    Ok(Sha256::new()
        .chain_update(domain)
        .chain_update([0])
        .chain_update(serde_json::to_vec(value).map_err(|_| Error::Invalid)?)
        .finalize()
        .into())
}
