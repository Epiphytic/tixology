//! One-time enrollment proof for a guest reached through an authenticated launch channel.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path},
};
use tixology_agent_provider::{
    Allocation, Authorization, Enrollment, Fence, Ledger, Permission, Request, SignedRequest,
};
use tixology_identity::managed_authority::{sign_request, valid_principal};

pub const MAX_TTL_MS: u64 = 300_000;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid bootstrap pins or input")]
    Invalid,
    #[error("bootstrap authority denied")]
    Authority,
    #[error("could not generate readiness challenge")]
    Entropy,
    #[error(transparent)]
    Provider(#[from] tixology_agent_provider::Error),
}
type Result<T> = std::result::Result<T, Error>;

/// Pins verified by the controller through the reviewed image and launch channel.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pins {
    pub controller: String,
    pub fence: Fence,
    pub resource_id: String,
    pub image_sha256: [u8; 32],
    pub runtime_sha256: [u8; 32],
    pub components: BTreeMap<String, [u8; 32]>,
    pub capabilities: BTreeSet<String>,
}

fn id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

impl Pins {
    pub fn validate(&self) -> Result<()> {
        if !valid_principal(&self.controller)
            || !valid_principal(&self.fence.host_key)
            || self.controller == self.fence.host_key
            || self.fence.generation == 0
            || ![
                &self.fence.project,
                &self.fence.provider,
                &self.fence.shortage,
                &self.resource_id,
            ]
            .into_iter()
            .all(|value| id(value))
            || [
                self.fence.token,
                self.fence.definition,
                self.image_sha256,
                self.runtime_sha256,
            ]
            .contains(&[0; 32])
            || self.components.is_empty()
            || self.components.len() > 32
            || self.capabilities.len() > 32
            || !self.capabilities.iter().all(|value| id(value))
        {
            return Err(Error::Invalid);
        }
        for (path, digest) in &self.components {
            if path.len() > 512
                || !Path::new(path).is_absolute()
                || *digest == [0; 32]
                || Path::new(path)
                    .components()
                    .skip(1)
                    .any(|part| !matches!(part, Component::Normal(_)))
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub pins_digest: [u8; 32],
    pub nonce: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedChallenge {
    pub challenge: Challenge,
    pub proof: SignedRequest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReadiness {
    pub enrollment: Enrollment,
    pub enrollment_proof: SignedRequest,
    pub proof: SignedRequest,
}

fn digest(domain: &[u8], value: &impl Serialize) -> Result<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(serde_json::to_vec(value).map_err(|_| Error::Invalid)?);
    Ok(hasher.finalize().into())
}

fn pins_digest(pins: &Pins) -> Result<[u8; 32]> {
    pins.validate()?;
    digest(b"tixology/guest-bootstrap/pins/v1\0", pins)
}

fn challenge_request(pins: &Pins, challenge: &Challenge) -> Result<Request> {
    Ok(Request {
        actor: pins.controller.clone(),
        permission: Permission::Provision,
        grant_digest: challenge.nonce,
        envelope_digest: digest(b"tixology/guest-bootstrap/challenge/v1\0", challenge)?,
    })
}

fn readiness_request(
    pins: &Pins,
    challenge: &Challenge,
    enrollment: &Enrollment,
) -> Result<Request> {
    Ok(Request {
        actor: pins.fence.host_key.clone(),
        permission: Permission::Provision,
        grant_digest: challenge_request(pins, challenge)?.envelope_digest,
        envelope_digest: digest(b"tixology/guest-bootstrap/readiness/v1\0", enrollment)?,
    })
}

fn ttl(issued: u64, expires: u64) -> bool {
    issued != 0 && expires > issued && expires - issued <= MAX_TTL_MS
}

pub fn issue(
    pins: &Pins,
    controller_secret: &str,
    issued_at: u64,
    expires_at: u64,
) -> Result<SignedChallenge> {
    if !ttl(issued_at, expires_at) {
        return Err(Error::Invalid);
    }
    let mut nonce = [0; 32];
    getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
    let challenge = Challenge {
        pins_digest: pins_digest(pins)?,
        nonce,
        issued_at,
        expires_at,
    };
    let proof = sign_request(controller_secret, challenge_request(pins, &challenge)?)
        .map_err(|_| Error::Authority)?;
    Ok(SignedChallenge { challenge, proof })
}

fn check_challenge(pins: &Pins, challenge: &SignedChallenge, now: u64) -> Result<()> {
    let claim = &challenge.challenge;
    if !ttl(claim.issued_at, claim.expires_at)
        || now < claim.issued_at
        || now >= claim.expires_at
        || claim.nonce == [0; 32]
        || claim.pins_digest != pins_digest(pins)?
        || challenge.proof.request != challenge_request(pins, claim)?
    {
        return Err(Error::Authority);
    }
    challenge.proof.verify().map_err(|_| Error::Authority)
}

fn enrollment(pins: &Pins, challenge: &Challenge) -> Enrollment {
    Enrollment {
        fence: pins.fence.clone(),
        resource_id: pins.resource_id.clone(),
        capabilities: pins.capabilities.clone(),
        expires_at: challenge.expires_at,
    }
}

/// The caller independently checks the installed components and one-time guest state.
pub fn answer(
    pins: &Pins,
    challenge: &SignedChallenge,
    guest_secret: &str,
    now: u64,
) -> Result<SignedReadiness> {
    check_challenge(pins, challenge, now)?;
    let enrollment = enrollment(pins, &challenge.challenge);
    let enrollment_proof =
        sign_request(guest_secret, enrollment.request()?).map_err(|_| Error::Authority)?;
    let proof = sign_request(
        guest_secret,
        readiness_request(pins, &challenge.challenge, &enrollment)?,
    )
    .map_err(|_| Error::Authority)?;
    Ok(SignedReadiness {
        enrollment,
        enrollment_proof,
        proof,
    })
}

/// Verify response and exact pins. Successful verification alone does not enroll a guest.
pub fn verify(
    pins: &Pins,
    challenge: &SignedChallenge,
    answer: &SignedReadiness,
    now: u64,
) -> Result<()> {
    check_challenge(pins, challenge, now)?;
    if answer.enrollment != enrollment(pins, &challenge.challenge)
        || answer.enrollment_proof.request != answer.enrollment.request()?
        || answer.proof.request
            != readiness_request(pins, &challenge.challenge, &answer.enrollment)?
    {
        return Err(Error::Authority);
    }
    answer
        .enrollment_proof
        .verify()
        .map_err(|_| Error::Authority)?;
    answer.proof.verify().map_err(|_| Error::Authority)
}

/// Record the initial enrollment using the provider ledger's atomic authorization,
/// replay, exact scope, and expiration checks.
pub fn enroll(
    ledger: &mut Ledger,
    auth: &Authorization,
    pins: &Pins,
    challenge: &SignedChallenge,
    response: &SignedReadiness,
    now: u64,
) -> Result<Allocation> {
    verify(pins, challenge, response, now)?;
    if auth.intent.nonce != hex::encode(challenge.challenge.nonce) {
        return Err(Error::Authority);
    }
    let row = ledger
        .allocation(&pins.fence.shortage)?
        .ok_or(Error::Authority)?;
    if row.phase != tixology_agent_provider::Phase::Created || row.fence != pins.fence {
        return Err(Error::Authority);
    }
    Ok(ledger.enroll(auth, now, &response.enrollment, &response.enrollment_proof)?)
}
