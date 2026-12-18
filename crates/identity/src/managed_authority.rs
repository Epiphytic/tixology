//! Domain-separated signatures for typed managed grants and request bindings.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{Signature, VerifyingKey};

const GRANT_DOMAIN: &[u8] = b"tixology:managed:grant:v1\0";
const REQUEST_DOMAIN: &[u8] = b"tixology:managed:request:v1\0";

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Permission {
    Observe,
    Screen,
    Transcript,
    Message,
    Lifecycle,
    Configure,
    Execute,
    DefineCommand,
    Provision,
    Delegate,
}

impl Permission {
    pub const ALL: &'static [Self] = &[
        Self::Observe,
        Self::Screen,
        Self::Transcript,
        Self::Message,
        Self::Lifecycle,
        Self::Configure,
        Self::Execute,
        Self::DefineCommand,
        Self::Provision,
        Self::Delegate,
    ];
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    pub project: String,
    pub resource: String,
    pub generation: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub issuer: String,
    pub recipient: String,
    pub scope: Scope,
    pub permissions: BTreeSet<Permission>,
    /// Inclusive Unix milliseconds.
    pub issued_at: u64,
    /// Exclusive Unix milliseconds.
    pub expires_at: u64,
    pub parent: Option<[u8; 32]>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedGrant {
    pub grant: Grant,
    pub signature: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub actor: String,
    pub permission: Permission,
    pub grant_digest: [u8; 32],
    pub envelope_digest: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    pub request: Request,
    pub signature: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Claim,
    Principal,
    Signature,
    Signing,
}

impl Grant {
    /// A stable handle to this exact grant, independent of signature randomness.
    pub fn digest(&self) -> Result<[u8; 32], Error> {
        if self.issuer == self.recipient
            || self.scope.generation == 0
            || self.scope.project.is_empty()
            || self.scope.project.len() > 256
            || self.scope.resource.len() > 1024
            || !self
                .scope
                .project
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || !self
                .scope
                .resource
                .bytes()
                .all(|byte| byte.is_ascii_graphic())
            || !self
                .scope
                .resource
                .starts_with("urn:tixology:managed:resource/")
            || self.permissions.is_empty()
            || self.issued_at >= self.expires_at
        {
            return Err(Error::Claim);
        }
        principal_key(&self.issuer)?;
        principal_key(&self.recipient)?;
        claim_digest(GRANT_DOMAIN, self)
    }
}

impl SignedGrant {
    /// Authenticate this claim. Trust and delegation checks belong to the caller.
    pub fn verify(&self) -> Result<[u8; 32], Error> {
        let digest = self.grant.digest()?;
        verify_digest(&self.grant.issuer, &digest, &self.signature)?;
        Ok(digest)
    }
}

impl Request {
    fn digest(&self) -> Result<[u8; 32], Error> {
        principal_key(&self.actor)?;
        claim_digest(REQUEST_DOMAIN, self)
    }
}

impl SignedRequest {
    /// Authenticate the actor and request binding.
    pub fn verify(&self) -> Result<(), Error> {
        verify_digest(
            &self.request.actor,
            &self.request.digest()?,
            &self.signature,
        )
    }
}

pub fn valid_principal(principal: &str) -> bool {
    principal_key(principal).is_ok()
}

pub(super) fn claim_digest(domain: &[u8], claim: &impl Serialize) -> Result<[u8; 32], Error> {
    let canonical = serde_json::to_vec(claim).map_err(|_| Error::Claim)?;
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(canonical);
    Ok(hash.finalize().into())
}

fn canonical_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != 2 * N
        || !value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    {
        return None;
    }
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

fn principal_key(principal: &str) -> Result<VerifyingKey, Error> {
    VerifyingKey::from_bytes(&canonical_hex::<32>(principal).ok_or(Error::Principal)?)
        .map_err(|_| Error::Principal)
}

pub(super) fn verify_digest(
    principal: &str,
    digest: &[u8; 32],
    signature: &str,
) -> Result<(), Error> {
    let signature = canonical_hex::<64>(signature).ok_or(Error::Signature)?;
    let signature = Signature::try_from(signature.as_slice()).map_err(|_| Error::Signature)?;
    principal_key(principal)?
        .verify_raw(digest, &signature)
        .map_err(|_| Error::Signature)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_grant(secret: &str, grant: Grant) -> Result<SignedGrant, Error> {
    let signature = sign_digest(secret, &grant.issuer, &grant.digest()?)?;
    Ok(SignedGrant { grant, signature })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_request(secret: &str, request: Request) -> Result<SignedRequest, Error> {
    let signature = sign_digest(secret, &request.actor, &request.digest()?)?;
    Ok(SignedRequest { request, signature })
}

#[cfg(not(target_arch = "wasm32"))]
pub(super) fn sign_digest(
    secret: &str,
    principal: &str,
    digest: &[u8; 32],
) -> Result<String, Error> {
    let key = crate::signing_key(secret).map_err(|_| Error::Signing)?;
    if key.verifying_key().to_bytes() != principal_key(principal)?.to_bytes() {
        return Err(Error::Signing);
    }
    let mut auxiliary = super::Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Signing)?;
    let signature = key
        .sign_raw(digest, &auxiliary)
        .map_err(|_| Error::Signature)?;
    Ok(hex::encode(signature.to_bytes()))
}
