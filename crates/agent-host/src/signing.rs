use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest};

use crate::{Capacity, Enrollment, Error, Lifecycle, Result};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signed<T> {
    pub value: T,
    pub authorization: SignedRequest,
}

pub(crate) trait Claim: Serialize {
    const DOMAIN: &'static [u8];
    const PERMISSION: Permission;
    fn project(&self) -> &str;
}

impl Claim for Enrollment {
    const DOMAIN: &'static [u8] = b"tixology/agent-host/enrollment/v1\0";
    const PERMISSION: Permission = Permission::DefineCommand;
    fn project(&self) -> &str {
        &self.project
    }
}

impl Claim for Lifecycle {
    const DOMAIN: &'static [u8] = b"tixology/agent-host/lifecycle/v1\0";
    const PERMISSION: Permission = Permission::DefineCommand;
    fn project(&self) -> &str {
        &self.project
    }
}

impl Claim for Capacity {
    const DOMAIN: &'static [u8] = b"tixology/agent-host/capacity/v1\0";
    const PERMISSION: Permission = Permission::Observe;
    fn project(&self) -> &str {
        &self.project
    }
}

pub(crate) fn digest<T: Claim>(value: &T) -> Result<[u8; 32]> {
    let payload = serde_json::to_vec(value).map_err(|_| Error::Encoding)?;
    let mut hash = Sha256::new();
    hash.update(T::DOMAIN);
    hash.update(payload);
    Ok(hash.finalize().into())
}

fn request<T: Claim>(actor: &str, value: &T) -> Result<Request> {
    let mut scope = Sha256::new();
    scope.update(b"tixology/agent-host/project/v1\0");
    scope.update(value.project().as_bytes());
    Ok(Request {
        actor: actor.into(),
        permission: T::PERMISSION,
        grant_digest: scope.finalize().into(),
        envelope_digest: digest(value)?,
    })
}

pub(crate) fn verify<T: Claim>(record: &Signed<T>, actor: &str) -> Result<()> {
    if record.authorization.request != request(actor, &record.value)? {
        return Err(Error::Signature);
    }
    record.authorization.verify().map_err(|_| Error::Signature)
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn sign<T: Claim>(secret: &str, value: T) -> Result<Signed<T>> {
    let actor = tixology_identity::public_key(secret).map_err(|_| Error::Signature)?;
    let authorization =
        tixology_identity::managed_authority::sign_request(secret, request(&actor, &value)?)
            .map_err(|_| Error::Signature)?;
    Ok(Signed {
        value,
        authorization,
    })
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_enrollment(secret: &str, value: Enrollment) -> Result<Signed<Enrollment>> {
    sign(secret, value)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_lifecycle(secret: &str, value: Lifecycle) -> Result<Signed<Lifecycle>> {
    sign(secret, value)
}

#[cfg(not(target_arch = "wasm32"))]
pub fn sign_capacity(secret: &str, value: Capacity) -> Result<Signed<Capacity>> {
    sign(secret, value)
}
