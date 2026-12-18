//! Authorization for one exact managed stream, without execution or storage.
//!
//! The host supplies the current trusted policy and authoritative revocations.
//! It restores accepted records before admission and persists new accepted
//! records before acting. Recreating a window is not a safe policy update.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use tixology_identity::managed_authority::{Grant, Request, valid_principal};
pub use tixology_identity::managed_authority::{Permission, Scope, SignedGrant, SignedRequest};

use crate::managed_events::{
    Envelope, EnvelopeKind, RecordOutcome, ReplayError, ReplayWindow, Stream, digest,
};

pub const MAX_CHAIN_DEPTH: usize = 8;
pub const MAX_PRINCIPALS: usize = 256;
pub const MAX_REVOCATIONS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Supervisor,
    Worker,
    Reviewer,
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub key: String,
    pub role: Role,
    pub permissions: BTreeSet<Permission>,
}

pub struct AuthorityPolicy {
    stream: Stream,
    supervisor: String,
    members: BTreeMap<String, Principal>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthorityError {
    Signature,
    Scope,
    Time,
    Issuer,
    Attenuation,
    Cycle,
    Revoked,
    Policy,
    Request,
    Limit,
    Replay(ReplayError),
}

impl AuthorityPolicy {
    pub fn new(
        stream: Stream,
        supervisor: String,
        members: Vec<Principal>,
    ) -> Result<Self, AuthorityError> {
        stream.validate().map_err(AuthorityError::Replay)?;
        if members.len() > MAX_PRINCIPALS {
            return Err(AuthorityError::Limit);
        }
        let mut indexed = BTreeMap::new();
        for principal in members {
            if !valid_principal(&principal.key)
                || (principal.role == Role::Supervisor) != (principal.key == supervisor)
                || indexed.insert(principal.key.clone(), principal).is_some()
            {
                return Err(AuthorityError::Policy);
            }
        }
        if !indexed.contains_key(&supervisor) {
            return Err(AuthorityError::Issuer);
        }
        Ok(Self {
            stream,
            supervisor,
            members: indexed,
        })
    }

    fn allows(&self, principal: &str, granted: &BTreeSet<Permission>) -> bool {
        self.members.get(principal).is_some_and(|member| {
            granted.is_subset(&member.permissions)
                && (member.role != Role::Reviewer
                    || granted.iter().all(|permission| {
                        matches!(
                            permission,
                            Permission::Observe | Permission::Screen | Permission::Transcript
                        )
                    }))
        })
    }
}

/// The command implementation supplies the required permission independently of
/// the request's signed claim.
pub struct Admission<'a> {
    pub permission: Permission,
    pub envelope: &'a Envelope,
    pub payload: &'a [u8],
    pub request: &'a SignedRequest,
    /// Ordered from root grant to leaf grant.
    pub chain: &'a [SignedGrant],
}

/// The host persists this trusted state with its replay journal. A blocked
/// snapshot remains blocked after restart.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationSnapshot {
    grants: BTreeSet<[u8; 32]>,
    principals: BTreeSet<String>,
    blocked: bool,
}

pub struct Authority {
    policy: AuthorityPolicy,
    revocations: RevocationSnapshot,
    replay: ReplayWindow,
}

impl Authority {
    pub fn new(policy: AuthorityPolicy, capacity: usize) -> Result<Self, AuthorityError> {
        let replay =
            ReplayWindow::new(policy.stream.clone(), capacity).map_err(AuthorityError::Replay)?;
        Ok(Self {
            policy,
            replay,
            revocations: RevocationSnapshot {
                grants: BTreeSet::new(),
                principals: BTreeSet::new(),
                blocked: false,
            },
        })
    }

    /// Restore trusted records and revocations alongside the current policy.
    /// Build the replay window from the accepted journal and its original
    /// acceptance times, independently of grants used in the past.
    pub fn from_replay(
        policy: AuthorityPolicy,
        replay: ReplayWindow,
        revocations: RevocationSnapshot,
    ) -> Result<Self, AuthorityError> {
        if replay.stream() != &policy.stream {
            return Err(AuthorityError::Scope);
        }
        if revocations.grants.len() > MAX_REVOCATIONS
            || revocations.principals.len() > MAX_PRINCIPALS
        {
            return Err(AuthorityError::Limit);
        }
        if !revocations
            .principals
            .iter()
            .all(|key| valid_principal(key))
        {
            return Err(AuthorityError::Policy);
        }
        Ok(Self {
            policy,
            revocations,
            replay,
        })
    }

    pub fn revocations(&self) -> &RevocationSnapshot {
        &self.revocations
    }

    pub fn replay(&self) -> &ReplayWindow {
        &self.replay
    }

    /// Apply a trusted grant revocation without resetting command history.
    /// On capacity exhaustion the host must suspend admission until it can
    /// enforce the complete revocation set.
    pub fn revoke(&mut self, grant_digest: [u8; 32]) -> Result<(), AuthorityError> {
        if self.revocations.grants.len() >= MAX_REVOCATIONS
            && !self.revocations.grants.contains(&grant_digest)
        {
            self.revocations.blocked = true;
            return Err(AuthorityError::Limit);
        }
        self.revocations.grants.insert(grant_digest);
        Ok(())
    }

    /// Disable a trusted principal as issuer and recipient for this window.
    pub fn disable_principal(&mut self, principal: &str) -> Result<(), AuthorityError> {
        if !self.policy.members.contains_key(principal) {
            return Err(AuthorityError::Issuer);
        }
        if self.revocations.principals.len() >= MAX_PRINCIPALS
            && !self.revocations.principals.contains(principal)
        {
            self.revocations.blocked = true;
            return Err(AuthorityError::Limit);
        }
        self.revocations.principals.insert(principal.into());
        Ok(())
    }

    pub fn admit(
        &mut self,
        input: Admission<'_>,
        now: u64,
    ) -> Result<RecordOutcome, AuthorityError> {
        if self.revocations.blocked {
            return Err(AuthorityError::Revoked);
        }
        let Admission {
            permission,
            envelope,
            payload,
            request,
            chain,
        } = input;
        if envelope.stream != self.policy.stream {
            return Err(AuthorityError::Scope);
        }
        envelope.validate(payload).map_err(AuthorityError::Replay)?;
        let (leaf, leaf_digest) = self.check_chain(chain, now)?;
        if envelope.expires_at > leaf.expires_at {
            return Err(AuthorityError::Time);
        }
        if envelope.actor != leaf.recipient || !leaf.permissions.contains(&permission) {
            return Err(AuthorityError::Policy);
        }
        if request.request != request_claim(envelope, permission, leaf_digest)? {
            return Err(AuthorityError::Request);
        }
        request.verify().map_err(|_| AuthorityError::Signature)?;
        self.replay
            .record(envelope, payload, now)
            .map_err(AuthorityError::Replay)
    }

    fn check_chain<'a>(
        &self,
        chain: &'a [SignedGrant],
        now: u64,
    ) -> Result<(&'a Grant, [u8; 32]), AuthorityError> {
        if !(1..=MAX_CHAIN_DEPTH).contains(&chain.len()) {
            return Err(AuthorityError::Limit);
        }
        let stream = &self.policy.stream;
        let mut seen = BTreeSet::from([self.policy.supervisor.as_str()]);
        let mut parent: Option<(&Grant, [u8; 32])> = None;
        for record in chain {
            let grant = &record.grant;
            if grant.scope.project != stream.scope
                || grant.scope.resource != stream.subject
                || grant.scope.generation != stream.generation
            {
                return Err(AuthorityError::Scope);
            }
            if !(grant.issued_at..grant.expires_at).contains(&now) {
                return Err(AuthorityError::Time);
            }
            if let Some((previous, digest)) = parent {
                if grant.issuer != previous.recipient || grant.parent != Some(digest) {
                    return Err(AuthorityError::Issuer);
                }
                if !previous.permissions.contains(&Permission::Delegate)
                    || !grant.permissions.is_subset(&previous.permissions)
                    || grant.issued_at < previous.issued_at
                    || grant.expires_at > previous.expires_at
                {
                    return Err(AuthorityError::Attenuation);
                }
            } else if grant.issuer != self.policy.supervisor || grant.parent.is_some() {
                return Err(AuthorityError::Issuer);
            }
            if !seen.insert(&grant.recipient) {
                return Err(AuthorityError::Cycle);
            }
            if self.revocations.principals.contains(&grant.issuer)
                || self.revocations.principals.contains(&grant.recipient)
            {
                return Err(AuthorityError::Revoked);
            }
            if !self.policy.allows(&grant.issuer, &grant.permissions)
                || !self.policy.allows(&grant.recipient, &grant.permissions)
            {
                return Err(AuthorityError::Policy);
            }
            let digest = record.verify().map_err(|_| AuthorityError::Signature)?;
            if self.revocations.grants.contains(&digest) {
                return Err(AuthorityError::Revoked);
            }
            parent = Some((grant, digest));
        }
        parent.ok_or(AuthorityError::Limit)
    }
}

/// Bind one exact version 1 command envelope, including scope, actor,
/// generation, sequence, operation key, payload digest and deadline.
pub fn request_claim(
    envelope: &Envelope,
    permission: Permission,
    grant_digest: [u8; 32],
) -> Result<Request, AuthorityError> {
    if envelope.kind != EnvelopeKind::Command || envelope.version != crate::managed_events::VERSION
    {
        return Err(AuthorityError::Request);
    }
    let canonical = serde_json::to_vec(envelope).map_err(|_| AuthorityError::Request)?;
    Ok(Request {
        actor: envelope.actor.clone(),
        permission,
        grant_digest,
        envelope_digest: digest(&canonical),
    })
}
