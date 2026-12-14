use std::collections::BTreeSet;

use tixology_identity::evidence::{
    Authority, Decision, DecisionContext, Scope, Subject, SubjectDigest, verify_decision,
};

use super::{
    Change, ChangeKind, Emergency, Error, MAX_KEYS, ResolvedPolicy, Target, WorkPin, checksum,
};
use crate::quality::Pin;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Purpose {
    Governance,
    Recovery,
}

#[derive(Clone, Debug)]
pub struct Grant {
    pub id: Pin,
    pub principal: Pin,
    pub key: Pin,
    pub purpose: Purpose,
    pub project: String,
    pub workflow: Pin,
    pub valid_from: i64,
    pub valid_until: i64,
}

/// Trusted current target, grants and revocation facts, read immediately before use.
pub struct LiveVoting<'a> {
    pub target: &'a Target,
    pub grants: &'a [Grant],
    pub emergency: &'a Emergency,
    pub now: i64,
}

pub struct Vote<'a> {
    pub grant: Pin,
    pub envelope: &'a [u8],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Receipt {
    pub change: Pin,
    pub old_policy: Pin,
    pub proposed_policy: Pin,
    pub activated_at: i64,
    pub verified_votes: Vec<(Pin, Pin)>,
}

fn hex(pin: Pin) -> String {
    use std::fmt::Write;
    let mut output = String::with_capacity(pin.len() * 2);
    for byte in pin {
        write!(output, "{byte:02x}").expect("writing to a String");
    }
    output
}

fn check_current(
    active: &ResolvedPolicy,
    change: &Change,
    live: &LiveVoting<'_>,
) -> Result<(), Error> {
    if change.old != active.digest() {
        return Err(Error::StalePolicy);
    }
    if &change.request.target != live.target {
        return Err(Error::WrongScope);
    }
    if live.emergency.suspended {
        return Err(Error::Suspension);
    }
    if live.grants.len() > MAX_KEYS {
        return Err(Error::Limit);
    }
    Ok(())
}

/// Derive the E1 authority from the active policy and a currently enrolled grant.
pub fn vote_authority(
    active: &ResolvedPolicy,
    change: &Change,
    live: &LiveVoting<'_>,
    id: Pin,
) -> Result<Authority, Error> {
    check_current(active, change, live)?;
    let mut matches = live.grants.iter().filter(|grant| grant.id == id);
    let grant = matches.next().ok_or(Error::MissingGrant)?;
    if matches.next().is_some() {
        return Err(Error::MissingGrant);
    }
    let current = active.governors();
    let (actors, purpose, action) = match change.request.kind {
        ChangeKind::Amendment => (&current.ordinary, Purpose::Governance, "policy-amendment"),
        ChangeKind::Migrate { .. } => (&current.ordinary, Purpose::Governance, "policy-migration"),
        ChangeKind::RecoverKey { .. } => {
            (&current.recovery, Purpose::Recovery, "policy-key-recovery")
        }
    };
    if grant.principal == live.target.proposer
        || grant.purpose != purpose
        || grant.project != live.target.project
        || grant.workflow != live.target.workflow
        || !actors
            .get(&grant.principal)
            .is_some_and(|keys| keys.contains(&grant.key))
        || !(grant.valid_from..grant.valid_until).contains(&live.now)
    {
        return Err(Error::MissingGrant);
    }
    live.emergency.check(grant.key, grant.id)?;
    let target = &change.request.target;
    Ok(Authority {
        subject: Subject {
            name: "tixology-policy-change".into(),
            digest: SubjectDigest {
                sha256: hex(change.digest()),
            },
        },
        scope: Scope {
            context: DecisionContext {
                project: target.project.clone(),
                workflow_digest: hex(target.workflow),
                policy_digest: hex(active.digest()),
                ticket: target.ticket.clone(),
                revision: target.revision,
                artifact_event: hex(target.artifact_event),
                repository: target.repository.clone(),
                base: target.base.clone(),
                head: target.head.clone(),
                action: action.into(),
                operation_id: target.operation.clone(),
                environment: target.environment.clone(),
            },
            grant: hex(grant.id),
            upstream_receipt_digest: Some(hex(change.digest())),
        },
        signer: hex(grant.key),
        provider_version: "tixology-governance-v1".into(),
        valid_from: grant.valid_from,
        valid_until: grant.valid_until,
    })
}

fn approve(
    active: &ResolvedPolicy,
    change: &Change,
    live: &LiveVoting<'_>,
    votes: &[Vote<'_>],
) -> Result<Receipt, Error> {
    check_current(active, change, live)?;
    if votes.len() > MAX_KEYS {
        return Err(Error::Limit);
    }
    if live.now < change.request.activate_at {
        return Err(Error::ActivationTime);
    }
    let governors = active.governors();
    let quorum = match change.request.kind {
        ChangeKind::RecoverKey {
            revoked_key,
            replacement_key,
            ..
        } => {
            if governors.recovery_quorum == 0
                || !live.emergency.revoked_keys.contains(&revoked_key)
                || live.emergency.revoked_keys.contains(&replacement_key)
            {
                return Err(Error::Recovery);
            }
            governors.recovery_quorum
        }
        _ => governors.quorum,
    };
    let mut principals = BTreeSet::new();
    let mut verified_votes = Vec::with_capacity(votes.len());
    for vote in votes {
        let authority = vote_authority(active, change, live, vote.grant)?;
        let verified =
            verify_decision(vote.envelope, &authority, live.now).map_err(|_| Error::InvalidVote)?;
        let principal = live
            .grants
            .iter()
            .find(|grant| grant.id == vote.grant)
            .ok_or(Error::MissingGrant)?
            .principal;
        if !principals.insert(principal) {
            return Err(Error::DuplicatePrincipal);
        }
        if verified.vote().decision == Decision::Reject {
            return Err(Error::Dissent);
        }
        verified_votes.push((principal, checksum(verified.envelope_bytes())));
    }
    if principals.len() < quorum {
        return Err(Error::Quorum);
    }
    verified_votes.sort_unstable();
    Ok(Receipt {
        change: change.digest(),
        old_policy: active.digest(),
        proposed_policy: change.proposed,
        activated_at: live.now,
        verified_votes,
    })
}

/// Apply an amendment to trusted in-memory state only after checking current signatures.
/// The caller must serialize this operation with persistent policy and grant updates.
pub fn activate(
    active: &mut ResolvedPolicy,
    proposed: ResolvedPolicy,
    change: &Change,
    live: &LiveVoting<'_>,
    votes: &[Vote<'_>],
) -> Result<Receipt, Error> {
    if matches!(change.request.kind, ChangeKind::Migrate { .. }) {
        return Err(Error::Migration);
    }
    if proposed.digest() != change.proposed {
        return Err(Error::StalePolicy);
    }
    let receipt = approve(active, change, live, votes)?;
    *active = proposed;
    Ok(receipt)
}

/// Migrate the exact, complete set of pinned work described by the signed request.
pub fn migrate(
    active: &ResolvedPolicy,
    work: &mut [WorkPin],
    change: &Change,
    live: &LiveVoting<'_>,
    votes: &[Vote<'_>],
) -> Result<Receipt, Error> {
    if !matches!(change.request.kind, ChangeKind::Migrate { .. })
        || work.len() != change.request.affected.len()
    {
        return Err(Error::Migration);
    }
    let mut observed: Vec<_> = work.iter().collect();
    observed.sort_unstable();
    if !observed.into_iter().eq(&change.request.affected) {
        return Err(Error::Migration);
    }
    let receipt = approve(active, change, live, votes)?;
    for record in work {
        record.policy = active.digest();
    }
    Ok(receipt)
}
