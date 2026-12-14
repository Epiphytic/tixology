use sha2::Digest;

use super::{
    Encoder, Error, Field, GateRules, Layer, MAX_AFFECTED, RepoPatch, ResolvedPolicy, Rule,
};
use crate::quality::Pin;

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WorkPin {
    pub ticket: String,
    pub revision: u64,
    pub policy: Pin,
    pub workflow: Pin,
    pub artifact: Pin,
    pub head: Pin,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Target {
    pub project: String,
    pub ticket: String,
    pub revision: u64,
    pub proposer: Pin,
    pub workflow: Pin,
    pub artifact_event: Pin,
    pub repository: String,
    pub base: String,
    pub head: String,
    pub operation: String,
    pub environment: String,
}

impl Target {
    fn encode(&self, encoder: &mut Encoder) {
        for value in [
            &self.project,
            &self.ticket,
            &self.repository,
            &self.base,
            &self.head,
            &self.operation,
            &self.environment,
        ] {
            encoder.bytes(value.as_bytes());
        }
        encoder.0.update(self.revision.to_be_bytes());
        encoder.pin(self.proposer);
        encoder.pin(self.workflow);
        encoder.pin(self.artifact_event);
    }

    fn validate(&self) -> bool {
        [
            &self.project,
            &self.ticket,
            &self.repository,
            &self.operation,
            &self.environment,
        ]
        .into_iter()
        .all(|part| token(part))
            && self.revision > 0
            && self.base.len() == self.head.len()
            && [&self.base, &self.head].into_iter().all(|commit| {
                matches!(commit.len(), 40 | 64)
                    && commit
                        .bytes()
                        .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            })
    }
}

pub(super) fn token(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChangeKind {
    Amendment,
    RecoverKey {
        principal: Pin,
        revoked_key: Pin,
        replacement_key: Pin,
    },
    Migrate {
        from_policy: Pin,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Proposal {
    pub target: Target,
    pub kind: ChangeKind,
    pub activate_at: i64,
    pub affected: Vec<WorkPin>,
    pub repository_patch: Option<RepoPatch>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SettingChange {
    pub field: Field,
    pub previous: Option<Rule>,
    pub proposed: Option<Rule>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SemanticDiff {
    pub settings: Vec<SettingChange>,
    /// Full ordered sources, including delegated settings and mandatory limits.
    pub previous_layers: Vec<Layer>,
    pub proposed_layers: Vec<Layer>,
    pub previous_mandatory: GateRules,
    pub proposed_mandatory: GateRules,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Change {
    pub(super) old: Pin,
    pub(super) proposed: Pin,
    pub(super) request: Proposal,
    diff: SemanticDiff,
    digest: Pin,
}

impl Change {
    pub fn new(
        active: &ResolvedPolicy,
        proposed: &ResolvedPolicy,
        mut request: Proposal,
    ) -> Result<Self, Error> {
        if request.affected.len() > MAX_AFFECTED {
            return Err(Error::Limit);
        }
        if request.activate_at < 0
            || !request.target.validate()
            || request
                .affected
                .iter()
                .any(|work| work.revision == 0 || !token(&work.ticket))
        {
            return Err(Error::WrongScope);
        }
        request.affected.sort_unstable();
        if request
            .affected
            .windows(2)
            .any(|pair| pair[0].ticket == pair[1].ticket)
        {
            return Err(Error::WrongScope);
        }

        match request.kind {
            ChangeKind::Amendment if active.digest() == proposed.digest() => {
                return Err(Error::Unchanged);
            }
            ChangeKind::RecoverKey {
                principal,
                revoked_key,
                replacement_key,
            } => {
                validate_recovery(active, proposed, principal, revoked_key, replacement_key)?;
            }
            ChangeKind::Migrate { from_policy } => {
                if active.digest() != proposed.digest()
                    || from_policy == proposed.digest()
                    || request.repository_patch.is_some()
                    || request.affected.is_empty()
                    || request.affected.iter().any(|work| {
                        work.policy != from_policy || work.workflow != request.target.workflow
                    })
                {
                    return Err(Error::Migration);
                }
            }
            ChangeKind::Amendment => {}
        }
        check_source_changes(active, proposed)?;
        if let Some(patch) = &request.repository_patch {
            let (before, after) = patch.sources();
            if !active.layers.iter().any(|layer| {
                layer.source == before
                    && proposed
                        .layers
                        .iter()
                        .any(|new| new.level == layer.level && new.source == after)
            }) {
                return Err(Error::ChecksumConflict);
            }
        }

        let fields: std::collections::BTreeSet<_> = active
            .settings
            .keys()
            .chain(proposed.settings.keys())
            .copied()
            .collect();
        let diff = SemanticDiff {
            settings: fields
                .into_iter()
                .filter_map(|field| {
                    let previous = active.settings.get(&field).map(|(_, _, rule)| rule);
                    let replacement = proposed.settings.get(&field).map(|(_, _, rule)| rule);
                    (previous != replacement).then(|| SettingChange {
                        field,
                        previous: previous.cloned(),
                        proposed: replacement.cloned(),
                    })
                })
                .collect(),
            previous_layers: active.layers.clone(),
            proposed_layers: proposed.layers.clone(),
            previous_mandatory: active.mandatory.clone(),
            proposed_mandatory: proposed.mandatory.clone(),
        };
        let old = active.digest();
        let proposed = proposed.digest();
        let digest = change_digest(old, proposed, &request);
        Ok(Self {
            old,
            proposed,
            request,
            diff,
            digest,
        })
    }

    pub fn digest(&self) -> Pin {
        self.digest
    }
    pub fn old_digest(&self) -> Pin {
        self.old
    }
    pub fn proposed_digest(&self) -> Pin {
        self.proposed
    }
    pub fn semantic_diff(&self) -> &SemanticDiff {
        &self.diff
    }
    pub fn proposal(&self) -> &Proposal {
        &self.request
    }
}

fn check_source_changes(active: &ResolvedPolicy, proposed: &ResolvedPolicy) -> Result<(), Error> {
    for (before, after) in active.layers.iter().zip(&proposed.layers) {
        if before.rules == after.rules
            && before.delegate == after.delegate
            && before.mandatory == after.mandatory
        {
            continue;
        }
        if before.source.revision == after.source.revision {
            return Err(Error::RevisionConflict);
        }
        if before.source.checksum == after.source.checksum {
            return Err(Error::ChecksumConflict);
        }
    }
    Ok(())
}

fn validate_recovery(
    active: &ResolvedPolicy,
    proposed: &ResolvedPolicy,
    principal: Pin,
    revoked: Pin,
    replacement: Pin,
) -> Result<(), Error> {
    let mut expected = active.governors().clone();
    let keys = expected
        .ordinary
        .get_mut(&principal)
        .ok_or(Error::Recovery)?;
    if revoked == replacement
        || !keys.remove(&revoked)
        || !keys.insert(replacement)
        || &expected != proposed.governors()
    {
        return Err(Error::Recovery);
    }
    let mut layers = active.layers.clone();
    let (level, _) = active.source(Field::Governance).ok_or(Error::Recovery)?;
    let index = level as usize;
    let replacement_source = proposed.layers.get(index).ok_or(Error::Recovery)?.source;
    layers[index].source = replacement_source;
    layers[index]
        .rules
        .insert(Field::Governance, Rule::Governance(expected));
    if layers != proposed.layers {
        return Err(Error::Recovery);
    }
    Ok(())
}

fn change_digest(old: Pin, proposed: Pin, request: &Proposal) -> Pin {
    let mut digest = Encoder::new(b"tixology-policy-change-v1\0");
    digest.pin(old);
    digest.pin(proposed);
    request.target.encode(&mut digest);
    match request.kind {
        ChangeKind::Amendment => digest.byte(0),
        ChangeKind::RecoverKey {
            principal,
            revoked_key,
            replacement_key,
        } => {
            digest.byte(1);
            digest.pin(principal);
            digest.pin(revoked_key);
            digest.pin(replacement_key);
        }
        ChangeKind::Migrate { from_policy } => {
            digest.byte(2);
            digest.pin(from_policy);
        }
    }
    digest.0.update(request.activate_at.to_be_bytes());
    digest.length(request.affected.len());
    for work in &request.affected {
        digest.bytes(work.ticket.as_bytes());
        digest.0.update(work.revision.to_be_bytes());
        for pin in [work.policy, work.workflow, work.artifact, work.head] {
            digest.pin(pin);
        }
    }
    if let Some(patch) = &request.repository_patch {
        digest.byte(1);
        digest.pin(patch.digest());
    } else {
        digest.byte(0);
    }
    digest.finish()
}
