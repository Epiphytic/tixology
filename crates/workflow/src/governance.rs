//! Policy resolution and exact-scope governance for callers with a trusted policy store.
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use sha2::{Digest, Sha256};

use crate::quality::{MAX_SCORE, Pin};

mod patch;
pub use patch::{RepoPatch, RepositoryRevision, checksum};
mod change;
pub use change::{Change, ChangeKind, Proposal, SemanticDiff, SettingChange, Target, WorkPin};
mod pending;
pub(crate) use pending::verified_quality;
pub use pending::{
    Emergency, Execution, ExecutionGrant, PolicySource, RatchetFloorSource, Requirements,
    ReviewedQuality, check_execution, check_execution_with_ratchet, requirements,
};
#[cfg(feature = "governance-signatures")]
mod signed;
#[cfg(feature = "governance-signatures")]
pub use signed::{Grant, LiveVoting, Purpose, Receipt, Vote, activate, migrate, vote_authority};

const MAX_GATES: usize = 64;
const MAX_KEYS: usize = 64;
const MAX_AFFECTED: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Layers,
    Rule,
    Delegation,
    MandatoryGate,
    Limit,
    RevisionConflict,
    ChecksumConflict,
    Patch,
    Unchanged,
    WrongScope,
    StalePolicy,
    Suspension,
    Revoked,
    MissingGrant,
    InvalidVote,
    DuplicatePrincipal,
    Dissent,
    Quorum,
    ActivationTime,
    Recovery,
    Migration,
    MissingGate { gate: Pin, policy: Pin },
    Quality,
    QualityFloor { required: u16, policy: Pin },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Layers => "policy layers are missing or out of order",
            Self::Rule => "invalid policy rule",
            Self::Delegation => "the parent did not delegate this policy setting",
            Self::MandatoryGate => "policy conflicts with an inherited mandatory limit",
            Self::Limit => "governance input exceeds its size limit",
            Self::RevisionConflict => "repository or Tix revision changed",
            Self::ChecksumConflict => "repository or Tix checksum changed",
            Self::Patch => "invalid policy patch",
            Self::Unchanged => "policy proposal has no change",
            Self::WrongScope => "governance request scope differs from current scope",
            Self::StalePolicy => "policy pin changed",
            Self::Suspension => "current emergency suspension holds the operation",
            Self::Revoked => "the key or grant was revoked",
            Self::MissingGrant => "missing current authorized grant",
            Self::InvalidVote => "invalid scoped policy vote",
            Self::DuplicatePrincipal => "this principal already voted",
            Self::Dissent => "a current authorized voter rejected the change",
            Self::Quorum => "independent policy quorum is missing",
            Self::ActivationTime => "policy activation time has not arrived",
            Self::Recovery => {
                "key recovery must only replace the revoked key of an existing principal"
            }
            Self::Migration => "work no longer matches the approved migration",
            Self::MissingGate { .. } => "a required current or pinned gate has not passed",
            Self::Quality => "quality evidence is missing or stale",
            Self::QualityFloor { .. } => "quality evidence is below the effective floor",
        })
    }
}

impl std::error::Error for Error {}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Field {
    Roles,
    Permissions,
    Providers,
    Gates,
    Execution,
    Upgrades,
    Governance,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Level {
    Organization,
    Project,
    Workflow,
    Artifact,
}

const LEVELS: [Level; 4] = [
    Level::Organization,
    Level::Project,
    Level::Workflow,
    Level::Artifact,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    pub revision: Pin,
    pub checksum: Pin,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GateRules {
    pub required: BTreeSet<Pin>,
    pub score_floor: u16,
}

impl GateRules {
    fn combine(&self, other: &Self) -> Self {
        Self {
            required: self.required.union(&other.required).copied().collect(),
            score_floor: self.score_floor.max(other.score_floor),
        }
    }

    fn contains(&self, mandatory: &Self) -> bool {
        self.score_floor >= mandatory.score_floor && mandatory.required.is_subset(&self.required)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.required.len() > MAX_GATES {
            return Err(Error::Limit);
        }
        if self.score_floor > MAX_SCORE {
            return Err(Error::Rule);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Governors {
    /// Stable principal to signing keys. A principal can have overlapping keys during rotation.
    pub ordinary: BTreeMap<Pin, BTreeSet<Pin>>,
    pub recovery: BTreeMap<Pin, BTreeSet<Pin>>,
    pub quorum: usize,
    pub recovery_quorum: usize,
}

impl Governors {
    fn validate(&self) -> Result<(), Error> {
        if self.ordinary.len() > MAX_KEYS || self.recovery.len() > MAX_KEYS {
            return Err(Error::Limit);
        }
        if !(1..=self.ordinary.len()).contains(&self.quorum)
            || !((self.recovery.is_empty() && self.recovery_quorum == 0)
                || (1..=self.recovery.len()).contains(&self.recovery_quorum))
            || self
                .ordinary
                .keys()
                .any(|principal| self.recovery.contains_key(principal))
        {
            return Err(Error::Rule);
        }
        let mut all_keys = BTreeSet::new();
        for keys in self.ordinary.values().chain(self.recovery.values()) {
            if keys.len() > MAX_KEYS {
                return Err(Error::Limit);
            }
            if keys.is_empty() || !keys.iter().all(|key| all_keys.insert(key)) {
                return Err(Error::Rule);
            }
            if all_keys.len() > MAX_KEYS {
                return Err(Error::Limit);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Rule {
    /// Digest of the reviewed role, permission, provider, action or upgrade contract.
    Digest(Pin),
    Gates(GateRules),
    Governance(Governors),
}

impl Rule {
    fn validate(&self, field: Field) -> Result<(), Error> {
        match (field, self) {
            (Field::Gates, Self::Gates(value)) => value.validate(),
            (Field::Governance, Self::Governance(value)) => value.validate(),
            (Field::Gates | Field::Governance, _) => Err(Error::Rule),
            (_, Self::Digest(_)) => Ok(()),
            _ => Err(Error::Rule),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Layer {
    pub level: Level,
    pub source: Source,
    pub rules: BTreeMap<Field, Rule>,
    pub delegate: BTreeSet<Field>,
    pub mandatory: GateRules,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedPolicy {
    layers: Vec<Layer>,
    settings: BTreeMap<Field, (Level, Source, Rule)>,
    mandatory: GateRules,
    digest: Pin,
}

impl ResolvedPolicy {
    pub fn digest(&self) -> Pin {
        self.digest
    }

    pub fn rules(&self) -> impl Iterator<Item = (Field, &Rule)> {
        self.settings
            .iter()
            .map(|(&field, (_, _, rule))| (field, rule))
    }

    pub fn source(&self, field: Field) -> Option<(Level, Source)> {
        self.settings
            .get(&field)
            .map(|(level, source, _)| (*level, *source))
    }

    pub fn gates(&self) -> &GateRules {
        let (_, _, Rule::Gates(value)) = &self.settings[&Field::Gates] else {
            unreachable!()
        };
        value
    }

    pub fn governors(&self) -> &Governors {
        let (_, _, Rule::Governance(value)) = &self.settings[&Field::Governance] else {
            unreachable!()
        };
        value
    }
}

/// Resolve the supplied contiguous prefix of the organization-to-artifact chain.
pub fn resolve(layers: &[Layer]) -> Result<ResolvedPolicy, Error> {
    if layers.is_empty() || layers.len() > LEVELS.len() {
        return Err(Error::Layers);
    }
    let mut settings = BTreeMap::new();
    let mut mandatory = GateRules::default();
    for (index, layer) in layers.iter().enumerate() {
        if layer.level != LEVELS[index] {
            return Err(Error::Layers);
        }
        if index != 0 {
            let parent = &layers[index - 1].delegate;
            if layer.rules.keys().any(|field| !parent.contains(field))
                || !layer.delegate.is_subset(parent)
                || (layer.mandatory != GateRules::default() && !parent.contains(&Field::Gates))
            {
                return Err(Error::Delegation);
            }
        }
        layer.mandatory.validate()?;
        mandatory = mandatory.combine(&layer.mandatory);
        for (field, rule) in &layer.rules {
            rule.validate(*field)?;
            settings.insert(*field, (layer.level, layer.source, rule.clone()));
        }
        let Some((_, _, Rule::Gates(gates))) = settings.get(&Field::Gates) else {
            return Err(Error::Rule);
        };
        if !gates.contains(&mandatory) {
            return Err(Error::MandatoryGate);
        }
        if !settings.contains_key(&Field::Governance) {
            return Err(Error::Rule);
        }
    }
    let mut encoder = Encoder::new(b"tixology-resolved-policy-v1\0");
    encoder.length(layers.len());
    for layer in layers {
        encoder.layer(layer);
    }
    Ok(ResolvedPolicy {
        layers: layers.to_vec(),
        settings,
        mandatory,
        digest: encoder.finish(),
    })
}

struct Encoder(Sha256);

impl Encoder {
    fn new(domain: &[u8]) -> Self {
        let mut digest = Sha256::new();
        digest.update(domain);
        Self(digest)
    }

    fn finish(self) -> Pin {
        self.0.finalize().into()
    }

    fn byte(&mut self, value: u8) {
        self.0.update([value]);
    }

    fn length(&mut self, value: usize) {
        self.0.update((value as u64).to_be_bytes());
    }

    fn pin(&mut self, value: Pin) {
        self.0.update(value);
    }

    fn bytes(&mut self, value: &[u8]) {
        self.length(value.len());
        self.0.update(value);
    }

    fn source(&mut self, source: Source) {
        self.pin(source.revision);
        self.pin(source.checksum);
    }

    fn layer(&mut self, layer: &Layer) {
        self.byte(layer.level as u8);
        self.source(layer.source);
        self.length(layer.rules.len());
        for (&field, rule) in &layer.rules {
            self.byte(field as u8);
            self.rule(rule);
        }
        self.length(layer.delegate.len());
        for &field in &layer.delegate {
            self.byte(field as u8);
        }
        self.gates(&layer.mandatory);
    }

    fn gates(&mut self, rules: &GateRules) {
        self.0.update(rules.score_floor.to_be_bytes());
        self.length(rules.required.len());
        for &gate in &rules.required {
            self.pin(gate);
        }
    }

    fn rule(&mut self, rule: &Rule) {
        match rule {
            Rule::Digest(value) => {
                self.byte(0);
                self.pin(*value);
            }
            Rule::Gates(gates) => {
                self.byte(1);
                self.gates(gates);
            }
            Rule::Governance(governors) => {
                self.byte(2);
                for (quorum, actors) in [
                    (governors.quorum, &governors.ordinary),
                    (governors.recovery_quorum, &governors.recovery),
                ] {
                    self.length(quorum);
                    self.length(actors.len());
                    for (principal, keys) in actors {
                        self.pin(*principal);
                        self.length(keys.len());
                        for &key in keys {
                            self.pin(key);
                        }
                    }
                }
            }
        }
    }
}
