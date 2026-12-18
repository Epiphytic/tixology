//! Resolve versioned, secret-free launch descriptions without starting processes.
//!
//! A host supplies trusted policy and assignment records. It separately enforces
//! identity allocation, admission, and the lifecycle of environment references.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use serde::{Deserialize, Serialize};

use crate::budget::Usage;

mod catalog;
mod resolve;
mod wire;

pub use catalog::{Catalog, MAX_TEMPLATE_DEPTH, MAX_TEMPLATES, Template};
pub use resolve::{MAX_CONFIG_BYTES, ResolvedConfig, reproduce, resolve};

pub const MAX_REFERENCES: usize = 32;
pub const MAX_POLICY_REFERENCES: usize = 128;
pub const MAX_IDLE_SECONDS: u64 = 86_400;

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(try_from = "String")]
pub struct Id(String);

impl Id {
    pub fn new(value: &str) -> Result<Self, ResolveError> {
        Self::try_from(value.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Id {
    type Error = ResolveError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        if value.is_empty()
            || value.len() > 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(ResolveError::Id);
        }
        Ok(Self(value))
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Version {
    pub name: Id,
    pub revision: NonZeroU32,
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub name: Id,
    pub sha256: [u8; 32],
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Identity {
    Permanent { name: Id },
    Pooled { pool: Id, member: Id },
    Ephemeral { name: Id, assignment: Version },
    Service { name: Id },
}

#[derive(Clone, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Runtime {
    Agent(ArtifactRef),
    Service(ArtifactRef),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Model {
    Disabled,
    Selected(ArtifactRef),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Startup {
    None,
    Artifact(ArtifactRef),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Idle {
    Stop,
    Standby { seconds: u64 },
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Field {
    Runtime,
    Model,
    Plugins,
    Startup,
    Environment,
    Budget,
    Idle,
}

impl Field {
    const ALL: [Self; 7] = [
        Self::Runtime,
        Self::Model,
        Self::Plugins,
        Self::Startup,
        Self::Environment,
        Self::Budget,
        Self::Idle,
    ];
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Host(Version),
    Project(Version),
    Workflow(Version),
    Template(Version),
    Instance(Version),
    Assignment(Version),
}

/// Plugins and environment references replace the field as a whole when set.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Patch {
    pub runtime: Option<Runtime>,
    pub model: Option<Model>,
    #[serde(default, deserialize_with = "wire::optional_plugins")]
    pub plugins: Option<BTreeSet<ArtifactRef>>,
    pub startup: Option<Startup>,
    #[serde(default, deserialize_with = "wire::optional_environment")]
    pub environment: Option<BTreeMap<Id, Version>>,
    pub budget: Option<Usage>,
    pub idle: Option<Idle>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    pub version: Version,
    pub patch: Patch,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    pub identity: Identity,
    pub project: Layer,
    pub workflow: Option<Layer>,
    pub template: Version,
    pub instance: Option<Layer>,
    pub assignment: Option<Layer>,
}

/// Trusted host restrictions, supplied separately from configuration layers.
#[derive(Clone, Debug)]
pub struct HostPolicy {
    pub project: Id,
    pub version: Version,
    pub runtimes: BTreeSet<Runtime>,
    pub models: BTreeSet<ArtifactRef>,
    pub plugins: BTreeSet<ArtifactRef>,
    pub startup: BTreeSet<ArtifactRef>,
    pub environment: BTreeMap<Id, BTreeSet<Version>>,
    pub budget: Usage,
    pub max_idle_seconds: u64,
    pub instance_overrides: BTreeSet<Field>,
    pub assignment_overrides: BTreeSet<Field>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LaunchConfig {
    pub identity: Identity,
    pub host: Version,
    pub project: Version,
    pub workflow: Option<Version>,
    /// Inheritance from root to selected template.
    pub templates: Vec<Version>,
    pub instance: Option<Version>,
    pub assignment: Option<Version>,
    pub runtime: Runtime,
    pub model: Model,
    pub plugins: BTreeSet<ArtifactRef>,
    pub startup: Startup,
    pub environment: BTreeMap<Id, Version>,
    pub budget: Usage,
    pub idle: Idle,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResolveError {
    Id,
    Scope,
    Limit,
    Cycle,
    MissingTemplate,
    DuplicateVersion,
    Missing(Field),
    Conflict(Field),
    Unauthorized(Field),
    HostPolicy(Field),
    BudgetWidened,
    Assignment,
    Digest,
    Snapshot,
}

impl std::fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "managed template resolution failed: {self:?}")
    }
}

impl std::error::Error for ResolveError {}
