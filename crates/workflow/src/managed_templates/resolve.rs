use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::*;
use crate::budget::{MAX_USAGE, fits};

pub const MAX_CONFIG_BYTES: usize = 65_536;
const DOMAIN: &[u8] = b"tixology:managed:launch-config:v1\0";

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedConfig {
    pub config: LaunchConfig,
    pub provenance: BTreeMap<Field, Source>,
}

impl ResolvedConfig {
    /// Canonical version 1 bytes include launch configuration and provenance.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ResolveError> {
        let bytes = serde_json::to_vec(self).map_err(|_| ResolveError::Snapshot)?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ResolveError::Limit);
        }
        Ok(bytes)
    }

    pub fn digest(&self) -> Result<[u8; 32], ResolveError> {
        Ok(configuration_digest(&self.canonical_bytes()?))
    }
}

/// Restore exact archived bytes against its trusted digest, then revalidate
/// the resulting launch against the current policy for the same host.
pub fn reproduce(
    expected: [u8; 32],
    bytes: &[u8],
    host: &HostPolicy,
) -> Result<ResolvedConfig, ResolveError> {
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ResolveError::Limit);
    }
    if configuration_digest(bytes) != expected {
        return Err(ResolveError::Digest);
    }
    let resolved: ResolvedConfig =
        serde_json::from_slice(bytes).map_err(|_| ResolveError::Snapshot)?;
    if resolved.canonical_bytes()? != bytes {
        return Err(ResolveError::Snapshot);
    }
    resolved.validate(host)?;
    Ok(resolved)
}

fn configuration_digest(bytes: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(DOMAIN);
    hash.update(bytes);
    hash.finalize().into()
}

pub fn resolve(
    catalog: &Catalog,
    host: &HostPolicy,
    request: &ResolveRequest,
) -> Result<ResolvedConfig, ResolveError> {
    if catalog.project != request.project.version.name || host.project != catalog.project {
        return Err(ResolveError::Scope);
    }
    host.validate()?;
    let lineage = catalog.lineage(&request.template)?;
    let mut settings = Patch {
        model: Some(Model::Disabled),
        plugins: Some(BTreeSet::new()),
        startup: Some(Startup::None),
        environment: Some(BTreeMap::new()),
        budget: Some(host.budget),
        idle: Some(Idle::Stop),
        ..Patch::default()
    };
    let mut provenance: BTreeMap<_, _> = Field::ALL
        .into_iter()
        .map(|field| (field, Source::Host(host.version.clone())))
        .collect();
    let mut apply = |source: Source, patch: &Patch| -> Result<(), ResolveError> {
        validate_patch(patch)?;
        host.check_patch(patch)?;
        patch.check_overrides(&source, host)?;
        if let Some(next) = patch.budget
            && !fits(
                settings
                    .budget
                    .ok_or(ResolveError::Missing(Field::Budget))?,
                [0; 3],
                next,
            )
        {
            return Err(ResolveError::BudgetWidened);
        }
        settings.apply(patch, source, &mut provenance);
        Ok(())
    };
    apply(
        Source::Project(request.project.version.clone()),
        &request.project.patch,
    )?;
    if let Some(layer) = &request.workflow {
        apply(Source::Workflow(layer.version.clone()), &layer.patch)?;
    }
    for template in &lineage {
        apply(Source::Template(template.version.clone()), &template.patch)?;
    }
    if let Some(layer) = &request.instance {
        apply(Source::Instance(layer.version.clone()), &layer.patch)?;
    }
    if let Some(layer) = &request.assignment {
        apply(Source::Assignment(layer.version.clone()), &layer.patch)?;
    }

    let resolved = ResolvedConfig {
        config: LaunchConfig {
            identity: request.identity.clone(),
            host: host.version.clone(),
            project: request.project.version.clone(),
            workflow: request.workflow.as_ref().map(|layer| layer.version.clone()),
            templates: lineage
                .iter()
                .map(|template| template.version.clone())
                .collect(),
            instance: request.instance.as_ref().map(|layer| layer.version.clone()),
            assignment: request
                .assignment
                .as_ref()
                .map(|layer| layer.version.clone()),
            runtime: settings
                .runtime
                .ok_or(ResolveError::Missing(Field::Runtime))?,
            model: settings.model.ok_or(ResolveError::Missing(Field::Model))?,
            plugins: settings
                .plugins
                .ok_or(ResolveError::Missing(Field::Plugins))?,
            startup: settings
                .startup
                .ok_or(ResolveError::Missing(Field::Startup))?,
            environment: settings
                .environment
                .ok_or(ResolveError::Missing(Field::Environment))?,
            budget: settings
                .budget
                .ok_or(ResolveError::Missing(Field::Budget))?,
            idle: settings.idle.ok_or(ResolveError::Missing(Field::Idle))?,
        },
        provenance,
    };
    resolved.validate(host)?;
    Ok(resolved)
}

impl Patch {
    fn fields(&self) -> impl Iterator<Item = Field> {
        [
            (Field::Runtime, self.runtime.is_some()),
            (Field::Model, self.model.is_some()),
            (Field::Plugins, self.plugins.is_some()),
            (Field::Startup, self.startup.is_some()),
            (Field::Environment, self.environment.is_some()),
            (Field::Budget, self.budget.is_some()),
            (Field::Idle, self.idle.is_some()),
        ]
        .into_iter()
        .filter_map(|(field, present)| present.then_some(field))
    }

    fn check_overrides(&self, source: &Source, host: &HostPolicy) -> Result<(), ResolveError> {
        for field in self.fields() {
            host.check_override(field, source)?;
        }
        Ok(())
    }

    fn apply(&mut self, patch: &Self, source: Source, provenance: &mut BTreeMap<Field, Source>) {
        for field in patch.fields() {
            provenance.insert(field, source.clone());
            match field {
                Field::Runtime => self.runtime.clone_from(&patch.runtime),
                Field::Model => self.model.clone_from(&patch.model),
                Field::Plugins => self.plugins.clone_from(&patch.plugins),
                Field::Startup => self.startup.clone_from(&patch.startup),
                Field::Environment => self.environment.clone_from(&patch.environment),
                Field::Budget => self.budget = patch.budget,
                Field::Idle => self.idle = patch.idle,
            }
        }
    }
}

pub(super) fn validate_patch(patch: &Patch) -> Result<(), ResolveError> {
    if patch
        .plugins
        .as_ref()
        .is_some_and(|refs| refs.len() > MAX_REFERENCES)
        || patch
            .environment
            .as_ref()
            .is_some_and(|refs| refs.len() > MAX_REFERENCES)
    {
        return Err(ResolveError::Limit);
    }
    if let Some(Runtime::Agent(reference) | Runtime::Service(reference)) = &patch.runtime {
        validate_artifact(reference, Field::Runtime)?;
    }
    if let Some(Model::Selected(reference)) = &patch.model {
        validate_artifact(reference, Field::Model)?;
    }
    if let Some(Startup::Artifact(reference)) = &patch.startup {
        validate_artifact(reference, Field::Startup)?;
    }
    if let Some(references) = &patch.plugins {
        let mut names = BTreeSet::new();
        for reference in references {
            validate_artifact(reference, Field::Plugins)?;
            if !names.insert(&reference.name) {
                return Err(ResolveError::Conflict(Field::Plugins));
            }
        }
    }
    if patch
        .environment
        .as_ref()
        .is_some_and(|references| !references.keys().all(valid_env_key))
    {
        return Err(ResolveError::Conflict(Field::Environment));
    }
    if patch
        .budget
        .is_some_and(|usage| usage.into_iter().any(|amount| amount > MAX_USAGE))
    {
        return Err(ResolveError::Conflict(Field::Budget));
    }
    if matches!(patch.idle, Some(Idle::Standby { seconds }) if !(1..=MAX_IDLE_SECONDS).contains(&seconds))
    {
        return Err(ResolveError::Conflict(Field::Idle));
    }
    Ok(())
}

fn validate_artifact(reference: &ArtifactRef, field: Field) -> Result<(), ResolveError> {
    if reference.sha256 == [0; 32] {
        return Err(ResolveError::Conflict(field));
    }
    Ok(())
}

fn valid_env_key(key: &Id) -> bool {
    let mut bytes = key.as_str().bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_uppercase() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

impl ResolvedConfig {
    fn validate(&self, host: &HostPolicy) -> Result<(), ResolveError> {
        let config = &self.config;
        if config.project.name != host.project || config.host.name != host.version.name {
            return Err(ResolveError::Scope);
        }
        if !(1..=MAX_TEMPLATE_DEPTH).contains(&config.templates.len())
            || config.templates.iter().collect::<BTreeSet<_>>().len() != config.templates.len()
            || self.provenance.len() != Field::ALL.len()
        {
            return Err(ResolveError::Snapshot);
        }
        for (&field, source) in &self.provenance {
            if !config.matches_source(field, source) {
                return Err(ResolveError::Snapshot);
            }
            host.check_override(field, source)?;
        }
        host.validate()?;
        let patch = config.patch();
        validate_patch(&patch)?;
        host.check_patch(&patch)?;
        config.validate_identity()
    }
}

impl LaunchConfig {
    fn matches_source(&self, field: Field, source: &Source) -> bool {
        match source {
            Source::Host(version) => *version == self.host && field != Field::Runtime,
            Source::Project(version) => *version == self.project,
            Source::Workflow(version) => self.workflow.as_ref() == Some(version),
            Source::Template(version) => self.templates.contains(version),
            Source::Instance(version) => self.instance.as_ref() == Some(version),
            Source::Assignment(version) => self.assignment.as_ref() == Some(version),
        }
    }

    fn validate_identity(&self) -> Result<(), ResolveError> {
        let is_service = matches!(self.identity, Identity::Service { .. });
        if is_service != matches!(self.runtime, Runtime::Service(_)) {
            return Err(ResolveError::Conflict(Field::Runtime));
        }
        if is_service != (self.model == Model::Disabled) {
            return Err(ResolveError::Conflict(Field::Model));
        }
        if let Identity::Ephemeral { assignment, .. } = &self.identity {
            if self.assignment.as_ref() != Some(assignment) {
                return Err(ResolveError::Assignment);
            }
            if self.idle != Idle::Stop {
                return Err(ResolveError::Conflict(Field::Idle));
            }
        }
        Ok(())
    }

    fn patch(&self) -> Patch {
        Patch {
            runtime: Some(self.runtime.clone()),
            model: Some(self.model.clone()),
            plugins: Some(self.plugins.clone()),
            startup: Some(self.startup.clone()),
            environment: Some(self.environment.clone()),
            budget: Some(self.budget),
            idle: Some(self.idle),
        }
    }
}

impl HostPolicy {
    fn validate(&self) -> Result<(), ResolveError> {
        if [
            self.runtimes.len(),
            self.models.len(),
            self.plugins.len(),
            self.startup.len(),
            self.environment.len(),
        ]
        .into_iter()
        .any(|size| size > MAX_POLICY_REFERENCES)
            || self
                .environment
                .values()
                .any(|refs| refs.len() > MAX_POLICY_REFERENCES)
        {
            return Err(ResolveError::Limit);
        }
        if self.max_idle_seconds > MAX_IDLE_SECONDS {
            return Err(ResolveError::HostPolicy(Field::Idle));
        }
        if self.budget.into_iter().any(|amount| amount > MAX_USAGE) {
            return Err(ResolveError::HostPolicy(Field::Budget));
        }
        Ok(())
    }

    fn check_override(&self, field: Field, source: &Source) -> Result<(), ResolveError> {
        let allowed = match source {
            Source::Instance(_) => self.instance_overrides.contains(&field),
            Source::Assignment(_) => self.assignment_overrides.contains(&field),
            _ => true,
        };
        if allowed {
            Ok(())
        } else {
            Err(ResolveError::Unauthorized(field))
        }
    }

    fn check_patch(&self, patch: &Patch) -> Result<(), ResolveError> {
        if patch
            .runtime
            .as_ref()
            .is_some_and(|value| !self.runtimes.contains(value))
        {
            return Err(ResolveError::HostPolicy(Field::Runtime));
        }
        if matches!(&patch.model, Some(Model::Selected(value)) if !self.models.contains(value)) {
            return Err(ResolveError::HostPolicy(Field::Model));
        }
        if patch
            .plugins
            .as_ref()
            .is_some_and(|values| !values.is_subset(&self.plugins))
        {
            return Err(ResolveError::HostPolicy(Field::Plugins));
        }
        if matches!(&patch.startup, Some(Startup::Artifact(value)) if !self.startup.contains(value))
        {
            return Err(ResolveError::HostPolicy(Field::Startup));
        }
        if patch.environment.as_ref().is_some_and(|values| {
            values.iter().any(|(key, version)| {
                !self
                    .environment
                    .get(key)
                    .is_some_and(|allowed| allowed.contains(version))
            })
        }) {
            return Err(ResolveError::HostPolicy(Field::Environment));
        }
        if patch
            .budget
            .is_some_and(|value| !fits(self.budget, [0; 3], value))
        {
            return Err(ResolveError::HostPolicy(Field::Budget));
        }
        if matches!(patch.idle, Some(Idle::Standby { seconds }) if seconds > self.max_idle_seconds)
        {
            return Err(ResolveError::HostPolicy(Field::Idle));
        }
        Ok(())
    }
}
