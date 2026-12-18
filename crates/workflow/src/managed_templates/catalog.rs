use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{Id, Patch, ResolveError, Version};

pub const MAX_TEMPLATES: usize = 128;
pub const MAX_TEMPLATE_DEPTH: usize = 16;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Template {
    pub version: Version,
    pub parent: Option<Version>,
    pub patch: Patch,
}

pub struct Catalog {
    pub(super) project: Id,
    templates: BTreeMap<Version, Template>,
}

impl Catalog {
    pub fn new(project: Id, templates: Vec<Template>) -> Result<Self, ResolveError> {
        if !(1..=MAX_TEMPLATES).contains(&templates.len()) {
            return Err(ResolveError::Limit);
        }
        let mut indexed = BTreeMap::new();
        for template in templates {
            super::resolve::validate_patch(&template.patch)?;
            if indexed.insert(template.version.clone(), template).is_some() {
                return Err(ResolveError::DuplicateVersion);
            }
        }
        let catalog = Self {
            project,
            templates: indexed,
        };
        for version in catalog.templates.keys() {
            catalog.lineage(version)?;
        }
        Ok(catalog)
    }

    pub(super) fn lineage(&self, version: &Version) -> Result<Vec<&Template>, ResolveError> {
        let mut lineage = Vec::new();
        let mut seen = BTreeSet::new();
        let mut next = Some(version);
        while let Some(version) = next {
            if !seen.insert(version) {
                return Err(ResolveError::Cycle);
            }
            if lineage.len() >= MAX_TEMPLATE_DEPTH {
                return Err(ResolveError::Limit);
            }
            let template = self
                .templates
                .get(version)
                .ok_or(ResolveError::MissingTemplate)?;
            lineage.push(template);
            next = template.parent.as_ref();
        }
        lineage.reverse();
        Ok(lineage)
    }
}
