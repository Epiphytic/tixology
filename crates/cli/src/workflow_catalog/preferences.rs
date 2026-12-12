use std::{
    collections::BTreeSet,
    env,
    io::{self, Write},
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    CliError, Options, canonical_origin, failure, input_error, scope_config::Checkout, validate_id,
};

use super::{Catalog, Entry, Result, check_path, lock_for_write, read_bounded, save_atomic};

const NAME: &str = "workflow-preferences.json";
const FORMAT_VERSION: u32 = 1;
const MAX_BYTES: usize = 1024 * 1024;

pub(super) struct Target {
    origin: String,
    project: String,
}

impl Target {
    pub(super) fn resolve(options: &Options) -> Result<Self> {
        if options.site.is_some() {
            return Err(invalid(
                "clear --site or TIXOLOGY_SITE and use --origin and --project or a Git scope",
            ));
        }
        let cwd = env::current_dir().map_err(failure)?;
        if let Some(checkout) = Checkout::discover(&cwd)?
            && let Some(binding) = checkout.trace_binding()?
        {
            binding.check_target(options)?;
            return Ok(Self {
                origin: binding.origin,
                project: binding.project,
            });
        }
        let (Some(origin), Some(project)) = (&options.origin, &options.project) else {
            return Err(invalid(
                "provide --origin and --project or use an enrolled Git scope",
            ));
        };
        let (origin, _) = canonical_origin(origin).map_err(input_error)?;
        validate_id(project).map_err(input_error)?;
        Ok(Self {
            origin: origin.to_owned(),
            project: project.clone(),
        })
    }

    fn matches(&self, selection: &Selection) -> bool {
        selection.origin == self.origin && selection.project == self.project
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Preferences {
    format_version: u32,
    selections: Vec<Selection>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Selection {
    origin: String,
    project: String,
    iri: String,
    version: String,
    digest: String,
}

impl Selection {
    fn key(&self) -> (&str, &str, &str) {
        (&self.origin, &self.project, &self.iri)
    }
}

impl Preferences {
    fn read(path: &Path) -> Result<Self> {
        let Some(bytes) = read_bounded(path, MAX_BYTES, "preferences")? else {
            return Ok(Self {
                format_version: FORMAT_VERSION,
                selections: Vec::new(),
            });
        };
        let preferences: Self =
            serde_json::from_slice(&bytes).map_err(|_| invalid("malformed preferences"))?;
        if preferences.format_version != FORMAT_VERSION {
            return Err(invalid("unsupported format version"));
        }

        Ok(preferences)
    }

    fn validate(&self, catalog: &Catalog, target: &Target) -> Result<()> {
        let mut keys = BTreeSet::new();
        for selection in &self.selections {
            let (origin, _) = canonical_origin(&selection.origin).map_err(input_error)?;
            if origin != selection.origin {
                return Err(invalid("selection requires a canonical origin"));
            }
            validate_id(&selection.project).map_err(input_error)?;
            if !keys.insert(selection.key()) {
                return Err(invalid(
                    "duplicate selection for origin, project and workflow IRI",
                ));
            }
            if !target.matches(selection) {
                continue;
            }
            let entry = installed(catalog, &selection.iri, &selection.version)?;
            if selection.digest != entry.digest {
                return Err(invalid(format!(
                    "selection digest does not match installed workflow {} version {}",
                    selection.iri, selection.version
                )));
            }
        }
        Ok(())
    }

    fn select(&mut self, target: &Target, entry: &Entry) -> bool {
        let selection = Selection {
            origin: target.origin.clone(),
            project: target.project.clone(),
            iri: entry.id.clone(),
            version: entry.version.clone(),
            digest: entry.digest.clone(),
        };
        if let Some(current) = self
            .selections
            .iter_mut()
            .find(|current| current.key() == selection.key())
        {
            if *current == selection {
                return false;
            }
            *current = selection;
        } else {
            self.selections.push(selection);
        }
        true
    }

    fn save(&self, directory: &Path, path: &Path) -> Result<()> {
        let bytes = serde_json::to_vec(self).map_err(failure)?;
        if bytes.len() > MAX_BYTES {
            return Err(invalid("file exceeds the size limit"));
        }
        save_atomic(directory, path, ".workflow-preferences.stage-", &bytes)
    }

    fn print(&self, target: &Target) -> Result<()> {
        let selections: Vec<_> = self
            .selections
            .iter()
            .filter(|selection| target.matches(selection))
            .map(|selection| {
                json!({
                    "iri": selection.iri,
                    "version": selection.version,
                    "digest": selection.digest,
                })
            })
            .collect();
        writeln!(
            io::stdout().lock(),
            "{}",
            json!({
                "scope": "local",
                "origin": target.origin,
                "project": target.project,
                "selections": selections,
            })
        )
        .map_err(failure)
    }
}

fn invalid(message: impl std::fmt::Display) -> CliError {
    input_error(format!("workflow preferences: {message}"))
}

fn installed<'a>(catalog: &'a Catalog, iri: &str, version: &str) -> Result<&'a Entry> {
    catalog
        .entries
        .iter()
        .find(|entry| entry.id == iri && entry.version == version)
        .ok_or_else(|| invalid(format!("workflow {iri} version {version} is not installed")))
}

pub(super) fn run(
    directory: &Path,
    target: Target,
    choice: Option<(&str, &str)>,
    read_catalog: impl Fn() -> Result<Catalog>,
) -> Result<()> {
    let path = directory.join(NAME);
    let preferences = if let Some((iri, version)) = choice {
        installed(&read_catalog()?, iri, version)?;
        let lock_path = path.with_extension("json.lock");
        check_path(&lock_path, false)?;
        let _lock = lock_for_write(directory, &path, &lock_path)?;
        let mut preferences = Preferences::read(&path)?;
        // Read the append-only catalog after the preferences snapshot so that
        // newly installed versions pinned by another process are visible.
        let catalog = read_catalog()?;
        let changed = preferences.select(&target, installed(&catalog, iri, version)?);
        preferences.validate(&catalog, &target)?;
        if changed {
            preferences.save(directory, &path)?;
        }
        preferences
    } else {
        let preferences = Preferences::read(&path)?;
        preferences.validate(&read_catalog()?, &target)?;
        preferences
    };
    preferences.print(&target)
}

pub(super) fn export(
    directory: &Path,
    target: &Target,
    iri: &str,
    read_catalog: impl FnOnce() -> Result<Catalog>,
) -> Result<()> {
    let preferences = Preferences::read(&directory.join(NAME))?;
    let catalog = read_catalog()?;
    preferences.validate(&catalog, target)?;
    let selection = preferences
        .selections
        .iter()
        .find(|selection| target.matches(selection) && selection.iri == iri)
        .ok_or_else(|| invalid(format!("no local selection for workflow {iri}")))?;
    let source = &installed(&catalog, iri, &selection.version)?.source;
    io::stdout()
        .lock()
        .write_all(source.as_bytes())
        .map_err(failure)
}
