use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_workflow::{
    MAX_SOURCE_BYTES, OFFICIAL_PACKAGE_SOURCES, Package, WORKFLOW_ENGINE_VERSION,
    WORKFLOW_VOCABULARY,
};

use crate::{CliError, Options, failure, init, input_error, read_workflow_source, setup::config};

mod consent;
#[cfg(feature = "workflow-role-preview")]
mod discovery;
mod preferences;
#[cfg(feature = "workflow-role-preview")]
mod rehearsal;
#[cfg(feature = "workflow-role-preview")]
pub(crate) use rehearsal::registry::{Command as RegistryRehearsal, run as rehearse_registry};
#[cfg(feature = "workflow-role-preview")]
mod resolution;

const NAME: &str = "workflow-catalog.json";
const LOCK_NAME: &str = "workflow-catalog.json.lock";
const FORMAT_VERSION: u32 = 1;
const OFFICIAL: &str = "official";
const LOCAL: &str = "local";
const OFFICIAL_WORKFLOW_PREFIX: &str = "https://tixology.dev/workflows/";
const ENGINE_NAMESPACE_PREFIX: &str = "https://tixology.dev/workflow/";
const ATOMIC_STAGE_SUFFIX_LEN: usize = 12;
const MAX_ENTRIES: usize = 32;
const MAX_CATALOG_BYTES: usize = 16 * 1024 * 1024;

type Result<T> = std::result::Result<T, CliError>;

fn parse_source(source: &str) -> Result<Package> {
    if source.len() > MAX_SOURCE_BYTES {
        return Err(invalid("source exceeds the size limit"));
    }
    Package::parse_turtle(source)
        .map_err(|error| invalid(format!("invalid Turtle package: {error}")))
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Install the built-in workflow packages into the local catalog
    Install,
    /// Add a local Turtle package (- for standard input)
    Add { file: PathBuf },
    /// Show the metadata of installed workflow packages
    Inspect,
    /// Describe the bundled preview development and review contracts
    #[cfg(feature = "workflow-role-preview")]
    Discover,
    /// Resolve an offline preview composition to canonical lock bytes on standard output
    #[cfg(feature = "workflow-role-preview")]
    #[command(visible_alias = "lock")]
    Resolve {
        #[arg(required_unless_present = "template")]
        request: Option<PathBuf>,
        /// Print an example request for the bundled preview composition
        #[arg(long, conflicts_with = "request")]
        template: bool,
    },
    /// Verify canonical lock bytes against a preview composition request
    #[cfg(feature = "workflow-role-preview")]
    Verify { request: PathBuf, lock: PathBuf },
    /// Rehearse local qualification, installation, pinning and rollback
    #[cfg(feature = "workflow-role-preview")]
    #[command(subcommand)]
    Rehearse(rehearsal::Command),
    /// Manage local consent for compatible updates from the bundled official inventory
    #[command(subcommand)]
    Consent(consent::Command),
    /// Install compatible bundled updates with stored local consent
    Upgrade {
        /// Report compatibility and eligibility without changing local files
        #[arg(long)]
        preview: bool,
    },
    /// Select an installed workflow version as a local project preference
    Select { iri: String, version: String },
    /// Show the local workflow preferences for the project
    Selected,
    /// Write the exact Turtle source of a local project selection
    Export { iri: String },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    format_version: u32,
    entries: Vec<Entry>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    version: String,
    digest: String,
    engine_version: u32,
    vocabulary: String,
    provenance: String,
    source: String,
}

impl Entry {
    fn parse(source: String, provenance: &str) -> Result<Self> {
        let package = parse_source(&source)?;
        Ok(Self {
            id: package.id().to_owned(),
            version: package.version().to_owned(),
            digest: hex::encode(package.digest()),
            engine_version: WORKFLOW_ENGINE_VERSION,
            vocabulary: WORKFLOW_VOCABULARY.to_owned(),
            provenance: provenance.to_owned(),
            source,
        })
    }

    fn validate_local_id(&self) -> Result<()> {
        if self.id.starts_with(OFFICIAL_WORKFLOW_PREFIX)
            || self.id.starts_with(ENGINE_NAMESPACE_PREFIX)
        {
            return Err(invalid("local workflow IRI uses a reserved namespace"));
        }
        Ok(())
    }

    fn metadata(&self) -> Value {
        json!({
            "id": self.id,
            "version": self.version,
            "digest": self.digest,
            "engine_version": self.engine_version,
            "vocabulary": self.vocabulary,
            "provenance": self.provenance,
        })
    }

    fn validate(&self, official: &[Entry]) -> Result<()> {
        if self.engine_version != WORKFLOW_ENGINE_VERSION || self.vocabulary != WORKFLOW_VOCABULARY
        {
            return Err(invalid("unsupported workflow engine or vocabulary version"));
        }
        let parsed = parse_source(&self.source)?;
        if self.id != parsed.id()
            || self.version != parsed.version()
            || self.digest != hex::encode(parsed.digest())
        {
            return Err(invalid("package metadata does not match its source"));
        }
        match self.provenance.as_str() {
            LOCAL => return self.validate_local_id(),
            OFFICIAL => {}
            _ => return Err(invalid("unsupported package provenance")),
        }
        if !official.iter().any(|entry| entry.id == self.id) {
            return Err(invalid("unknown official workflow IRI"));
        }
        if official.iter().any(|entry| {
            entry.id == self.id && entry.version == self.version && entry.digest != self.digest
        }) {
            return Err(invalid(
                "built-in package digest conflicts with the installed version",
            ));
        }
        Ok(())
    }
}

fn invalid(message: impl std::fmt::Display) -> CliError {
    input_error(format!("workflow catalog: {message}"))
}

fn check_path(path: &Path, directory: bool) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if directory && metadata.is_dir() || !directory && metadata.is_file() => {
            Ok(true)
        }
        Ok(_) => Err(invalid(format!(
            "unexpected file type at {}",
            path.display()
        ))),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(failure(error)),
    }
}

fn read_bounded(path: &Path, limit: usize, label: &str) -> Result<Option<Vec<u8>>> {
    if !check_path(path, false)? {
        return Ok(None);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path).map_err(failure)?;
    let metadata = file.metadata().map_err(failure)?;
    if !metadata.is_file() {
        return Err(invalid(format!("expected a regular {label} file")));
    }
    if metadata.len() > limit as u64 {
        return Err(invalid("file exceeds the size limit"));
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(failure)?;
    if bytes.len() > limit {
        return Err(invalid("file exceeds the size limit"));
    }
    Ok(Some(bytes))
}

fn save_atomic(directory: &Path, path: &Path, prefix: &str, bytes: &[u8]) -> Result<()> {
    save_atomic_staged(directory, path, prefix, bytes, || {})
}

fn save_atomic_staged(
    directory: &Path,
    path: &Path,
    prefix: &str,
    bytes: &[u8],
    after_stage: impl FnOnce(),
) -> Result<()> {
    let mut staged = tempfile::Builder::new()
        .prefix(prefix)
        .rand_bytes(ATOMIC_STAGE_SUFFIX_LEN)
        .tempfile_in(directory)
        .map_err(failure)?;
    staged.write_all(bytes).map_err(failure)?;
    staged.as_file().sync_all().map_err(failure)?;
    after_stage();
    check_path(directory, true)?;
    check_path(path, false)?;
    staged.persist(path).map_err(failure)?;
    #[cfg(unix)]
    fs::File::open(directory)
        .and_then(|dir| dir.sync_all())
        .map_err(failure)?;
    Ok(())
}

impl Catalog {
    fn read(path: &Path, official: &[Entry]) -> Result<Self> {
        Ok(Self::read_file(path, official)?.unwrap_or_else(|| Self {
            format_version: FORMAT_VERSION,
            entries: Vec::new(),
        }))
    }

    fn read_file(path: &Path, official: &[Entry]) -> Result<Option<Self>> {
        let Some(catalog) = Self::read_record(path)? else {
            return Ok(None);
        };
        let mut keys = BTreeSet::new();
        for entry in &catalog.entries {
            entry.validate(official)?;
            if !keys.insert((&entry.id, &entry.version)) {
                return Err(invalid("duplicate workflow IRI and version"));
            }
        }
        Ok(Some(catalog))
    }

    fn read_record(path: &Path) -> Result<Option<Self>> {
        let Some(bytes) = read_bounded(path, MAX_CATALOG_BYTES, "catalog")? else {
            return Ok(None);
        };
        let catalog: Self = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("malformed catalog or unsupported format"))?;
        if catalog.format_version != FORMAT_VERSION {
            return Err(invalid("unsupported format version"));
        }
        if catalog.entries.len() > MAX_ENTRIES {
            return Err(invalid("too many packages"));
        }
        Ok(Some(catalog))
    }

    fn save(&self, directory: &Path, path: &Path) -> Result<()> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(invalid("too many packages"));
        }
        let bytes = serde_json::to_vec(self).map_err(failure)?;
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err(invalid("file exceeds the size limit"));
        }
        save_atomic(directory, path, ".workflow-catalog.stage-", &bytes)
    }

    fn print(&self) -> Result<()> {
        let entries: Vec<_> = self.entries.iter().map(Entry::metadata).collect();
        writeln!(
            io::stdout().lock(),
            "{}",
            json!({
                "format_version": self.format_version,
                "entries": entries,
            })
        )
        .map_err(failure)
    }
}

fn bundled_entries() -> Result<Vec<Entry>> {
    OFFICIAL_PACKAGE_SOURCES
        .iter()
        .map(|source| Entry::parse((*source).to_owned(), OFFICIAL))
        .collect()
}

fn lock_for_write(directory: &Path, path: &Path, lock_path: &Path) -> Result<fs::File> {
    let lock = config::lock(path)?;
    check_path(directory, true)?;
    check_path(lock_path, false)?;
    Ok(lock)
}

pub(crate) fn bootstrap(directory: &Path) -> Result<()> {
    let path = directory.join(NAME);
    let lock_path = directory.join(LOCK_NAME);
    check_path(directory, true)?;
    if check_path(&path, false)? {
        return Ok(());
    }
    check_path(&lock_path, false)?;
    // Init holds its configuration lock. The catalog lock uses try_lock and
    // is released before init accesses credentials or contacts the service.
    let _lock = lock_for_write(directory, &path, &lock_path)?;
    if check_path(&path, false)? {
        return Ok(());
    }

    Catalog {
        format_version: FORMAT_VERSION,
        entries: bundled_entries()?,
    }
    .save(directory, &path)
}

#[cfg(feature = "workflow-role-preview")]
pub(crate) fn offline(command: &Command) -> Option<Result<()>> {
    match command {
        Command::Discover => Some(discovery::run()),
        Command::Resolve {
            request: Some(request),
            ..
        } => Some(resolution::run(request, None)),
        Command::Resolve { request: None, .. } => Some(resolution::print_template()),
        Command::Verify { request, lock } => Some(resolution::run(request, Some(lock))),
        Command::Rehearse(command) => Some(rehearsal::run(command)),
        _ => None,
    }
}

pub(crate) fn run(command: &Command, options: &Options) -> Result<()> {
    let local = if let Command::Add { file } = command {
        let entry = Entry::parse(read_workflow_source(file)?, LOCAL)?;
        entry.validate_local_id()?;
        Some(entry)
    } else {
        None
    };
    let client = init::client_path()
        .ok_or_else(|| input_error("set HOME or an absolute XDG_CONFIG_HOME"))?;
    let directory = client.parent().expect("client path has a directory");
    match command {
        Command::Consent(command) => return consent::run(directory, command),
        Command::Upgrade { preview } => return consent::upgrade(directory, *preview),
        _ => {}
    }
    let path = directory.join(NAME);
    let lock_path = directory.join(LOCK_NAME);
    check_path(directory, true)?;
    check_path(&lock_path, false)?;

    let official = bundled_entries()?;
    match command {
        #[cfg(feature = "workflow-role-preview")]
        Command::Discover
        | Command::Resolve { .. }
        | Command::Verify { .. }
        | Command::Rehearse(_) => {
            unreachable!("offline commands are handled before trace initialization")
        }
        Command::Inspect => return Catalog::read(&path, &official)?.print(),
        Command::Select { .. } | Command::Selected | Command::Export { .. } => {
            let target = preferences::Target::resolve(options)?;
            let choice = match command {
                Command::Select { iri, version } => Some((iri.as_str(), version.as_str())),
                _ => None,
            };
            let read_catalog = || {
                Catalog::read_file(&path, &official)?
                    .ok_or_else(|| invalid("catalog is not installed"))
            };
            if let Command::Export { iri } = command {
                return preferences::export(directory, &target, iri, read_catalog);
            }
            return preferences::run(directory, target, choice, read_catalog);
        }
        Command::Install | Command::Add { .. } => {}
        Command::Consent(_) | Command::Upgrade { .. } => unreachable!(),
    }

    ensure_directory(directory)?;
    check_path(&path, false)?;
    let _lock = lock_for_write(directory, &path, &lock_path)?;
    let mut catalog = Catalog::read(&path, &official)?;
    let before = catalog.entries.len();
    let entries = match local {
        Some(entry) => vec![entry],
        None => official,
    };
    for entry in entries {
        if let Some(existing) = catalog
            .entries
            .iter()
            .find(|existing| existing.id == entry.id && existing.version == entry.version)
        {
            if existing.digest != entry.digest {
                return Err(invalid(
                    "package digest conflicts with the installed version",
                ));
            }
        } else {
            catalog.entries.push(entry);
        }
    }
    if catalog.entries.len() != before {
        catalog.save(directory, &path)?;
    }
    catalog.print()
}

fn ensure_directory(directory: &Path) -> Result<()> {
    if !check_path(directory, true)? {
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(directory).map_err(failure)?;
        check_path(directory, true)?;
    }
    Ok(())
}

pub(crate) use consent::{after_local_init, on_cli_use};
