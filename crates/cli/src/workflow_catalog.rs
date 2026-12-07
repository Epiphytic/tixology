use std::{
    collections::BTreeSet,
    fs::{self, DirBuilder, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use clap::Subcommand;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_workflow::{
    MAX_SOURCE_BYTES, OFFICIAL_PACKAGE_SOURCES, Package, WORKFLOW_ENGINE_VERSION,
    WORKFLOW_VOCABULARY,
};

use crate::{CliError, failure, init, input_error, setup::config};

const NAME: &str = "workflow-catalog.json";
const LOCK_NAME: &str = "workflow-catalog.json.lock";
const FORMAT_VERSION: u32 = 1;
const PROVENANCE: &str = "official";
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

#[derive(Clone, Copy, Subcommand)]
pub(crate) enum Command {
    /// Install the built-in workflow packages into the local catalog
    Install,
    /// Show the metadata of installed workflow packages
    Inspect,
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
    fn parse(source: String) -> Result<Self> {
        let package = parse_source(&source)?;
        Ok(Self {
            id: package.id().to_owned(),
            version: package.version().to_owned(),
            digest: hex::encode(package.digest()),
            engine_version: WORKFLOW_ENGINE_VERSION,
            vocabulary: WORKFLOW_VOCABULARY.to_owned(),
            provenance: PROVENANCE.to_owned(),
            source,
        })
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
        if self.provenance != PROVENANCE {
            return Err(invalid("unsupported package provenance"));
        }
        let parsed = parse_source(&self.source)?;
        if self.id != parsed.id()
            || self.version != parsed.version()
            || self.digest != hex::encode(parsed.digest())
        {
            return Err(invalid("package metadata does not match its source"));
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

impl Catalog {
    fn read(path: &Path, official: &[Entry]) -> Result<Self> {
        if !check_path(path, false)? {
            return Ok(Self {
                format_version: FORMAT_VERSION,
                entries: Vec::new(),
            });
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
            return Err(invalid("expected a regular catalog file"));
        }
        if metadata.len() > MAX_CATALOG_BYTES as u64 {
            return Err(invalid("file exceeds the size limit"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_CATALOG_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(failure)?;
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err(invalid("file exceeds the size limit"));
        }
        let catalog: Self = serde_json::from_slice(&bytes)
            .map_err(|_| invalid("malformed catalog or unsupported format"))?;
        if catalog.format_version != FORMAT_VERSION {
            return Err(invalid("unsupported format version"));
        }
        if catalog.entries.len() > MAX_ENTRIES {
            return Err(invalid("too many packages"));
        }
        let mut keys = BTreeSet::new();
        for entry in &catalog.entries {
            entry.validate(official)?;
            if !keys.insert((&entry.id, &entry.version)) {
                return Err(invalid("duplicate workflow IRI and version"));
            }
        }
        Ok(catalog)
    }

    fn save(&self, directory: &Path, path: &Path) -> Result<()> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(invalid("too many packages"));
        }
        let bytes = serde_json::to_vec(self).map_err(failure)?;
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err(invalid("file exceeds the size limit"));
        }
        let mut staged = tempfile::Builder::new()
            .prefix(".workflow-catalog.stage-")
            .tempfile_in(directory)
            .map_err(failure)?;
        staged.write_all(&bytes).map_err(failure)?;
        staged.as_file().sync_all().map_err(failure)?;
        check_path(directory, true)?;
        check_path(path, false)?;
        staged.persist(path).map_err(failure)?;
        #[cfg(unix)]
        fs::File::open(directory)
            .and_then(|dir| dir.sync_all())
            .map_err(failure)?;
        Ok(())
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
        .map(|source| Entry::parse((*source).to_owned()))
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

pub(crate) fn run(command: Command) -> Result<()> {
    let client = init::client_path()
        .ok_or_else(|| input_error("set HOME or an absolute XDG_CONFIG_HOME"))?;
    let directory = client.parent().expect("client path has a directory");
    let path = directory.join(NAME);
    let lock_path = directory.join(LOCK_NAME);
    let exists = check_path(directory, true)?;
    check_path(&lock_path, false)?;

    let official = bundled_entries()?;
    if matches!(command, Command::Inspect) {
        return Catalog::read(&path, &official)?.print();
    }

    if !exists {
        let mut builder = DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.recursive(true).create(directory).map_err(failure)?;
        check_path(directory, true)?;
    }
    check_path(&path, false)?;
    let _lock = lock_for_write(directory, &path, &lock_path)?;
    let mut catalog = Catalog::read(&path, &official)?;
    let before = catalog.entries.len();
    for entry in official {
        if !catalog
            .entries
            .iter()
            .any(|existing| existing.id == entry.id && existing.version == entry.version)
        {
            catalog.entries.push(entry);
        }
    }
    if catalog.entries.len() != before {
        catalog.save(directory, &path)?;
    }
    catalog.print()
}
