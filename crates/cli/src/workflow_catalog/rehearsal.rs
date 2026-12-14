//! Local rehearsal. This store has no runtime, project or credential integration.

use std::collections::BTreeMap;

use crate::registry_sync::ManifestPin;

pub(super) mod registry;

use super::{
    discovery,
    resolution::{self, Qualified, sha256},
    *,
};

const REHEARSAL_DIR: &str = "workflow-rehearsal";
const STATE: &str = "state.json";
const STAGE_PREFIX: &str = ".state.stage-";
const MAX_QUALIFICATION_BYTES: usize = 128 * 1024;
const MAX_PINS: usize = 1024;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Run boundary fixtures for both gate settings without writing local state
    Qualify { request: PathBuf, lock: PathBuf },
    /// Install an exact reviewed lock and qualification in the local rehearsal store
    Install {
        request: PathBuf,
        lock: PathBuf,
        qualification: PathBuf,
        #[arg(long)]
        expected_lock_digest: String,
        #[arg(long)]
        expected_generation: u64,
    },
    /// Inspect the rehearsal generation, installed locks and pins
    Inspect,
    /// Record an immutable local rehearsal execution pin
    Pin {
        execution: String,
        #[arg(long)]
        expected_generation: u64,
    },
    /// Restore the previous rehearsal lock
    Rollback {
        #[arg(long)]
        expected_generation: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    format_version: u32,
    generation: u64,
    active: Option<String>,
    previous: Option<String>,
    versions: BTreeMap<String, Installed>,
    pins: BTreeMap<String, Pin>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    retired: BTreeSet<String>,
}

#[derive(Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Installed {
    lock: String,
    qualification: String,
    qualification_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    registry: Option<ManifestPin>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    generation: u64,
    lock_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    manifest_digest: Option<String>,
}

impl State {
    fn empty() -> Self {
        Self {
            format_version: 1,
            generation: 0,
            active: None,
            previous: None,
            versions: BTreeMap::new(),
            pins: BTreeMap::new(),
            retired: BTreeSet::new(),
        }
    }

    fn read(directory: &Path) -> Result<Self> {
        if !check_path(directory, true)? {
            return Ok(Self::empty());
        }
        let Some(bytes) =
            read_bounded(&directory.join(STATE), MAX_CATALOG_BYTES, "rehearsal state")?
        else {
            return Ok(Self::empty());
        };
        let state: Self = serde_json::from_slice(&bytes).map_err(invalid)?;
        if state.format_version != 1
            || (state.active.is_none() && state.retired.is_empty())
            || state.retired.len() > MAX_ENTRIES
            || !state
                .retired
                .iter()
                .all(|digest| tixology_identity::evidence::registry::digest(digest))
            || state
                .active
                .as_ref()
                .is_some_and(|active| state.retired.contains(active))
            || state.generation == 0
            || state.active.is_some() && state.active == state.previous
            || state.versions.len() > MAX_ENTRIES
            || state.pins.len() > MAX_PINS
            || state
                .active
                .iter()
                .chain(&state.previous)
                .any(|digest| !state.versions.contains_key(digest))
            || state.pins.values().any(|pin| {
                pin.generation == 0
                    || pin.generation > state.generation
                    || !state
                        .versions
                        .contains_key(pin.manifest_digest.as_ref().unwrap_or(&pin.lock_digest))
            })
        {
            return Err(invalid("invalid rehearsal state"));
        }
        let locks = state
            .versions
            .iter()
            .map(|(id, installed)| Ok((id, installed.check(id)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        for pin in state.pins.values() {
            let id = pin.manifest_digest.as_ref().unwrap_or(&pin.lock_digest);
            if locks[id] != pin.lock_digest {
                return Err(invalid(
                    "rehearsal pin lock does not match its installation",
                ));
            }
        }
        Ok(state)
    }

    fn advance(&mut self, target: String) -> Result<()> {
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("rehearsal generation exhausted"))?;
        if let Some(active) = self.active.replace(target) {
            self.previous = Some(active);
        } else if self.previous.as_ref() == self.active.as_ref() {
            self.previous = None;
        }
        Ok(())
    }

    fn install(&mut self, qualified: Qualified) -> Result<bool> {
        self.install_with_source(qualified, None)
    }

    fn install_with_source(
        &mut self,
        qualified: Qualified,
        registry: Option<ManifestPin>,
    ) -> Result<bool> {
        let digest = registry.as_ref().map_or(qualified.lock_digest, |source| {
            source.manifest_digest.clone()
        });
        self.require_available(&digest)?;
        let installed = Installed {
            lock: qualified.lock,
            qualification_sha256: sha256(qualified.report.as_bytes()),
            qualification: qualified.report,
            registry,
        };
        if let Some(previous) = self.versions.get(&digest) {
            if previous != &installed {
                return Err(invalid("lock already has a different stored qualification"));
            }
            if self.active.as_ref() == Some(&digest) {
                return Ok(false);
            }
        } else {
            if self.versions.len() == MAX_ENTRIES {
                return Err(invalid("too many rehearsal locks"));
            }
            self.versions.insert(digest.clone(), installed);
        }
        self.advance(digest)?;
        Ok(true)
    }

    fn pin(&mut self, id: &str) -> Result<bool> {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(invalid("invalid rehearsal execution ID"));
        }
        let digest = self
            .active
            .as_ref()
            .ok_or_else(|| invalid("no active rehearsal lock"))?;
        self.require_available(digest)?;
        let installed = &self.versions[digest];
        let lock_digest = installed.check(digest)?;
        let manifest_digest = installed
            .registry
            .as_ref()
            .map(|source| source.manifest_digest.clone());
        if let Some(pin) = self.pins.get(id) {
            if pin.lock_digest != lock_digest || pin.manifest_digest != manifest_digest {
                return Err(invalid("rehearsal execution pin is immutable"));
            }
            return Ok(false);
        }
        if self.pins.len() == MAX_PINS {
            return Err(invalid("too many rehearsal execution pins"));
        }
        self.pins.insert(
            id.into(),
            Pin {
                generation: self.generation,
                lock_digest,
                manifest_digest,
            },
        );
        Ok(true)
    }

    fn rollback(&mut self) -> Result<bool> {
        let previous = self
            .previous
            .take()
            .ok_or_else(|| invalid("no previous rehearsal lock"))?;
        self.require_available(&previous)?;
        self.advance(previous)?;
        Ok(true)
    }

    fn require_available(&self, digest: &str) -> Result<()> {
        if self.retired.contains(digest) {
            Err(invalid("registry manifest is retired"))
        } else {
            Ok(())
        }
    }

    fn retire(&mut self, digest: &str) -> Result<bool> {
        if !tixology_identity::evidence::registry::digest(digest) {
            return Err(invalid("invalid registry manifest digest"));
        }
        if self.retired.contains(digest) {
            return Ok(false);
        }
        if self.retired.len() == MAX_ENTRIES {
            return Err(invalid("too many registry retirements"));
        }
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("rehearsal generation exhausted"))?;
        self.retired.insert(digest.to_owned());
        if self.active.as_deref() == Some(digest) {
            self.active = None;
        }
        Ok(true)
    }

    fn report(&self) -> Value {
        let versions: BTreeMap<_, _> = self
            .versions
            .iter()
            .map(|(digest, installed)| (digest, &installed.qualification_sha256))
            .collect();
        json!({
            "format_version": self.format_version,
            "generation": self.generation,
            "active": self.active,
            "previous": self.previous,
            "installed_qualification_sha256": versions,
            "pins": self.pins,
            "execution_authorized": false,
        })
    }
}

impl Installed {
    fn check(&self, id: &str) -> Result<String> {
        let malformed = || invalid("invalid stored rehearsal lock or qualification");
        let mut lock: Value = serde_json::from_str(&self.lock).map_err(|_| malformed())?;
        let fields = lock.as_object_mut().ok_or_else(malformed)?;
        let digest = fields
            .remove("lock_digest")
            .and_then(|field| field.as_str().map(str::to_owned))
            .ok_or_else(malformed)?;
        if let Some(source) = &self.registry {
            source.validate()?;
            if source.manifest_digest != id {
                return Err(malformed());
            }
        } else if digest != id {
            return Err(malformed());
        }
        if lock["execution_authorized"] != false
            || sha256(&discovery::canonical_json(&mut lock)?) != digest
        {
            return Err(malformed());
        }
        lock["lock_digest"] = json!(digest);
        let mut bytes = discovery::canonical_json(&mut lock)?;
        bytes.push(b'\n');
        let qualification: Value =
            serde_json::from_str(&self.qualification).map_err(|_| malformed())?;
        if bytes != self.lock.as_bytes()
            || qualification["lock_digest"] != digest
            || qualification["lock_bytes_sha256"] != sha256(&bytes)
            || qualification["execution_authorized"] != false
            || sha256(self.qualification.as_bytes()) != self.qualification_sha256
        {
            return Err(malformed());
        }
        Ok(digest)
    }
}

fn is_stage(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix(STAGE_PREFIX))
        .is_some_and(|suffix| {
            suffix.len() == ATOMIC_STAGE_SUFFIX_LEN
                && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
}

struct RehearsalLock(fs::File);

impl Drop for RehearsalLock {
    fn drop(&mut self) {
        // A concurrent fork can briefly retain a copy of this descriptor.
        // Release the lock when the critical section ends.
        let _ = self.0.unlock();
    }
}

fn update(
    directory: &Path,
    expected_generation: u64,
    change: impl FnOnce(&mut State) -> Result<bool>,
    after_stage: impl FnOnce(),
) -> Result<State> {
    ensure_directory(directory)?;
    let path = directory.join(STATE);
    let lock_path = path.with_extension("json.lock");
    check_path(&lock_path, false)?;
    let _lock = RehearsalLock(lock_for_write(directory, &path, &lock_path)?);
    let mut current = State::read(directory)?;
    if current.generation != expected_generation {
        return Err(invalid("rehearsal generation changed"));
    }
    let changed = change(&mut current)?;
    // Only this writer creates stages in the private rehearsal directory.
    for entry in fs::read_dir(directory).map_err(failure)? {
        let entry = entry.map_err(failure)?;
        if is_stage(&entry.file_name()) && entry.file_type().map_err(failure)?.is_file() {
            fs::remove_file(entry.path()).map_err(failure)?;
        }
    }
    if changed {
        let bytes = serde_json::to_vec(&current).map_err(failure)?;
        if bytes.len() > MAX_CATALOG_BYTES {
            return Err(invalid("rehearsal state exceeds the size limit"));
        }
        save_atomic_staged(directory, &path, STAGE_PREFIX, &bytes, after_stage)?;
    }
    Ok(current)
}

fn session_directory(name: &str) -> Result<PathBuf> {
    let client = init::client_path()
        .ok_or_else(|| input_error("set HOME or an absolute XDG_CONFIG_HOME"))?;
    let directory = client.parent().expect("client path has a directory");
    check_path(directory, true)?;
    Ok(directory.join(name))
}

fn verified_install(
    request: &Path,
    lock: &Path,
    qualification: &Path,
    expected_digest: &str,
) -> Result<Qualified> {
    let qualified = resolution::qualify(request, lock)?;
    if qualified.lock_digest != expected_digest {
        return Err(invalid("lock digest does not match the reviewed digest"));
    }
    let bytes = read_bounded(
        qualification,
        MAX_QUALIFICATION_BYTES,
        "qualification report",
    )?
    .ok_or_else(|| invalid("missing qualification report"))?;
    if bytes != qualified.report.as_bytes() {
        return Err(invalid(
            "qualification report bytes do not match this lock and harness",
        ));
    }
    Ok(qualified)
}

pub(super) fn run(command: &Command) -> Result<()> {
    let state = match command {
        Command::Qualify { request, lock } => {
            let qualified = resolution::qualify(request, lock)?;
            return io::stdout()
                .lock()
                .write_all(qualified.report.as_bytes())
                .map_err(failure);
        }
        Command::Inspect => State::read(&session_directory(REHEARSAL_DIR)?)?,
        Command::Install {
            request,
            lock,
            qualification,
            expected_lock_digest,
            expected_generation,
        } => {
            let qualified = verified_install(request, lock, qualification, expected_lock_digest)?;
            update(
                &session_directory(REHEARSAL_DIR)?,
                *expected_generation,
                |state| state.install(qualified),
                || {},
            )?
        }
        Command::Pin {
            execution,
            expected_generation,
        } => update(
            &session_directory(REHEARSAL_DIR)?,
            *expected_generation,
            |state| state.pin(execution),
            || {},
        )?,
        Command::Rollback {
            expected_generation,
        } => update(
            &session_directory(REHEARSAL_DIR)?,
            *expected_generation,
            State::rollback,
            || {},
        )?,
    };
    writeln!(io::stdout().lock(), "{}", state.report()).map_err(failure)
}

#[cfg(test)]
mod tests;
