//! Local inventory of credentials created for disposable workers.
//! The inventory contains public references only. Secrets stay with the OS.
use crate::{CliError, failure, input_error, keystore};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::ErrorKind,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

mod cleanup;

type Result<T> = std::result::Result<T, CliError>;
const LAUNCH_WINDOW: i64 = 86400;
const AUTO_INTERVAL: i64 = 60;
const MAX_MANAGED_LEASE_AHEAD: i64 = 3600 + 60;

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Remove expired credentials and abandoned worktree signers
    #[command(
        after_long_help = "Run cleanup outside tix session run. Inside a signing session, cleanup is skipped and the command exits successfully with skipped: true in its JSON report."
    )]
    Gc {
        /// Count candidates from the public inventory without changing local state
        #[arg(long)]
        dry_run: bool,
        /// Retry denied macOS worker removals with Keychain prompts
        #[arg(long, conflicts_with = "dry_run")]
        interactive: bool,
        /// Maximum workers to attempt interactively (default: 1)
        #[arg(long, requires = "interactive", conflicts_with = "dry_run")]
        limit: Option<std::num::NonZeroUsize>,
    },
    /// Show which credential records the last sweep could not clean up
    CleanupStatus,
    /// Print the current worktree’s registered public signer and target
    Workspace {
        /// Inspect a separately registered linked checkout without loading its key
        #[arg(long, value_name = "PATH")]
        workspace: Option<PathBuf>,
    },
    /// Diagnose the checkout’s public signing binding before starting a signing session
    Binding,
    /// Register a live process with the worker credential inventory
    Attach {
        #[arg(long)]
        pid: u32,
        /// Require the active enrolled worker broker and its original supervisor PID
        #[arg(long)]
        require_worker: bool,
    },
}

#[derive(Default, Deserialize, Serialize)]
struct Inventory {
    workers: BTreeMap<String, Worker>,
    leases: BTreeMap<String, Lease>,
    #[serde(default)]
    last_sweep: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    cleanup_pending: Vec<cleanup::Pending>,
}
#[derive(Deserialize, Serialize)]
struct Worker {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    private_store: bool,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    operation: String,
    public_key: String,
    created: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    launch_until: Option<i64>,
    processes: BTreeMap<u32, String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    dashboard_branches: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worktree: Option<Worktree>,
}

#[derive(Clone, Deserialize, Serialize)]
struct Worktree {
    root: PathBuf,
    registration: PathBuf,
    common_dir: PathBuf,
    git_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mounts: Option<BTreeSet<PathBuf>>,
}

impl PartialEq for Worktree {
    fn eq(&self, other: &Self) -> bool {
        self.root == other.root
            && self.registration == other.registration
            && self.common_dir == other.common_dir
            && self.git_dir == other.git_dir
    }
}

impl Worktree {
    fn survives(&self) -> Result<bool> {
        // A removed checkout can be collected once the filesystems where Git
        // and the checkout lived are still available.
        if let Some(mounts) = &self.mounts {
            for mount in mounts {
                if !is_mounted(mount)? {
                    return Ok(true);
                }
            }
        }
        if !self.common_dir.try_exists().map_err(failure)? {
            return Ok(self.mounts.is_none());
        }
        if !self.git_dir.try_exists().map_err(failure)? {
            return Ok(false);
        }
        let marker = self.root.join(".git");
        let backlink = match fs::read(self.git_dir.join("gitdir")) {
            Ok(path) => path,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(failure(error)),
        };
        let path = std::ffi::OsStr::from_bytes(backlink.strip_suffix(b"\n").unwrap_or(&backlink));
        match fs::canonicalize(self.git_dir.join(path)) {
            Ok(path) if path == marker => {}
            Ok(_) => return Ok(false),
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(failure(error)),
        }
        let current = crate::scope_config::worktree_location(&self.git_dir, &self.root)?;
        // A missing weak-filesystem marker blocks signing. Keep the inventory
        // entry until a replacement generation or checkout removal settles custody.
        Ok(current.is_none_or(|path| path.file_name() == self.registration.file_name()))
    }

    fn registration_path(&self) -> Result<&Path> {
        let path = &self.registration;
        if !path
            .parent()
            .is_some_and(|dir| dir.ends_with("tixology/scopes"))
            || path.extension().is_none_or(|extension| extension != "json")
            || !path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| {
                    stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
        {
            return Err(input_error("invalid managed worktree registration path"));
        }
        Ok(path)
    }

    fn registration_in_recovery(&self, profile: &str, public_key: &str) -> Result<bool> {
        use crate::scope_config::Binding;
        use crate::setup::config::Config;
        let path = self.registration_path()?;
        let active = Binding::read(path)?;
        let pending = Binding::read(&path.with_extension("pending.json"))?;
        for binding in [&active, &pending].into_iter().flatten() {
            if binding.profile != profile || binding.public_key != public_key {
                return Err(input_error(
                    "worktree registration belongs to a different identity",
                ));
            }
        }
        let journal = path.with_extension("provision.env");
        let has_journal = journal.try_exists().map_err(failure)?;
        if has_journal && Config::open(&journal)?.get("PROFILE") != Some(profile) {
            return Err(input_error(
                "worktree enrollment belongs to a different profile",
            ));
        }
        Ok(active.is_none() && (pending.is_some() || has_journal))
    }

    fn registration_available(&self) -> Result<bool> {
        let path = self.registration_path()?;
        match fs::metadata(path.parent().unwrap()) {
            Ok(metadata) => Ok(metadata.is_dir()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(failure(error)),
        }
    }

    fn lock_registration(&self) -> Result<Option<fs::File>> {
        let path = self.registration_path()?;
        if !self.registration_available()? {
            return Ok(None);
        }
        // Enrollment takes this lock before the inventory lock. Never wait for it
        // while sweeping the inventory. A concurrent setup can finish first.
        crate::setup::config::lock(path).map(Some)
    }

    fn remove_registration(&self) -> Result<()> {
        let path = &self.registration;
        // Retain the lock file so that enrollment attempts share one inode.
        let remove = |entry: &Path| match fs::remove_file(entry) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(failure(error)),
        };
        let directory = fs::File::open(path.parent().unwrap()).map_err(failure)?;
        remove(&path.with_extension("pending.json"))?;
        remove(&path.with_extension("provision.env"))?;
        // Keep the completed binding until removal of the recovery files is
        // durable. A retry can then distinguish cleanup from enrollment.
        directory.sync_all().map_err(failure)?;
        remove(path)?;
        directory.sync_all().map_err(failure)
    }
}
fn mount_root(path: &Path) -> Result<Option<PathBuf>> {
    let device = fs::metadata(path).map_err(failure)?.dev();
    for ancestor in path.ancestors() {
        let Some(parent) = ancestor.parent() else {
            return Ok(None);
        };
        if fs::metadata(parent).map_err(failure)?.dev() != device {
            return Ok(Some(ancestor.to_path_buf()));
        }
    }
    Ok(None)
}

fn is_mounted(path: &Path) -> Result<bool> {
    let Some(parent) = path.parent() else {
        return Err(input_error("invalid recorded worktree mount path"));
    };
    match fs::metadata(path) {
        Ok(metadata) => Ok(metadata.dev() != fs::metadata(parent).map_err(failure)?.dev()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(failure(error)),
    }
}

#[derive(Deserialize, Serialize)]
struct Lease {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    private_store: bool,
    owner: String,
    expires: i64,
}

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(failure)?
        .as_secs() as i64)
}

pub(crate) fn inventory_namespace() -> String {
    let provider = env::var_os("TIXOLOGY_KEYCHAIN").unwrap_or_default();
    hex::encode(Sha256::digest(provider.as_encoded_bytes()))
}

pub(crate) fn inventory_base() -> Option<PathBuf> {
    env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| {
            env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        })
        .or_else(|| {
            env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
                .map(|p| p.join(".local/state"))
        })
}

pub(crate) fn inventory_path() -> Option<PathBuf> {
    let base = inventory_base()?;
    let digest = if crate::session::active() {
        let namespace = env::var(crate::session::INVENTORY).ok()?;
        if namespace.len() != 64 || !namespace.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        namespace
    } else {
        inventory_namespace()
    };
    Some(
        base.join("tixology/credentials")
            .join(format!("{digest}.json")),
    )
}

fn acquire_inventory_lock(lock: &fs::File, budget: Duration) -> Result<()> {
    crate::recovery_budget::lock_file(
        lock,
        budget,
        "inventory",
        "credential inventory is still in use; retry after the other operation finishes",
    )
}

fn inventory<T>(
    create: bool,
    mutate: impl FnOnce(&mut Inventory, &Path) -> Result<T>,
) -> Result<Option<T>> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let Some(path) = inventory_path() else {
        if create {
            return Err(input_error(
                "credential inventory needs an absolute XDG_STATE_HOME or HOME",
            ));
        }
        return Ok(None);
    };
    if !create && !path.try_exists().map_err(failure)? {
        return Ok(None);
    }
    let directory = path.parent().unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(directory)
        .map_err(failure)?;
    let lock = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(path.with_extension("lock"))
        .map_err(failure)?;
    acquire_inventory_lock(
        &lock,
        crate::recovery_budget::deadline(Instant::now()).saturating_duration_since(Instant::now()),
    )?;
    let (mut data, before) = match fs::read(&path) {
        Ok(bytes) => (serde_json::from_slice(&bytes).map_err(failure)?, bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Inventory::default(), Vec::new()),
        Err(e) => return Err(failure(e)),
    };
    let value = mutate(&mut data, &path)?;
    let after = serde_json::to_vec(&data).map_err(failure)?;
    if before != after {
        persist(&path, &after)?;
    }
    Ok(Some(value))
}

fn persist(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let tmp = path.with_extension("staging");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(failure)?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(failure)?;
    fs::rename(tmp, path).map_err(failure)?;
    fs::File::open(path.parent().unwrap())
        .and_then(|dir| dir.sync_all())
        .map_err(failure)
}

// ps exists on the two supported platforms. Include process start time so
// recycling a PID cannot keep an abandoned identity alive.
fn process_start(pid: u32) -> Result<Option<String>> {
    if pid <= 1 {
        return Err(input_error("expected a running worker PID"));
    }
    let bin = if Path::new("/bin/ps").exists() {
        "/bin/ps"
    } else {
        "/usr/bin/ps"
    };
    let output = std::process::Command::new(bin)
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .args(["-p", &pid.to_string(), "-o", "stat=,uid=,lstart="])
        .output()
        .map_err(failure)?;
    if !output.status.success() {
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(None);
        }
        return Err(failure("could not inspect worker process"));
    }
    let row = String::from_utf8(output.stdout).map_err(failure)?;
    let (state, stamp) = row
        .trim()
        .split_once(char::is_whitespace)
        .ok_or_else(|| failure("could not inspect worker process"))?;
    // An unreaped process retains its PID and start time but cannot sign.
    if state.starts_with('Z') {
        return Ok(None);
    }
    Ok(Some(stamp.trim_start().to_owned()))
}

pub(crate) fn project_target(profile: &str) -> Result<Option<(String, String)>> {
    Ok(managed_worker_target(profile)?.map(|(origin, project, _)| (origin, project)))
}

pub(crate) fn managed_worker_target(profile: &str) -> Result<Option<(String, String, String)>> {
    Ok(inventory(false, |inv, _| {
        Ok(inv
            .workers
            .get(profile)
            .filter(|w| !w.origin.is_empty() && !w.project.is_empty())
            .map(|w| (w.origin.clone(), w.project.clone(), w.public_key.clone())))
    })?
    .flatten())
}

pub(crate) struct DashboardReader {
    pub(crate) origin: String,
    pub(crate) project: String,
    pub(crate) branches: BTreeSet<String>,
}

pub(crate) fn dashboard_reader(pointer: &crate::agent::Pointer) -> Result<DashboardReader> {
    inventory(false, |inventory, _| {
        let Some(worker) = inventory
            .workers
            .get_mut(&pointer.profile)
            .filter(|worker| {
                worker.public_key == pointer.public_key
                    && worker.worktree.is_none()
                    && !worker.dashboard_branches.is_empty()
            })
        else {
            return Ok(None);
        };
        // Attach while the pin and inventory lock still protect the reader.
        let pid = std::process::id();
        worker.processes.insert(pid, worker_process_identity(pid)?);
        // Early attachment protects key lookup. Keep the original deadline
        // until the validated dashboard completes its attachment.
        worker
            .launch_until
            .get_or_insert(worker.created.saturating_add(LAUNCH_WINDOW));
        Ok(Some(DashboardReader {
            origin: worker.origin.clone(),
            project: worker.project.clone(),
            branches: worker.dashboard_branches.clone(),
        }))
    })?
    .flatten()
    .ok_or_else(|| input_error("select a provisioned dashboard reader with --viewer-identity"))
}

pub(crate) fn record_dashboard_reader(
    profile: &str,
    public_key: &str,
    branches: BTreeSet<String>,
) -> Result<()> {
    inventory(false, |inventory, _| {
        let worker = inventory
            .workers
            .get_mut(profile)
            .filter(|worker| worker.public_key == public_key && worker.worktree.is_none())
            .ok_or_else(|| {
                input_error("dashboard reader identity changed before its scope was saved")
            })?;
        worker.dashboard_branches = branches;
        Ok(())
    })?
    .ok_or_else(|| input_error("dashboard reader inventory is unavailable"))
}

pub(crate) fn worker(
    profile: &str,
    origin: &str,
    project: &str,
    operation: &str,
) -> Result<String> {
    managed_key(profile, origin, project, operation, None)
}

pub(crate) fn is_worktree_profile(name: &str) -> bool {
    name.strip_prefix("tree-")
        .is_some_and(|suffix| keystore::lower_hex(suffix, 24))
}

pub(crate) fn scoped_worktree(
    profile: &str,
    origin: &str,
    project: &str,
    root: &Path,
    registration: &Path,
) -> Result<String> {
    if !is_worktree_profile(profile) {
        return Err(input_error("invalid managed worktree profile"));
    }
    let checkout = crate::scope_config::Checkout::discover(root)?
        .ok_or_else(|| input_error("worktree registration requires a Git checkout"))?;
    if !checkout.is_linked() || checkout.worktree_binding()?.as_deref() != Some(registration) {
        return Err(input_error("worktree registration does not match checkout"));
    }
    let common_dir = checkout.common_dir().to_owned();
    let mounts = [mount_root(root)?, mount_root(&common_dir)?]
        .into_iter()
        .flatten()
        .collect();
    let worktree = Worktree {
        root: root.to_owned(),
        registration: registration.to_owned(),
        common_dir,
        git_dir: checkout.worktree_git_dir().to_owned(),
        mounts: Some(mounts),
    };
    managed_key(profile, origin, project, "", Some(worktree))
}

fn managed_key(
    profile: &str,
    origin: &str,
    project: &str,
    operation: &str,
    worktree: Option<Worktree>,
) -> Result<String> {
    inventory(true, |inv, path| {
        if let Some(prior) = inv.workers.get(profile)
            && (prior.worktree != worktree
                || prior.origin != origin
                || prior.project != project
                || prior.operation != operation)
        {
            return Err(input_error(
                "existing worker registration does not match enrollment",
            ));
        }
        let secret = if inv
            .workers
            .get(profile)
            .is_some_and(|worker| !worker.private_store)
        {
            keystore::find(profile, None)?
        } else {
            keystore::find_ephemeral(profile)?
        };
        if let Some(secret) = secret {
            let public = tixology_identity::public_key(&secret).map_err(input_error)?;
            let prior = inv
                .workers
                .get_mut(profile)
                .filter(|worker| worker.public_key == public)
                .ok_or_else(|| {
                    input_error("existing identity is not the expected managed worker")
                })?;
            if let (Some(prior), Some(current)) = (&mut prior.worktree, worktree)
                && prior.mounts.is_none()
            {
                prior.mounts = current.mounts;
            }
            // A caller can retry provisioning after a previous process exits.
            // Reserve its launch window while holding the inventory lock.
            prior.launch_until = Some(now()?.saturating_add(LAUNCH_WINDOW));
            return Ok(public);
        }
        // Journal the expected public identity before creating its credential.
        // A crash on either side can be retried without adopting a foreign key.
        keystore::generate_recorded(profile, None, |public| {
            inv.workers.insert(
                profile.to_owned(),
                Worker {
                    private_store: true,
                    public_key: public.to_owned(),
                    origin: origin.to_owned(),
                    project: project.to_owned(),
                    operation: operation.to_owned(),
                    created: now()?,
                    launch_until: None,
                    processes: BTreeMap::new(),
                    dashboard_branches: BTreeSet::new(),
                    worktree,
                },
            );
            persist(path, &serde_json::to_vec(inv).map_err(failure)?)
        })
    })?
    .ok_or_else(|| failure("missing credential inventory"))
}

pub(crate) fn lease(
    origin: &str,
    project: &str,
    claim: &str,
    token: &str,
    owner: &str,
    expires: i64,
) -> Result<()> {
    let entry = keystore::lease_entry(origin, project, claim)?;
    if crate::session::active() {
        return crate::session::save_lease(entry, token, expires);
    }
    inventory(true, |inv, path| {
        inv.leases.insert(
            entry,
            Lease {
                private_store: true,
                owner: owner.to_owned(),
                expires,
            },
        );
        persist(path, &serde_json::to_vec(inv).map_err(failure)?)?;
        keystore::save_lease(origin, project, claim, token)
    })?;
    Ok(())
}

pub(crate) struct ManagedLeases {
    profile: String,
    owner: String,
    origin: String,
    project: String,
}

impl ManagedLeases {
    pub(crate) fn for_session(
        profile: &str,
        owner: &str,
        origin: &str,
        project: &str,
    ) -> Result<Option<Self>> {
        let scope = Self {
            profile: profile.to_owned(),
            owner: owner.to_owned(),
            origin: origin.to_owned(),
            project: project.to_owned(),
        };
        Ok(inventory(false, |inv, _| Ok(scope.matches_worker(inv)))?
            .unwrap_or(false)
            .then_some(scope))
    }

    fn matches_worker(&self, inv: &Inventory) -> bool {
        inv.workers.get(&self.profile).is_some_and(|worker| {
            worker.public_key == self.owner
                && worker.origin == self.origin
                && worker.project == self.project
        })
    }

    pub(crate) fn attach_supervisor(&self, pid: u32, expected_start: &str) -> Result<()> {
        inventory(false, |inv, _| {
            if !self.matches_worker(inv) {
                return Err(input_error(
                    "managed signing profile changed during the session",
                ));
            }
            let stamp = worker_process_identity(pid)?;
            if stamp != expected_start {
                return Err(input_error("worker supervisor process identity changed"));
            }
            let worker = inv
                .workers
                .get_mut(&self.profile)
                .ok_or_else(|| input_error("managed signing profile inventory is unavailable"))?;
            worker.processes.insert(pid, stamp);
            worker.launch_until = None;
            Ok(())
        })?
        .ok_or_else(|| input_error("managed signing profile inventory is unavailable"))
    }

    pub(crate) fn save(&self, claim: &str, token: &str, time: i64, expires: i64) -> Result<()> {
        let entry = keystore::lease_entry(&self.origin, &self.project, claim)?;
        inventory(false, |inv, path| {
            if !self.matches_worker(inv) {
                return Err(input_error(
                    "managed signing profile changed during the session",
                ));
            }
            let previous = inv.leases.get(&entry);
            if previous.is_some_and(|lease| lease.owner != self.owner) {
                return Err(input_error("lease belongs to a different signing identity"));
            }
            // Allow the server's one-hour lease plus the NIP-98 clock skew.
            // Also permit an exact retry after local clock rollback.
            if expires > time.saturating_add(MAX_MANAGED_LEASE_AHEAD)
                && previous.is_none_or(|lease| lease.expires != expires)
            {
                return Err(input_error(
                    "signing session lease exceeds the server lifetime limit",
                ));
            }
            if previous.is_none_or(|lease| lease.expires <= time)
                && inv
                    .leases
                    .values()
                    .filter(|lease| lease.owner == self.owner && lease.expires > time)
                    .count()
                    >= crate::session::MAX_LEASES
            {
                return Err(input_error("signing session lease limit reached"));
            }
            inv.leases.insert(
                entry,
                Lease {
                    private_store: true,
                    owner: self.owner.clone(),
                    expires,
                },
            );
            // Journal the deadline before writing the secret, while GC is locked out.
            persist(path, &serde_json::to_vec(inv).map_err(failure)?)?;
            keystore::save_lease(&self.origin, &self.project, claim, token)
        })?
        .ok_or_else(|| input_error("managed signing profile inventory is unavailable"))
    }

    fn scoped_token(
        &self,
        inv: &Inventory,
        entry: &str,
        time: Option<i64>,
    ) -> Result<Option<(Zeroizing<String>, i64)>> {
        let Some(lease) = inv.leases.get(entry).filter(|lease| {
            lease.owner == self.owner && time.is_none_or(|time| lease.expires > time)
        }) else {
            return Ok(None);
        };
        let token = if lease.private_store {
            keystore::load_ephemeral_lease(entry)?
        } else {
            keystore::load_native_lease(entry)?
        };
        let Some(token) = token else {
            return Ok(None);
        };
        let claim = hex::encode(Sha256::digest(token.as_bytes()));
        Ok(
            (keystore::lease_entry(&self.origin, &self.project, &claim)? == entry)
                .then_some((token, lease.expires)),
        )
    }

    pub(crate) fn load(&self, entry: &str, time: i64) -> Result<Option<(Zeroizing<String>, i64)>> {
        Ok(inventory(false, |inv, _| self.scoped_token(inv, entry, Some(time)))?.flatten())
    }

    pub(crate) fn retire(&self, entry: &str) -> Result<()> {
        inventory(false, |inv, _| {
            if self.scoped_token(inv, entry, None)?.is_some() {
                keystore::delete_lease(entry)?;
                inv.leases.remove(entry);
            }
            Ok(())
        })?;
        Ok(())
    }
}

pub(crate) fn tracked(origin: &str, project: &str, claim: &str) -> Result<bool> {
    let entry = keystore::lease_entry(origin, project, claim)?;
    if crate::session::active() {
        return Ok(crate::session::load_lease(entry)?.is_some());
    }
    Ok(inventory(false, |inv, _| Ok(inv.leases.contains_key(&entry)))?.unwrap_or(false))
}

pub(crate) fn lease_expiry(entry: &str, owner: &str) -> Result<Option<i64>> {
    Ok(inventory(false, |inv, _| {
        Ok(inv
            .leases
            .get(entry)
            .filter(|lease| lease.owner == owner)
            .map(|lease| lease.expires))
    })?
    .flatten())
}

pub(crate) fn retire_lease(origin: &str, project: &str, claim: &str) -> Result<()> {
    let entry = keystore::lease_entry(origin, project, claim)?;
    if crate::session::active() {
        return crate::session::delete_lease(entry);
    }
    inventory(false, |inv, _| {
        if inv.leases.contains_key(&entry) {
            keystore::delete_lease(&entry)?;
            inv.leases.remove(&entry);
        }
        Ok(())
    })?;
    Ok(())
}

pub(crate) fn worker_process_identity(pid: u32) -> Result<String> {
    let stamp = process_start(pid)?.ok_or_else(|| input_error("worker PID is not running"))?;
    let uid = std::process::Command::new("/usr/bin/id")
        .arg("-u")
        .output()
        .map_err(failure)?;
    if !uid.status.success()
        || stamp.split_whitespace().next()
            != Some(std::str::from_utf8(&uid.stdout).map_err(failure)?.trim())
    {
        return Err(input_error("worker PID must belong to the current user"));
    }
    Ok(stamp)
}

pub(crate) fn attach(profile: Option<&str>, pid: u32) -> Result<()> {
    inventory(false, |inv, _| {
        if let Some(worker) = profile.and_then(|p| inv.workers.get_mut(p)) {
            worker.processes.insert(pid, worker_process_identity(pid)?);
            worker.launch_until = None;
        }
        Ok(())
    })?;
    Ok(())
}

pub(crate) fn collect(force: bool) -> Result<usize> {
    collect_report(force).map(|(removed, _)| removed)
}

pub(crate) fn collect_report(force: bool) -> Result<(usize, usize)> {
    let sweep_result = inventory(false, |inv, _| {
        let time = now()?;
        if !force && (0..AUTO_INTERVAL).contains(&(time - inv.last_sweep)) {
            return Ok((0, legacy_pending_count(inv), None));
        }
        let _ = keystore::sweep_ephemeral_temps();
        let removed = sweep_classified(
            inv,
            time,
            |name, lease| {
                if lease.private_store {
                    keystore::delete_lease_private(name)
                } else {
                    keystore::delete_lease_with_source(name)
                }
            },
            |name, worker| {
                if worker.private_store {
                    keystore::delete_worker_private(name, &worker.public_key)
                } else {
                    keystore::delete_worker_with_source(name, &worker.public_key)
                }
            },
        );
        Ok((
            removed,
            legacy_pending_count(inv),
            cleanup::warning(&inv.cleanup_pending),
        ))
    })?;
    if sweep_result.is_none() {
        let _ = keystore::sweep_ephemeral_temps();
    }
    let (removed, legacy_pending, warning) = sweep_result.unwrap_or_default();
    if let Some(warning) = warning {
        eprintln!("{warning}");
    }
    Ok((removed, legacy_pending))
}

fn legacy_pending_count(inv: &Inventory) -> usize {
    inv.cleanup_pending
        .iter()
        .filter(|p| p.is_legacy_managed_reference())
        .count()
}

pub(crate) fn collect_explicit(dry_run: bool) -> Result<serde_json::Value> {
    if crate::session::active() {
        let mut report = serde_json::json!({
            "removed": 0,
            "legacy_pending": 0,
            "skipped": true,
            "reason": "signing_session",
            "next_action": cleanup::OUTSIDE
        });
        if dry_run {
            report["dry_run"] = true.into();
        }
        return Ok(report);
    }
    if dry_run {
        let path = inventory_path().ok_or_else(|| {
            input_error("credential inventory needs an absolute XDG_STATE_HOME or HOME")
        })?;
        return Ok(cleanup::plan(&cleanup::read_inventory(&path)?, now()?));
    }
    let (removed, legacy_pending) = collect_report(true)?;
    Ok(serde_json::json!({"removed": removed, "legacy_pending": legacy_pending}))
}

#[cfg(test)]
pub(crate) fn collect_fixture() -> Result<usize> {
    // Use the real inventory lock and forced sweep with no platform key store.
    Ok(inventory(false, |inv, _| {
        Ok(sweep(inv, now()?, |_| Ok(()), |_, _| Ok(())))
    })?
    .unwrap_or_default())
}

pub(crate) fn cleanup_status() -> Result<serde_json::Value> {
    if crate::session::active() {
        return Err(input_error(cleanup::OUTSIDE));
    }
    let path = inventory_path().ok_or_else(|| {
        input_error("credential inventory needs an absolute XDG_STATE_HOME or HOME")
    })?;
    let mut data = cleanup::read_inventory(&path)?;
    let legacy_pending_count = legacy_pending_count(&data);
    for pending in &mut data.cleanup_pending {
        if pending.is_legacy_managed_reference() {
            pending.mark_legacy();
        }
    }
    Ok(serde_json::json!({
        "legacy_pending_count": legacy_pending_count,
        "blocks_automated_workers": legacy_pending_count < data.cleanup_pending.len(),
        "last_sweep": (data.last_sweep > 0).then_some(data.last_sweep),
        "pending": data.cleanup_pending,
        "summary": cleanup::groups(&data.cleanup_pending),
        "next_action": (!data.cleanup_pending.is_empty()).then_some(cleanup::RETRY)
    }))
}

pub(crate) fn collect_interactive(
    limit: Option<std::num::NonZeroUsize>,
) -> Result<serde_json::Value> {
    if crate::session::active() {
        return Err(input_error(
            "run interactive cleanup outside tix session run",
        ));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = limit;
        Err(input_error(
            "interactive credential cleanup is available only on macOS",
        ))
    }
    #[cfg(target_os = "macos")]
    {
        use std::io::IsTerminal;
        let foreground = |fd| {
            // SAFETY: tcgetpgrp and getpgrp only inspect process metadata.
            unsafe { libc::tcgetpgrp(fd) == libc::getpgrp() }
        };
        if !std::io::stdin().is_terminal()
            || !std::io::stderr().is_terminal()
            || !foreground(libc::STDIN_FILENO)
            || !foreground(libc::STDERR_FILENO)
            || env::var_os("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE").is_some()
        {
            return Err(input_error(
                "interactive credential cleanup requires an interactive terminal in the foreground",
            ));
        }
        let path = inventory_path().ok_or_else(|| {
            input_error("credential inventory needs an absolute XDG_STATE_HOME or HOME")
        })?;
        let read_pending = || {
            cleanup::read_inventory(&path)
                .map_err(|_| failure("could not read the credential inventory"))
        };
        let initial = read_pending()?;
        let pending = denied_worker_count(&initial);
        let limit = limit.map_or(1, std::num::NonZeroUsize::get);
        let time = now()?;
        let mut workers = Vec::new();
        let mut inspection_failed = 0;
        for name in denied_workers(&initial) {
            let Some(worker) = initial.workers.get(name) else {
                continue;
            };
            match interactive_candidate(&initial, name, &worker.public_key, time) {
                Ok(true) => workers.push((name, worker)),
                Ok(false) => {}
                Err(_) => inspection_failed += 1,
            }
        }
        let selected = workers.len().min(limit);
        eprintln!(
            "Keychain cleanup has {pending} pending denied worker removals. Batch limit is {limit}. Selected {selected} of {} eligible workers.",
            workers.len()
        );
        keystore::configure_interaction(true);
        let mut report = run_interactive_retries(
            workers,
            limit,
            |(name, worker)| {
                interactive_candidate(&read_pending()?, name, &worker.public_key, now()?)
            },
            |(name, worker), attempt| {
                eprintln!(
                    "Worker attempt {attempt} of at most {selected}. Reference {}.",
                    cleanup::short_worker_reference(name)
                );
                let remove = match keystore::inspect_worker(name, &worker.public_key) {
                    Ok(remove) => remove,
                    Err(error) => {
                        let rotation = inventory(false, |inv, _| {
                            defer_interactive_worker(inv, name, &worker.public_key, now()?)
                        });
                        if rotation.is_err()
                            && cleanup::interactive_error_reason(&error) != "locked_or_denied"
                        {
                            return Err(failure("could not update the credential inventory"));
                        }
                        return Err(error);
                    }
                };
                inventory(false, |inv, _| {
                    Ok(retry_worker(inv, name, &worker.public_key, now()?, remove))
                })?
                .transpose()
                .map(Option::unwrap_or_default)
            },
        );
        report["pending"] = pending.into();
        // The count is unknown if the refreshed inventory cannot be read.
        report["remaining"] = read_pending()
            .ok()
            .map(|inv| denied_worker_count(&inv))
            .into();
        report["inspection_failed"] =
            (inspection_failed + report["inspection_failed"].as_u64().unwrap_or_default()).into();
        Ok(report)
    }
}

#[cfg(target_os = "macos")]
fn denied_worker_count(inv: &Inventory) -> usize {
    denied_workers(inv).count()
}

#[cfg(any(target_os = "macos", test))]
fn denied_workers(inv: &Inventory) -> impl Iterator<Item = &str> {
    let mut seen = BTreeSet::new();
    inv.cleanup_pending
        .iter()
        .filter_map(cleanup::Pending::denied_worker)
        .filter(move |name| seen.insert(*name))
}

#[cfg(any(target_os = "macos", test))]
fn defer_interactive_worker(
    inv: &mut Inventory,
    name: &str,
    pinned: &str,
    time: i64,
) -> Result<()> {
    if interactive_candidate(inv, name, pinned, time)?
        && let Some(index) = inv
            .cleanup_pending
            .iter()
            .position(|row| row.denied_worker() == Some(name))
    {
        let row = inv.cleanup_pending.remove(index);
        inv.cleanup_pending.push(row);
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn run_interactive_retries<T>(
    workers: Vec<T>,
    limit: usize,
    mut eligible_now: impl FnMut(&T) -> Result<bool>,
    mut retry: impl FnMut(T, usize) -> Result<bool>,
) -> serde_json::Value {
    let (mut removed, mut skipped, mut failed) = (0, 0, 0);
    let mut stopped = None;
    let eligible = workers.len();
    let mut reasons = BTreeMap::<&str, usize>::new();
    let mut attempted = 0;
    let mut inspection_failed = 0;
    let mut skipped_before_attempt = 0;
    for worker in workers {
        if attempted == limit {
            break;
        }
        match eligible_now(&worker) {
            Ok(true) => {}
            Ok(false) => {
                skipped_before_attempt += 1;
                continue;
            }
            Err(_) => {
                inspection_failed += 1;
                continue;
            }
        }
        attempted += 1;
        match retry(worker, attempted) {
            Ok(true) => removed += 1,
            Ok(false) => skipped += 1,
            Err(error) => {
                failed += 1;
                let reason = cleanup::interactive_error_reason(&error);
                *reasons.entry(reason).or_default() += 1;
                if reason == "locked_or_denied" {
                    stopped = Some(reason);
                    break;
                }
            }
        }
    }
    serde_json::json!({
        "removed": removed, "skipped": skipped, "failed": failed, "stopped": stopped,
        "attempted": attempted, "unattempted": eligible - attempted, "limit": limit,
        "failure_reasons": reasons, "inspection_failed": inspection_failed,
        "skipped_before_attempt": skipped_before_attempt,
    })
}

#[cfg(any(target_os = "macos", test))]
fn interactive_candidate(inv: &Inventory, name: &str, pinned: &str, time: i64) -> Result<bool> {
    let Some(worker) = inv.workers.get(name) else {
        return Ok(false);
    };
    if worker.private_store
        || worker.public_key != pinned
        || inv.leases.values().any(|lease| lease.owner == pinned)
        || !inv
            .cleanup_pending
            .iter()
            .any(|row| row.denied_worker() == Some(name))
    {
        return Ok(false);
    }
    if cleanup::worker_reason(name, worker, time, &cleanup::shared_workers(inv), |_| {})?
        != cleanup::PlanReason::AbandonedWorker
    {
        return Ok(false);
    }
    if let Some(worktree) = &worker.worktree
        && worktree.registration_in_recovery(name, pinned)?
    {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(any(target_os = "macos", test))]
fn retry_worker(
    inv: &mut Inventory,
    name: &str,
    pinned: &str,
    time: i64,
    remove: impl FnOnce() -> Result<()>,
) -> Result<bool> {
    if !interactive_candidate(inv, name, pinned, time)? {
        return Ok(false);
    }
    let mut removal_started = false;
    let result = remove_eligible_worker(name, &inv.workers[name], || {
        removal_started = true;
        remove()
    });
    match result {
        Ok(false) => Ok(false),
        Ok(true) => {
            inv.workers.remove(name);
            inv.cleanup_pending
                .retain(|row| row.denied_worker() != Some(name));
            Ok(true)
        }
        Err((stage, error)) if removal_started => {
            inv.cleanup_pending
                .retain(|row| row.denied_worker() != Some(name));
            inv.cleanup_pending
                .push(cleanup::Pending::worker(name, stage).with_error(&error));
            Err(error)
        }
        Err((_, error)) => {
            defer_interactive_worker(inv, name, pinned, time)?;
            Err(error)
        }
    }
}

fn remove_eligible_worker(
    name: &str,
    worker: &Worker,
    remove: impl FnOnce() -> Result<()>,
) -> std::result::Result<bool, (cleanup::Stage, crate::CliError)> {
    use cleanup::Stage;
    let registration_lock = if let Some(worktree) = &worker.worktree {
        let Some(lock) = worktree
            .lock_registration()
            .map_err(|error| (Stage::WorktreeRegistration, error))?
        else {
            return Ok(false);
        };
        if !worktree
            .registration_available()
            .map_err(|error| (Stage::WorktreeRegistration, error))?
            || worktree
                .survives()
                .map_err(|error| (Stage::WorkerInspection, error))?
            || worktree
                .registration_in_recovery(name, &worker.public_key)
                .map_err(|error| (Stage::WorktreeRegistration, error))?
        {
            return Ok(false);
        }
        Some(lock)
    } else {
        None
    };
    remove().map_err(|error| (Stage::WorkerRemoval, error))?;
    if let Some(worktree) = worker
        .worktree
        .as_ref()
        .filter(|_| registration_lock.is_some())
    {
        worktree
            .remove_registration()
            .map_err(|error| (Stage::WorktreeRegistration, error))?;
    }
    Ok(true)
}

#[cfg(test)]
fn sweep(
    inv: &mut Inventory,
    time: i64,
    delete_lease: impl Fn(&str) -> Result<()>,
    delete_worker: impl Fn(&str, &str) -> Result<()>,
) -> usize {
    sweep_classified(
        inv,
        time,
        |entry, _| delete_lease(entry).map_err(|e| (false, e)),
        |name, worker| delete_worker(name, &worker.public_key).map_err(|e| (false, e)),
    )
}

fn sweep_classified(
    inv: &mut Inventory,
    time: i64,
    delete_lease: impl Fn(&str, &Lease) -> std::result::Result<(), (bool, crate::CliError)>,
    delete_worker: impl Fn(&str, &Worker) -> std::result::Result<(), (bool, crate::CliError)>,
) -> usize {
    use cleanup::{Pending, Stage};

    let mut count = 0;
    let mut pending = Vec::new();
    let shared = cleanup::shared_workers(inv);
    inv.leases.retain(|name, lease| {
        if cleanup::lease_reason(name, lease, time) != cleanup::PlanReason::ExpiredLease {
            return true;
        }
        match delete_lease(name, lease) {
            Ok(()) => {
                count += 1;
                false
            }
            Err((legacy, error)) => {
                pending.push(Pending::lease(name).with_error(&error).with_legacy(legacy));
                true
            }
        }
    });
    let leased = inv
        .leases
        .values()
        .map(|lease| lease.owner.as_str())
        .collect::<BTreeSet<_>>();
    let denied: BTreeSet<_> = inv
        .cleanup_pending
        .iter()
        .filter_map(Pending::denied_worker)
        .collect();
    inv.workers.retain(|name, worker| {
        if leased.contains(worker.public_key.as_str()) {
            return true;
        }
        let mut legacy = false;
        let cleanup = (|| {
            let mut live = BTreeSet::new();
            let reason = cleanup::worker_reason(name, worker, time, &shared, |pid| {
                live.insert(pid);
            })
            .map_err(|error| (Stage::WorkerInspection, error))?;
            if reason == cleanup::PlanReason::LiveProcess {
                worker.processes.retain(|pid, _| live.contains(pid));
            }
            if reason != cleanup::PlanReason::AbandonedWorker {
                return Ok(false);
            }
            remove_eligible_worker(name, worker, || {
                delete_worker(name, worker).map_err(|(source, error)| {
                    legacy = source;
                    error
                })
            })
        })();
        match cleanup {
            Ok(false) => true,
            Ok(true) => {
                count += 1;
                false
            }
            Err((stage, error)) => {
                let mut row = Pending::worker(name, stage).with_error(&error).with_legacy(legacy);
                if legacy && denied.contains(name.as_str()) {
                    let message = error.1.to_string();
                    let reason = message.strip_prefix(&keystore::profile_error_prefix(name));
                    if matches!(reason, Some("noninteractive fixture requires an explicit keychain")
                        | Some("could not connect to Secret Service. For headless use, omit --profile and set TIXOLOGY_SECRET_KEY"))
                    {
                        row = row.with_locked_reason();
                    }
                }
                pending.push(row);
                true
            }
        }
    });
    #[cfg(any(target_os = "macos", test))]
    {
        // A background sweep can run between foreground retries. Keep the
        // relative order of previously denied workers so it cannot undo rotation.
        let ranks: BTreeMap<_, _> = denied_workers(inv)
            .enumerate()
            .map(|(index, name)| (name, index))
            .collect();
        pending.sort_by_key(|row| {
            row.denied_worker()
                .map(|name| (true, ranks.get(name).copied().unwrap_or(usize::MAX)))
                .unwrap_or((false, 0))
        });
    }
    inv.last_sweep = time;
    inv.cleanup_pending = pending;
    count
}

#[cfg(test)]
mod worktree_tests {
    use super::*;

    #[test]
    fn registry_protects_abandoned_signer_until_unbound() {
        use crate::session::{
            Target,
            identity::{self, Credential, Operation},
        };
        if env::var_os("TIX_TEST_REGISTRY_CLEANUP").is_none() {
            let home = tempfile::tempdir().unwrap();
            let status = std::process::Command::new(env::current_exe().unwrap())
                .env_clear()
                .env("HOME", home.path())
                .env("TIX_TEST_REGISTRY_CLEANUP", "1")
                .args([
                    "--exact",
                    "lifecycle::worktree_tests::registry_protects_abandoned_signer_until_unbound",
                    "--nocapture",
                ])
                .status()
                .unwrap();
            assert!(status.success());
            return;
        }
        let origin = "https://example.com";
        let target = Target::new(Some(origin), Some("project")).unwrap();
        let public_key = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
        let credential = || Credential::Nostr {
            public_key: public_key.clone(),
        };
        let agent = identity::apply(
            &target,
            Operation::Create {
                credential: credential(),
            },
        )
        .unwrap();
        let name = format!("agent-{:026x}", 1);
        let mut inv = Inventory::default();
        let time = LAUNCH_WINDOW + 1;
        let mut worker = test_worker(&public_key, None);
        worker.origin = origin.into();
        worker.project = "other".into();
        inv.workers.insert(name.clone(), worker);
        inv.cleanup_pending.push(
            cleanup::Pending::worker(&name, cleanup::Stage::WorkerRemoval)
                .with_error(&failure("macOS Keychain locked or access denied")),
        );
        assert!(interactive_candidate(&inv, &name, &public_key, time).unwrap());
        inv.workers.get_mut(&name).unwrap().project = "project".into();
        assert!(!interactive_candidate(&inv, &name, &public_key, time).unwrap());
        let registry = fs::read_dir(inventory_path().unwrap().parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .unwrap();
        let bytes = fs::read(&registry).unwrap();
        fs::write(&registry, b"corrupt").unwrap();
        assert!(interactive_candidate(&inv, &name, &public_key, time).is_err());
        assert_eq!(
            sweep(
                &mut inv,
                time,
                |_| panic!(),
                |_, _| panic!("corrupt registry")
            ),
            0
        );
        fs::write(&registry, bytes).unwrap();
        assert_eq!(
            sweep(
                &mut inv,
                time,
                |_| panic!(),
                |_, _| panic!("registered worker")
            ),
            0
        );
        identity::apply(
            &target,
            Operation::Unbind {
                id: agent["id"].as_str().unwrap().into(),
                generation: 1,
                credential: credential(),
            },
        )
        .unwrap();
        assert_eq!(sweep(&mut inv, time, |_| panic!(), |_, _| Ok(())), 1);
    }

    #[test]
    fn interactive_retry_rechecks_leases_and_inventory_pins_and_preserves_other_work() {
        let name = format!("agent-{:026x}", 1);
        let other = format!("agent-{:026x}", 2);
        let mut inv = Inventory::default();
        let time = LAUNCH_WINDOW + 1;
        inv.workers
            .insert(name.clone(), test_worker("pinned", None));
        inv.workers
            .insert(other.clone(), test_worker("other", None));
        inv.cleanup_pending.push(
            cleanup::Pending::worker(&name, cleanup::Stage::WorkerRemoval)
                .with_error(&failure("macOS Keychain locked or access denied")),
        );
        let lease = format!("lease:{:064x}", 1);
        inv.cleanup_pending.push(cleanup::Pending::lease(&lease));
        assert!(interactive_candidate(&inv, &name, "pinned", time).unwrap());
        assert!(!interactive_candidate(&inv, &other, "other", time).unwrap());
        inv.leases.insert(
            lease.clone(),
            Lease {
                private_store: false,
                owner: "pinned".into(),
                expires: 0,
            },
        );
        assert!(
            !retry_worker(&mut inv, &name, "pinned", time, || panic!("expired lease")).unwrap()
        );
        inv.leases.remove(&lease);
        inv.workers.get_mut(&name).unwrap().public_key = "replacement".into();
        assert!(!retry_worker(&mut inv, &name, "pinned", time, || panic!("changed pin")).unwrap());
        inv.workers.get_mut(&name).unwrap().public_key = "pinned".into();
        assert!(
            retry_worker(&mut inv, &name, "pinned", time, || {
                Err(failure("macOS Keychain locked or access denied"))
            })
            .is_err()
        );
        assert!(inv.workers.contains_key(&name));
        assert!(retry_worker(&mut inv, &name, "pinned", time, || Ok(())).unwrap());
        assert!(
            !retry_worker(&mut inv, &name, "pinned", time, || panic!(
                "already removed"
            ))
            .unwrap()
        );
        assert!(inv.workers.contains_key(&other));
        assert_eq!(inv.cleanup_pending, [cleanup::Pending::lease(&lease)]);
        assert_eq!(inv.last_sweep, 0);
    }

    #[test]
    fn interactive_retry_rechecks_a_restored_checkout_after_item_inspection() {
        let directory = TestDirectory::new();
        let worktree = directory.worktree();
        let parked = worktree.git_dir.with_extension("parked");
        fs::rename(&worktree.git_dir, &parked).unwrap();
        let name = format!("tree-{:024x}", 1);
        let mut inv = Inventory::default();
        let time = LAUNCH_WINDOW + 1;
        inv.workers
            .insert(name.clone(), test_worker("pinned", Some(worktree.clone())));
        inv.cleanup_pending.push(
            cleanup::Pending::worker(&name, cleanup::Stage::WorkerRemoval)
                .with_error(&failure("macOS Keychain locked or access denied")),
        );
        assert!(interactive_candidate(&inv, &name, "pinned", time).unwrap());
        fs::rename(parked, &worktree.git_dir).unwrap();
        assert!(worktree.survives().unwrap());
        assert!(
            !retry_worker(&mut inv, &name, "pinned", time, || panic!(
                "checkout restored"
            ))
            .unwrap()
        );
        assert!(inv.workers.contains_key(&name));
    }

    #[test]
    fn interactive_batch_reports_partial_success_and_stops_after_denial() {
        let mut visited = Vec::new();
        let report = run_interactive_retries(
            (0..5).collect(),
            5,
            |_| Ok(true),
            |index, _| {
                visited.push(index);
                match index {
                    0 => Err(failure("refusing to remove a replaced signing identity")),
                    1 => Ok(false),
                    2 => Ok(true),
                    3 => Err(keystore::profile_error(
                        "worker",
                        "macOS Keychain locked or access denied",
                    )),
                    _ => panic!("attempt after denial"),
                }
            },
        );
        assert_eq!(visited, [0, 1, 2, 3]);
        assert_eq!(
            report,
            serde_json::json!({
                "removed": 1, "skipped": 1, "failed": 2, "stopped": "locked_or_denied",
                "attempted": 4, "unattempted": 1, "limit": 5,
                "failure_reasons": {"locked_or_denied": 1, "replaced_identity": 1},
                "skipped_before_attempt": 0, "inspection_failed": 0
            })
        );
    }

    #[test]
    fn interactive_batch_stops_at_limit_and_preserves_unattempted_count() {
        let report = run_interactive_retries(
            vec![1, 2, 3],
            1,
            |worker| Ok(*worker != 1),
            |worker, attempt| {
                assert_eq!((worker, attempt), (2, 1));
                Ok(true)
            },
        );
        assert_eq!(report["removed"], 1);
        assert_eq!(report["attempted"], 1);
        assert_eq!(report["unattempted"], 2);
        assert_eq!(report["stopped"], serde_json::Value::Null);
    }

    #[test]
    fn interactive_queue_advances_past_a_failed_item() {
        let mut inv = Inventory::default();
        let first = format!("agent-{:026x}", 2);
        let second = format!("agent-{:026x}", 1);
        for (name, pinned) in [(&first, "first"), (&second, "second")] {
            inv.workers.insert(name.clone(), test_worker(pinned, None));
            inv.cleanup_pending.push(
                cleanup::Pending::worker(name, cleanup::Stage::WorkerRemoval)
                    .with_error(&failure("macOS Keychain locked or access denied")),
            );
        }
        assert_eq!(denied_workers(&inv).collect::<Vec<_>>(), [&first, &second]);
        let time = LAUNCH_WINDOW + 1;
        defer_interactive_worker(&mut inv, &first, "incorrect", time).unwrap();
        assert_eq!(denied_workers(&inv).next(), Some(first.as_str()));
        defer_interactive_worker(&mut inv, &first, "first", time).unwrap();
        assert_eq!(denied_workers(&inv).collect::<Vec<_>>(), [&second, &first]);
        defer_interactive_worker(&mut inv, &second, "second", time).unwrap();
        sweep(
            &mut inv,
            time,
            |_| panic!("no leases"),
            |_, _| Err(failure("macOS Keychain locked or access denied")),
        );
        assert_eq!(denied_workers(&inv).collect::<Vec<_>>(), [&first, &second]);
    }

    #[test]
    fn interactive_eligibility_excludes_enrollment_recovery_before_prompt() {
        let directory = TestDirectory::new();
        let worktree = directory.worktree();
        fs::remove_dir_all(&worktree.git_dir).unwrap();
        let name = format!("tree-{:024x}", 1);
        let mut inv = Inventory::default();
        inv.workers
            .insert(name.clone(), test_worker("pinned", Some(worktree.clone())));
        inv.cleanup_pending.push(
            cleanup::Pending::worker(&name, cleanup::Stage::WorkerRemoval)
                .with_error(&failure("macOS Keychain locked or access denied")),
        );
        let time = LAUNCH_WINDOW + 1;
        assert!(interactive_candidate(&inv, &name, "pinned", time).unwrap());
        fs::write(
            worktree.registration.with_extension("provision.env"),
            format!("PROFILE='{name}'\n"),
        )
        .unwrap();
        assert!(!interactive_candidate(&inv, &name, "pinned", time).unwrap());
    }

    #[test]
    fn busy_registration_preserves_denied_retry_record() {
        let directory = TestDirectory::new();
        let worktree = directory.worktree();
        fs::remove_dir_all(&worktree.git_dir).unwrap();
        let name = format!("tree-{:024x}", 1);
        let denied = || {
            cleanup::Pending::worker(&name, cleanup::Stage::WorkerRemoval)
                .with_error(&failure("macOS Keychain locked or access denied"))
        };
        let mut inv = Inventory::default();
        inv.workers
            .insert(name.clone(), test_worker("pinned", Some(worktree.clone())));
        inv.cleanup_pending.push(denied());
        let held = worktree.lock_registration().unwrap().unwrap();
        assert!(
            retry_worker(&mut inv, &name, "pinned", LAUNCH_WINDOW + 1, || {
                panic!("registration was busy")
            })
            .is_err()
        );
        assert_eq!(inv.cleanup_pending, [denied()]);
        drop(held);
    }

    #[test]
    fn cleanup_status_is_available_as_an_explicit_command() {
        use clap::Parser;
        assert!(crate::Options::try_parse_from(["tix", "credentials", "cleanup-status"]).is_ok());
    }

    #[test]
    fn worktree_profiles_are_distinct_from_disposable_workers_and_repository_keys() {
        let suffix = "abcdef0123456789abcdef01";
        assert!(is_worktree_profile(&format!("tree-{suffix}")));
        for profile in [
            "repo-abcdef0123456789abcdef01",
            "tree-short",
            "tree-0123456789abcdef0123456Z",
            "agent-abcdef0123456789abcdef01",
        ] {
            assert!(!is_worktree_profile(profile));
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn process_start_ignores_zombies_and_preserves_existing_stamps() {
        use std::process::{Command, Stdio};

        let mut child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id();
        let previous = Command::new("/bin/ps")
            .env("LC_ALL", "C")
            .env("TZ", "UTC")
            .args(["-p", &pid.to_string(), "-o", "uid=,lstart="])
            .output()
            .unwrap();
        let live_stamp = process_start(pid);
        drop(child.stdin.take());

        // SAFETY: pid identifies our child, and siginfo has space for waitid's output.
        let wait = unsafe {
            let mut siginfo = std::mem::zeroed::<libc::siginfo_t>();
            libc::waitid(
                libc::P_PID,
                pid,
                &mut siginfo,
                libc::WEXITED | libc::WNOWAIT,
            )
        };
        let zombie_stamp = process_start(pid);
        assert!(child.wait().unwrap().success());

        assert!(previous.status.success());
        let previous = std::str::from_utf8(&previous.stdout).unwrap().trim();
        assert_eq!(live_stamp.unwrap().as_deref(), Some(previous));
        assert_eq!(wait, 0);
        assert_eq!(zombie_stamp.unwrap(), None);
    }

    #[test]
    fn inventory_contention_respects_the_recovery_deadline() {
        use std::time::Duration;
        let directory = TestDirectory::new();
        let path = directory.0.join("lock");
        let held = fs::File::create(&path).unwrap();
        let contender = fs::File::open(path).unwrap();
        held.lock().unwrap();
        let release = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(held);
        });
        let result = acquire_inventory_lock(&contender, Duration::from_millis(20));
        release.join().unwrap();
        assert!(
            result.is_err(),
            "acquired the lock after the recovery deadline"
        );
        acquire_inventory_lock(&contender, Duration::ZERO).unwrap();
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let path = env::temp_dir().join(format!("tix-gc-{}", hex::encode(nonce)));
            fs::create_dir(&path).unwrap();
            Self(fs::canonicalize(path).unwrap())
        }

        fn worktree(&self) -> Worktree {
            let root = self.0.join("checkout");
            let common_dir = self.0.join("repo/.git");
            let git_dir = common_dir.join("worktrees/checkout");
            fs::create_dir_all(&git_dir).unwrap();
            fs::create_dir(&root).unwrap();
            let marker = root.join(".git");
            fs::write(&marker, format!("gitdir: {}\n", git_dir.display())).unwrap();
            fs::write(git_dir.join("gitdir"), format!("{}\n", marker.display())).unwrap();
            let hash = crate::scope_config::prepare_worktree_location(&git_dir, &root).unwrap();
            let registration = self
                .0
                .join("tixology/scopes")
                .join(hash.file_name().unwrap());
            fs::create_dir_all(registration.parent().unwrap()).unwrap();
            Worktree {
                root,
                registration,
                common_dir,
                git_dir,
                mounts: Some(BTreeSet::new()),
            }
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn worktree_move_retires_the_old_binding_when_no_process_or_lease_remains() {
        let dir = TestDirectory::new();
        let worktree = dir.worktree();
        assert!(worktree.survives().unwrap());
        let moved = dir.0.join("new-checkout");
        fs::rename(&worktree.root, &moved).unwrap();
        fs::write(
            worktree.git_dir.join("gitdir"),
            format!("{}\n", moved.join(".git").display()),
        )
        .unwrap();
        fs::create_dir(&worktree.root).unwrap();
        fs::write(worktree.root.join(".git"), b"another checkout").unwrap();
        assert!(!worktree.survives().unwrap());
    }

    #[test]
    fn replacement_generation_retires_only_the_old_enrollment() {
        use std::os::unix::fs::PermissionsExt;

        let dir = TestDirectory::new();
        let mut old = dir.worktree();
        let marker = old.git_dir.join("tixology-worktree-enrollment");
        let set_generation = |hex_digit: &str| {
            fs::write(&marker, format!("v1:{}\n", hex_digit.repeat(64))).unwrap();
            fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        };
        let registration = |worktree: &Worktree| {
            let location =
                crate::scope_config::worktree_location(&worktree.git_dir, &worktree.root)
                    .unwrap()
                    .unwrap();
            worktree
                .registration
                .with_file_name(location.file_name().unwrap())
        };
        set_generation("a");
        old.registration = registration(&old);
        assert!(old.survives().unwrap());

        set_generation("b");
        let mut replacement = old.clone();
        replacement.registration = registration(&replacement);
        assert!(!old.survives().unwrap());
        assert!(replacement.survives().unwrap());
    }

    #[test]
    fn entire_repository_deleted_from_the_current_filesystem_is_collectable() {
        let dir = TestDirectory::new();
        let worktree = dir.worktree();
        fs::remove_dir_all(worktree.common_dir.parent().unwrap()).unwrap();
        assert!(!worktree.survives().unwrap());
    }

    #[test]
    fn checkout_on_an_unmounted_volume_is_preserved() {
        let dir = TestDirectory::new();
        let mut worktree = dir.worktree();
        // An empty mount point remains as part of the parent filesystem.
        let unmounted = dir.0.join("unmounted");
        fs::create_dir(&unmounted).unwrap();
        worktree.mounts = Some(BTreeSet::from([unmounted]));
        fs::remove_dir_all(worktree.common_dir.parent().unwrap()).unwrap();
        assert!(worktree.survives().unwrap());
    }

    fn test_worker(public_key: &str, worktree: Option<Worktree>) -> Worker {
        Worker {
            private_store: false,
            origin: String::new(),
            project: String::new(),
            operation: String::new(),
            public_key: public_key.into(),
            created: 0,
            launch_until: None,
            processes: BTreeMap::new(),
            dashboard_branches: BTreeSet::new(),
            worktree,
        }
    }

    #[test]
    fn sweep_keeps_failed_records_and_still_removes_independent_records() {
        let dir = TestDirectory::new();
        let worktree = dir.worktree();
        fs::remove_dir_all(&worktree.git_dir).unwrap();
        fs::write(&worktree.registration, b"invalid registration").unwrap();
        let mut inventory = Inventory::default();
        let bad_registration = format!("tree-{:024x}", 1);
        let bad_delete = format!("agent-{:026x}", 1);
        let bad_process = format!("agent-{:026x}", 2);
        let good = format!("agent-{:026x}", 3);
        let bad_lease = format!("lease:{:064x}", 1);
        let good_lease = format!("lease:{:064x}", 2);
        inventory.workers.insert(
            bad_registration.clone(),
            test_worker("bad-registration", Some(worktree)),
        );
        inventory.workers.insert(good, test_worker("good", None));
        inventory
            .workers
            .insert(bad_delete.clone(), test_worker("bad-delete", None));
        let mut invalid_process = test_worker("bad-process", None);
        invalid_process.processes.insert(1, "uninspectable".into());
        inventory
            .workers
            .insert(bad_process.clone(), invalid_process);
        for name in [&bad_lease, &good_lease] {
            inventory.leases.insert(
                name.clone(),
                Lease {
                    private_store: false,
                    owner: "other".into(),
                    expires: 0,
                },
            );
        }
        let time = LAUNCH_WINDOW + 1;
        let removed = sweep(
            &mut inventory,
            time,
            |lease| {
                if lease == bad_lease {
                    Err(failure("lease delete failed"))
                } else {
                    Ok(())
                }
            },
            |name, _| {
                if name == bad_delete {
                    Err(failure("worker delete failed"))
                } else {
                    Ok(())
                }
            },
        );
        assert_eq!(removed, 2);
        assert_eq!(inventory.last_sweep, time);
        use cleanup::{Pending, Stage};
        assert_eq!(
            inventory.cleanup_pending,
            [
                Pending::lease(&bad_lease),
                Pending::worker(&bad_delete, Stage::WorkerRemoval),
                Pending::worker(&bad_process, Stage::WorkerInspection),
                Pending::worker(&bad_registration, Stage::WorktreeRegistration),
            ]
        );
        let warning = cleanup::warning(&inventory.cleanup_pending).unwrap();
        assert_eq!(warning.lines().count(), 1);
        assert!(warning.contains("4 records"));
        assert!(!warning.contains("bad-"));
        assert_eq!(
            inventory.workers.keys().cloned().collect::<Vec<_>>(),
            [bad_delete, bad_process, bad_registration]
        );
        assert_eq!(
            inventory.leases.keys().cloned().collect::<Vec<_>>(),
            [bad_lease]
        );
    }

    #[test]
    fn worktree_cleanup_preserves_metadata_until_pinned_delete_succeeds() {
        let dir = TestDirectory::new();
        let worktree = dir.worktree();
        fs::remove_dir_all(&worktree.git_dir).unwrap();
        let profile = format!("tree-{:024x}", 1);
        let public = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
        let binding = crate::scope_config::Binding {
            origin: "http://127.0.0.1".into(),
            project: "test".into(),
            profile: profile.clone(),
            public_key: public.clone(),
            checkout_root: None,
        };
        let registration = worktree.registration.clone();
        binding.write(&registration).unwrap();
        let journal = registration.with_extension("provision.env");
        fs::write(&journal, format!("PROFILE='{profile}'\n")).unwrap();
        let mut inventory = Inventory::default();
        inventory
            .workers
            .insert(profile.clone(), test_worker(&public, Some(worktree)));
        let busy = crate::setup::config::lock(&registration).unwrap();
        assert_eq!(
            sweep(
                &mut inventory,
                LAUNCH_WINDOW + 1,
                |_| unreachable!(),
                |_, _| panic!("enrollment owns the registration")
            ),
            0
        );
        drop(busy);

        for failure_message in [
            "macOS Keychain locked or access denied",
            "refusing to remove a replaced signing identity",
        ] {
            assert_eq!(
                sweep(
                    &mut inventory,
                    LAUNCH_WINDOW + 1,
                    |_| unreachable!(),
                    |name, pin| {
                        assert_eq!((name, pin), (profile.as_str(), public.as_str()));
                        Err(failure(failure_message))
                    }
                ),
                0
            );
            assert!(registration.exists());
            assert!(journal.exists());
        }

        let pending = registration.with_extension("pending.json");
        fs::rename(&registration, &pending).unwrap();
        assert_eq!(
            sweep(
                &mut inventory,
                LAUNCH_WINDOW + 1,
                |_| unreachable!(),
                |_, _| panic!("unfinished enrollment must survive")
            ),
            0
        );
        fs::rename(&pending, &registration).unwrap();
        assert_eq!(
            sweep(
                &mut inventory,
                LAUNCH_WINDOW + 1,
                |_| unreachable!(),
                |_, _| {
                    assert!(registration.exists());
                    Ok(())
                }
            ),
            1
        );
        assert!(!registration.exists());
        assert!(!journal.exists());
        assert!(registration.with_extension("json.lock").exists());
    }

    #[test]
    fn failed_registration_unlink_keeps_active_binding_for_retry() {
        let dir = TestDirectory::new();
        let worktree = dir.worktree();
        fs::remove_dir_all(&worktree.git_dir).unwrap();
        let profile = format!("tree-{:024x}", 1);
        let public = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
        let registration = worktree.registration.clone();
        crate::scope_config::Binding {
            origin: "http://127.0.0.1".into(),
            project: "test".into(),
            profile: profile.clone(),
            public_key: public.clone(),
            checkout_root: None,
        }
        .write(&registration)
        .unwrap();
        let journal = registration.with_extension("provision.env");
        let journal_bytes = format!("PROFILE='{profile}'\n");
        fs::write(&journal, &journal_bytes).unwrap();
        let mut inventory = Inventory::default();
        inventory
            .workers
            .insert(profile, test_worker(&public, Some(worktree)));

        let removed = sweep(
            &mut inventory,
            LAUNCH_WINDOW + 1,
            |_| unreachable!(),
            |_, _| {
                fs::remove_file(&journal).unwrap();
                fs::create_dir(&journal).unwrap();
                Ok(())
            },
        );
        assert_eq!(removed, 0);
        assert!(
            registration.is_file(),
            "keep the binding for the next sweep"
        );
        assert_eq!(inventory.workers.len(), 1);

        fs::remove_dir(&journal).unwrap();
        fs::write(&journal, &journal_bytes).unwrap();
        assert_eq!(
            sweep(
                &mut inventory,
                LAUNCH_WINDOW + 2,
                |_| unreachable!(),
                |_, _| Ok(())
            ),
            1
        );
        assert!(inventory.workers.is_empty());
        assert!(!registration.exists());
        assert!(!journal.exists());
    }

    #[test]
    fn missing_worktree_scopes_directory_protects_the_credential() {
        let dir = TestDirectory::new();
        let worktree = dir.worktree();
        fs::remove_dir_all(&worktree.git_dir).unwrap();
        let scopes = worktree.registration.parent().unwrap().to_owned();
        fs::remove_dir_all(&scopes).unwrap();
        let profile = format!("tree-{:024x}", 1);
        let mut inventory = Inventory::default();
        inventory
            .workers
            .insert(profile, test_worker("public-pin", Some(worktree)));
        let time = LAUNCH_WINDOW + 1;

        let plan = cleanup::plan(&inventory, time);
        assert_eq!(plan["counts"]["protected"], 1);
        assert_eq!(plan["reasons"][0]["reason"], "registration_unavailable");
        assert_eq!(
            sweep(
                &mut inventory,
                time,
                |_| unreachable!(),
                |_, _| panic!("scopes directory is unavailable")
            ),
            0
        );
        assert_eq!(inventory.workers.len(), 1);
        assert!(!scopes.exists());
    }

    #[test]
    fn dashboard_readers_use_standard_worker_retirement() {
        let time = LAUNCH_WINDOW + 1;
        let mut inventory = Inventory::default();
        let profile = format!("agent-{:026x}", 1);
        let mut worker = test_worker("reader", None);
        worker.dashboard_branches.insert("/task/review/".into());
        let pid = std::process::id();
        let live_stamp = worker_process_identity(pid).unwrap();
        worker.processes.insert(pid, live_stamp);
        inventory.workers.insert(profile.clone(), worker);
        assert_eq!(
            sweep(
                &mut inventory,
                time,
                |_| unreachable!(),
                |_, _| panic!("live reader")
            ),
            0
        );
        inventory
            .workers
            .get_mut(&profile)
            .unwrap()
            .processes
            .insert(pid, "other process start".into());
        let plan = cleanup::plan(&inventory, time);
        assert_eq!(plan["counts"]["eligible"], 1);
        assert_eq!(
            sweep(
                &mut inventory,
                time,
                |_| unreachable!(),
                |name, pin| {
                    assert_eq!((name, pin), (profile.as_str(), "reader"));
                    Ok(())
                }
            ),
            1
        );
    }

    #[test]
    fn retry_launch_window_and_shared_public_key_prevent_a_sweep() {
        let a = format!("agent-{:026x}", 1);
        let b = format!("agent-{:026x}", 2);
        let time = LAUNCH_WINDOW + 1;
        let mut inv = Inventory::default();
        let mut retry = test_worker("shared", None);
        retry.processes.insert(1, "previous-stamp".into());
        retry.launch_until = Some(time + LAUNCH_WINDOW);
        inv.workers.insert(a, retry);
        inv.workers.insert(b.clone(), test_worker("shared", None));
        assert_eq!(
            sweep(
                &mut inv,
                time,
                |_| unreachable!(),
                |_, _| panic!("shared custody must survive")
            ),
            0
        );
        inv.workers.remove(&b);
        assert_eq!(
            sweep(
                &mut inv,
                time,
                |_| unreachable!(),
                |_, _| panic!("provisioning retry must survive")
            ),
            0
        );
    }
}

#[test]
fn sweep_preserves_denied_reason_for_legacy_workers_and_removes_private_worker() {
    let active = "agent-11111111111111111111111111";
    let mut inv = Inventory::default();
    for (i, name) in std::iter::once(active.to_owned())
        .chain((0..25).map(|i| format!("agent-{i:026x}")))
        .enumerate()
    {
        inv.workers.insert(
            name.clone(),
            Worker {
                private_store: false,
                public_key: format!("public-{i}"),
                created: 0,
                processes: BTreeMap::new(),
                dashboard_branches: BTreeSet::new(),
                origin: String::new(),
                project: String::new(),
                operation: String::new(),
                launch_until: None,
                worktree: None,
            },
        );
        if name != active {
            inv.cleanup_pending.push(
                cleanup::Pending::worker(&name, cleanup::Stage::WorkerRemoval).with_error(
                    &keystore::profile_error(&name, "macOS Keychain locked or access denied"),
                ),
            );
        }
    }
    assert_eq!(
        sweep_classified(
            &mut inv,
            LAUNCH_WINDOW + 1,
            |_, _| Ok(()),
            |name, _| {
                if name == active {
                    Ok(())
                } else {
                    Err((
                        true,
                        keystore::profile_error(
                            name,
                            "noninteractive fixture requires an explicit keychain",
                        ),
                    ))
                }
            }
        ),
        1
    );
    assert!(!inv.workers.contains_key(active));
    assert_eq!(legacy_pending_count(&inv), 25);
    assert!(
        inv.cleanup_pending
            .iter()
            .all(|p| p.is_legacy() && p.denied_worker().is_some())
    );
}

#[test]
fn interrupted_private_sweep_and_worker_retry() {
    use std::process::Command;

    const CHILD: &str = "TIX_TEST_PRIVATE_SWEEP_CHILD";
    if env::var_os(CHILD).is_none() {
        let state = tempfile::tempdir().unwrap();
        for scenario in ["sweep", "retry"] {
            let result = Command::new(env::current_exe().unwrap())
                .env_clear()
                .env(CHILD, scenario)
                .env("HOME", state.path())
                .env("XDG_STATE_HOME", state.path())
                .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
                .args([
                    "--exact",
                    "lifecycle::interrupted_private_sweep_and_worker_retry",
                ])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{scenario}: {}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
        }
        return;
    }

    let profile = "agent-0123456789abcdef0123456789";
    let entry = format!("lease:{}", "ab".repeat(32));
    let public = tixology_identity::public_key(&hex::encode([1; 32])).unwrap();
    let path = inventory_path().unwrap();
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(
        path,
        serde_json::json!({
            "workers": {profile: {
                "created": 0, "processes": {}, "public_key": public, "private_store": true
            }},
            "leases": {entry: {"owner": public, "expires": 0, "private_store": true}}
        })
        .to_string(),
    )
    .unwrap();

    if env::var(CHILD).unwrap() == "retry" {
        let replacement = managed_key(profile, "", "", "", None)
            .unwrap_or_else(|error| panic!("private worker retry failed: {}", error.1));
        assert_ne!(replacement, public);
        return;
    }

    assert_eq!(collect_report(true).unwrap(), (2, 0));
    inventory(false, |inv, _| {
        assert!(inv.workers.is_empty());
        assert!(inv.leases.is_empty());
        assert!(inv.cleanup_pending.is_empty());
        Ok(())
    })
    .unwrap()
    .unwrap();
    assert_eq!(cleanup_status().unwrap()["legacy_pending_count"], 0);
}
