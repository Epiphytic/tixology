//! Local inventory of credentials created for disposable workers.
//! The inventory contains public references only. Secrets stay with the OS.
use crate::{CliError, failure, input_error, keystore};
use clap::Subcommand;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

type Result<T> = std::result::Result<T, CliError>;
const LAUNCH_WINDOW: i64 = 86400;
const AUTO_INTERVAL: i64 = 60;

#[derive(Subcommand)]
pub(crate) enum Command {
    Gc,
    /// Print the current worktree’s registered public signer and target
    Workspace,
    Attach {
        #[arg(long)]
        pid: u32,
    },
}

#[derive(Default, Deserialize, Serialize)]
struct Inventory {
    workers: BTreeMap<String, Worker>,
    leases: BTreeMap<String, Lease>,
    #[serde(default)]
    last_sweep: i64,
}
#[derive(Deserialize, Serialize)]
struct Worker {
    #[serde(default)]
    origin: String,
    #[serde(default)]
    project: String,
    #[serde(default)]
    operation: String,
    public_key: String,
    created: i64,
    processes: BTreeMap<u32, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    worktree: Option<Worktree>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
struct Worktree {
    root: PathBuf,
    registration: PathBuf,
    common_dir: PathBuf,
    git_dir: PathBuf,
}

impl Worktree {
    fn survives(&self) -> Result<bool> {
        // A repository on an offline volume may come back with all keys still in use.
        if !self.common_dir.try_exists().map_err(failure)? {
            return Ok(true);
        }
        if !self.git_dir.try_exists().map_err(failure)? {
            return Ok(false);
        }
        let current = crate::scope_config::worktree_location(&self.git_dir, &self.root)?;
        Ok(current.file_name() == self.registration.file_name())
    }

    fn remove_registration(&self, profile: &str, public_key: &str) -> Result<()> {
        use crate::scope_config::Binding;
        use crate::setup::config::{Config, lock};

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
        if !path.parent().unwrap().try_exists().map_err(failure)? {
            return Ok(());
        }
        // Enrollment takes this lock before the inventory lock. Never wait for it
        // while sweeping the inventory. A concurrent setup can finish first.
        let _lock = lock(path)?;
        let pending = path.with_extension("pending.json");
        let journal = path.with_extension("provision.env");
        for candidate in [path, &pending] {
            if let Some(binding) = Binding::read(candidate)?
                && (binding.profile != profile || binding.public_key != public_key)
            {
                return Err(input_error(
                    "worktree registration belongs to a different identity",
                ));
            }
        }
        if Config::open(&journal)?
            .get("PROFILE")
            .is_some_and(|value| value != profile)
        {
            return Err(input_error(
                "worktree enrollment belongs to a different profile",
            ));
        }
        for entry in [path, &pending, &journal, &path.with_extension("json.lock")] {
            match fs::remove_file(entry) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(failure(error)),
            }
        }
        Ok(())
    }
}
#[derive(Deserialize, Serialize)]
struct Lease {
    owner: String,
    expires: i64,
}

fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(failure)?
        .as_secs() as i64)
}

fn inventory_path() -> Option<PathBuf> {
    let base = env::var_os("XDG_STATE_HOME")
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
        })?;
    let provider = env::var_os("TIXOLOGY_KEYCHAIN").unwrap_or_default();
    let digest = hex::encode(Sha256::digest(provider.as_encoded_bytes()));
    Some(
        base.join("tixology/credentials")
            .join(format!("{digest}.json")),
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
    lock.lock().map_err(failure)?;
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
        .args(["-p", &pid.to_string(), "-o", "uid=,lstart="])
        .output()
        .map_err(failure)?;
    if !output.status.success() {
        if output.status.code() == Some(1) && output.stderr.is_empty() {
            return Ok(None);
        }
        return Err(failure("could not inspect worker process"));
    }
    let stamp = String::from_utf8(output.stdout).map_err(failure)?;
    Ok(Some(stamp.trim().to_owned()).filter(|s| !s.is_empty()))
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

pub(crate) fn worker(
    profile: &str,
    origin: &str,
    project: &str,
    operation: &str,
) -> Result<String> {
    managed_key(profile, origin, project, operation, None)
}

pub(crate) fn is_worktree_profile(name: &str) -> bool {
    name.strip_prefix("tree-").is_some_and(|suffix| {
        suffix.len() == 24 && suffix.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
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
    if !checkout.is_linked() || checkout.worktree_binding()? != registration {
        return Err(input_error("worktree registration does not match checkout"));
    }
    let common_dir = checkout.common_dir().to_owned();
    let worktree = Worktree {
        root: root.to_owned(),
        registration: registration.to_owned(),
        common_dir,
        git_dir: checkout.worktree_git_dir().to_owned(),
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
            && (prior.worktree.is_some() || worktree.is_some())
            && (prior.worktree != worktree
                || prior.origin != origin
                || prior.project != project
                || prior.operation != operation)
        {
            return Err(input_error(
                "existing worker registration does not match enrollment",
            ));
        }
        if let Some(secret) = keystore::find(profile, None)? {
            let public = tixology_identity::public_key(&secret).map_err(input_error)?;
            if inv
                .workers
                .get(profile)
                .is_none_or(|w| w.public_key != public)
            {
                return Err(input_error(
                    "existing identity is not the expected managed worker",
                ));
            }
            return Ok(public);
        }
        // Journal the expected public identity before creating its OS item.
        // A crash on either side can be retried without adopting a foreign key.
        keystore::generate_recorded(profile, None, |public| {
            inv.workers.insert(
                profile.to_owned(),
                Worker {
                    public_key: public.to_owned(),
                    origin: origin.to_owned(),
                    project: project.to_owned(),
                    operation: operation.to_owned(),
                    created: now()?,
                    processes: BTreeMap::new(),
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
    inventory(true, |inv, path| {
        inv.leases.insert(
            entry,
            Lease {
                owner: owner.to_owned(),
                expires,
            },
        );
        persist(path, &serde_json::to_vec(inv).map_err(failure)?)?;
        keystore::save_lease(origin, project, claim, token)
    })?;
    Ok(())
}

pub(crate) fn tracked(origin: &str, project: &str, claim: &str) -> Result<bool> {
    let entry = keystore::lease_entry(origin, project, claim)?;
    Ok(inventory(false, |inv, _| Ok(inv.leases.contains_key(&entry)))?.unwrap_or(false))
}

pub(crate) fn retire_lease(origin: &str, project: &str, claim: &str) -> Result<()> {
    let entry = keystore::lease_entry(origin, project, claim)?;
    inventory(false, |inv, _| {
        if inv.leases.contains_key(&entry) {
            keystore::delete_lease(&entry)?;
            inv.leases.remove(&entry);
        }
        Ok(())
    })?;
    Ok(())
}

pub(crate) fn attach(profile: Option<&str>, pid: u32) -> Result<()> {
    inventory(false, |inv, _| {
        if let Some(worker) = profile.and_then(|p| inv.workers.get_mut(p)) {
            let stamp =
                process_start(pid)?.ok_or_else(|| input_error("worker PID is not running"))?;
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
            worker.processes.insert(pid, stamp);
        }
        Ok(())
    })?;
    Ok(())
}

pub(crate) fn collect(force: bool) -> Result<usize> {
    Ok(inventory(false, |inv, _| {
        let time = now()?;
        if !force && (0..AUTO_INTERVAL).contains(&(time - inv.last_sweep)) {
            return Ok(0);
        }
        let mut count = 0;
        for name in inv
            .leases
            .iter()
            .filter(|(_, v)| v.expires <= time)
            .map(|(k, _)| k.clone())
            .collect::<Vec<_>>()
        {
            keystore::delete_lease(&name)?;
            inv.leases.remove(&name);
            count += 1;
        }
        let mut abandoned = Vec::new();
        let leased = inv
            .leases
            .values()
            .map(|lease| lease.owner.as_str())
            .collect::<std::collections::BTreeSet<_>>();
        for (name, w) in &mut inv.workers {
            if let Some(registration) = &w.worktree {
                if registration.survives()? {
                    continue;
                }
            } else if w.processes.is_empty() && time < w.created + LAUNCH_WINDOW {
                continue;
            }
            if leased.contains(w.public_key.as_str()) {
                continue;
            }
            let mut dead = Vec::new();
            for (pid, stamp) in &w.processes {
                if process_start(*pid)?.as_ref() != Some(stamp) {
                    dead.push(*pid);
                }
            }
            for pid in dead {
                w.processes.remove(&pid);
            }
            if w.processes.is_empty() {
                abandoned.push(name.clone());
            }
        }
        for name in abandoned {
            let worker = &inv.workers[&name];
            if let Some(worktree) = &worker.worktree {
                worktree.remove_registration(&name, &worker.public_key)?;
            }
            keystore::delete_worker(&name, &worker.public_key)?;
            inv.workers.remove(&name);
            count += 1;
        }
        inv.last_sweep = time;
        Ok(count)
    })?
    .unwrap_or_default())
}

#[cfg(test)]
mod worktree_tests {
    use super::*;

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
}
