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
    Ok(inventory(false, |inv, _| {
        Ok(inv
            .workers
            .get(profile)
            .filter(|w| !w.origin.is_empty() && !w.project.is_empty())
            .map(|w| (w.origin.clone(), w.project.clone())))
    })?
    .flatten())
}

pub(crate) fn worker(
    profile: &str,
    origin: &str,
    project: &str,
    operation: &str,
) -> Result<String> {
    inventory(true, |inv, path| {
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
            if w.processes.is_empty() && time < w.created + LAUNCH_WINDOW {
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
            keystore::delete_worker(&name, &inv.workers[&name].public_key)?;
            inv.workers.remove(&name);
            count += 1;
        }
        inv.last_sweep = time;
        Ok(count)
    })?
    .unwrap_or_default())
}
