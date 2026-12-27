use std::path::Path;

use serde_json::{Value, json};

use crate::{Error, Isolation, Network, Result};

/// Build a Lima 2.3 VZ instance description for an Apple Silicon host.
/// The caller supplies a private, verified image snapshot. Do not use this
/// profile for a job that requires disconnected or mutually isolated guests.
/// Host LAN services and outbound network destinations remain reachable.
pub fn lima_vz_config(image: &Path, isolation: &Isolation) -> Result<Value> {
    let image = image
        .to_str()
        .filter(|_| image.is_absolute())
        .ok_or(Error::Material)?;
    if isolation.network != Network::TrustedNat
        || !isolation.mounts.is_empty()
        || isolation.image_sha256 == [0; 32]
        || !(128..=1_048_576).contains(&isolation.disk_mib)
        || !(128..=1_048_576).contains(&isolation.memory_mib)
        || !(1..=128).contains(&isolation.vcpus)
    {
        return Err(Error::Definition);
    }

    let digest = isolation
        .image_sha256
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok(json!({
        "minimumLimaVersion": "2.3.0",
        "vmType": "vz",
        "arch": "aarch64",
        "images": [{"location": image, "arch": "aarch64", "digest": format!("sha256:{digest}")}],
        "cpus": isolation.vcpus,
        "memory": format!("{}MiB", isolation.memory_mib),
        "disk": format!("{}MiB", isolation.disk_mib),
        "mounts": [],
        "containerd": {"system": false, "user": false},
        "ssh": {"loadDotSSHPubKeys": false, "forwardAgent": false, "overVsock": true},
        "hostResolver": {"enabled": false},
        "networkOpts": {"hostLoopback": false},
        "propagateProxyEnv": false,
        "portForwards": [{"guestPortRange": [1, 65535], "ignore": true}],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MountPin;

    #[test]
    fn lima_requires_explicit_trusted_network() {
        let mut isolation = Isolation {
            image_sha256: [7; 32],
            mounts: vec![],
            network: Network::Disconnected,
            disk_mib: 8192,
            memory_mib: 1024,
            vcpus: 2,
            expires_at_ms: 99,
        };
        let image = Path::new("/private/vm/base.qcow2");
        assert!(lima_vz_config(image, &isolation).is_err());
        isolation.network = Network::TrustedNat;
        let config = lima_vz_config(image, &isolation).unwrap();
        assert_eq!(config["mounts"], serde_json::json!([]));
        assert_eq!(config["networkOpts"]["hostLoopback"], false);
        assert_eq!(config["ssh"]["forwardAgent"], false);
        assert_eq!(config["propagateProxyEnv"], false);
        assert_eq!(config["disk"], "8192MiB");
        assert_eq!(
            config["images"][0]["digest"],
            format!("sha256:{}", "07".repeat(32))
        );
        isolation.mounts.push(MountPin {
            guest_path: "/mnt/tix/secret".to_owned(),
            sha256: [8; 32],
        });
        assert!(lima_vz_config(image, &isolation).is_err());
    }
}

#[cfg(test)]
#[test]
fn exact_operation_has_a_stable_instance_name() {
    let fence = Fence {
        project: "p".into(),
        provider: "test".into(),
        generation: 1,
        shortage: "s".into(),
        token: [9; 32],
        definition: [3; 32],
        host_key: "h".into(),
    };
    let name = instance_name(&fence, "operation").unwrap();
    assert_eq!(name, instance_name(&fence.clone(), "operation").unwrap());
    assert_ne!(name, instance_name(&fence, "different").unwrap());
    assert_eq!(name.len(), 28);
}

use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt},
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_agent_provider::Fence;

use crate::{
    Boot, Evidence, Guest, Hypervisor, Identity, Key, Lookup, Observation, Query, model::identifier,
};

/// One trusted supervisor-owned instance namespace. Direct limactl mutations
/// in this namespace bypass the transport's operation lock and are unsupported.
/// An interrupted operation with a create intent and no instance stamp needs
/// operator reconciliation. Preserve the record and VM directory. Confirm
/// that the original create process has exited and match the owner, operation,
/// and Lima machine identity before stopping or removing an ambiguous VM.
pub struct Lima {
    binary: PathBuf,
    root: PathBuf,
    username: String,
}

#[derive(Serialize, Deserialize)]
struct Owner {
    identity: Identity,
    isolation: Isolation,
}

fn instance_name(fence: &Fence, token: &str) -> Option<String> {
    let bytes = serde_json::to_vec(&(fence, token)).ok()?;
    let digest = Sha256::digest(bytes);
    Some(format!(
        "tix-{}",
        digest[..12]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}

impl Lima {
    /// The root must exist and be private to the current account.
    pub fn open(binary: PathBuf, root: PathBuf, username: String) -> Result<Self> {
        if !binary.is_absolute()
            || !binary.is_file()
            || !identifier(&username)
            || root.canonicalize().ok().as_ref() != Some(&root)
        {
            return Err(Error::Definition);
        }
        let details = fs::metadata(&root).map_err(|_| Error::Material)?;
        if !details.is_dir()
            || details.mode() & 0o077 != 0
            || details.uid() != nix::unistd::Uid::current().as_raw()
        {
            return Err(Error::Definition);
        }
        for name in ["vm", "home", "records"] {
            match fs::DirBuilder::new().create(root.join(name)) {
                Ok(()) => (),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err(Error::Material),
            }
            let m = fs::symlink_metadata(root.join(name)).map_err(|_| Error::Material)?;
            if !m.is_dir() || m.uid() != details.uid() {
                return Err(Error::Definition);
            }
        }
        Ok(Self {
            binary,
            root,
            username,
        })
    }

    fn lock(&self) -> Option<File> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.root.join("lock"))
            .ok()?;
        lock.try_lock().ok()?;
        Some(lock)
    }

    fn exec_lock(&self) -> Option<File> {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(self.root.join("lock"))
            .ok()?;
        lock.try_lock_shared().ok()?;
        Some(lock)
    }

    fn run(&self, args: &[&str], deadline: Instant) -> Option<Vec<u8>> {
        self.run_with_input(args, None, deadline)
    }

    fn run_with_input(
        &self,
        args: &[&str],
        input: Option<&[u8]>,
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        if Instant::now() >= deadline {
            return None;
        }
        let stdin = if let Some(input) = input {
            let mut source = tempfile::tempfile_in(&self.root).ok()?;
            source.write_all(input).ok()?;
            std::io::Seek::rewind(&mut source).ok()?;
            Stdio::from(source)
        } else {
            Stdio::null()
        };
        self.run_with_stdin(args, stdin, deadline)
    }

    fn run_with_stdin(&self, args: &[&str], stdin: Stdio, deadline: Instant) -> Option<Vec<u8>> {
        if Instant::now() >= deadline {
            return None;
        }
        let mut stdout = tempfile::tempfile_in(&self.root).ok()?;
        let stderr = if cfg!(test) && std::env::var_os("TIX_TEST_WARM_DEBUG").is_some() {
            Stdio::inherit()
        } else {
            Stdio::null()
        };
        let mut child = Command::new(&self.binary)
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("LIMA_HOME", self.root.join("vm"))
            .env("USER", &self.username)
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .args(args)
            .stdin(stdin)
            .stdout(stdout.try_clone().ok()?)
            .stderr(stderr)
            .spawn()
            .ok()?;
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                if !status.success() {
                    return None;
                }
                break;
            }
            if Instant::now() >= deadline || stdout.metadata().ok()?.len() > 1_048_576 {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
            thread::sleep(
                Duration::from_millis(10).min(deadline.saturating_duration_since(Instant::now())),
            );
        }
        use std::io::{Seek, SeekFrom};
        stdout.seek(SeekFrom::Start(0)).ok()?;
        let mut bytes = Vec::new();
        stdout.take(1_048_577).read_to_end(&mut bytes).ok()?;
        (bytes.len() <= 1_048_576).then_some(bytes)
    }

    fn record_dir(&self, id: &str) -> PathBuf {
        self.root.join("records").join(id)
    }

    /// Recover only local staging files written before limactl could start.
    fn clear_staging(&self, id: &str, deadline: Instant) -> Option<()> {
        let record = self.record_dir(id);
        if !fs::symlink_metadata(&record).ok()?.is_dir()
            || fs::symlink_metadata(self.root.join("vm").join(id)).is_ok()
            || self.status(id, deadline)?.is_some()
        {
            return None;
        }
        let template = format!("{id}.yaml");
        let mut staged = Vec::new();
        for entry in fs::read_dir(&record).ok()? {
            let entry = entry.ok()?;
            if !entry.file_type().ok()?.is_file()
                || !matches!(entry.file_name().to_str()?, "base.qcow2" | "owner.json")
                    && entry.file_name() != template.as_str()
            {
                return None;
            }
            staged.push(entry.path());
        }
        for path in staged {
            fs::remove_file(path).ok()?;
        }
        fs::remove_dir(&record).ok()?;
        File::open(record.parent()?).ok()?.sync_all().ok()
    }

    fn owner(&self, id: &str) -> Option<Owner> {
        let file = File::open(self.record_dir(id).join("owner.json")).ok()?;
        let owner: Owner = serde_json::from_reader(file.take(65_536)).ok()?;
        (owner.identity.id == id
            && instance_name(&owner.identity.owner, &owner.identity.create_token)? == id)
            .then_some(owner)
    }

    fn status(&self, id: &str, deadline: Instant) -> Option<Option<String>> {
        let bytes = self.run(&["list", "--format", "json"], deadline)?;
        for line in std::str::from_utf8(&bytes).ok()?.lines() {
            let value: Value = serde_json::from_str(line).ok()?;
            if value["name"].as_str()? != id {
                continue;
            }
            let expected = self.root.join("vm").join(id);
            if Path::new(value["dir"].as_str()?) != expected {
                return None;
            }
            return Some(Some(value["status"].as_str()?.to_owned()));
        }
        Some(None)
    }

    fn instance_stamp(&self, id: &str) -> Option<String> {
        let dir = self.root.join("vm").join(id);
        let details = fs::symlink_metadata(&dir).ok()?;
        if !details.is_dir() {
            return None;
        }
        let config = fs::read(dir.join("lima.yaml")).ok()?;
        let machine = fs::read(dir.join("vz-identifier")).ok()?;
        let mut stamp = Sha256::new();
        stamp.update((config.len() as u64).to_be_bytes());
        stamp.update(config);
        stamp.update(machine);
        let digest = stamp.finalize();
        let hex = digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        Some(format!("{}:{}:{hex}", details.dev(), details.ino()))
    }

    fn observe(&self, lookup: &Lookup, deadline: Instant) -> Option<Observation> {
        self.observe_inner(lookup, deadline, true)
    }

    fn observe_inner(
        &self,
        lookup: &Lookup,
        deadline: Instant,
        allow_cleanup: bool,
    ) -> Option<Observation> {
        let id = match &lookup.key {
            Key::CreateToken(token) => instance_name(&lookup.owner, token)?,
            Key::Guest(id) if identifier(id) => id.clone(),
            _ => return None,
        };
        let record = self.record_dir(&id);
        let owner = self.owner(&id)?;
        if owner.identity.host != lookup.host || owner.identity.owner != lookup.owner {
            return None;
        }
        let status = self.status(&id, deadline)?;
        if status.is_some()
            && fs::read_to_string(record.join("instance")).ok()? != self.instance_stamp(&id)?
        {
            return None;
        }
        let evidence = match status.as_deref() {
            Some("Running" | "Stopped") => Evidence::Guest(Box::new(Guest {
                identity: owner.identity,
                isolation: owner.isolation,
                boot_ready: status.as_deref() == Some("Running")
                    && self
                        .run(
                            &[
                                "shell",
                                "--workdir",
                                "/tmp",
                                &id,
                                "--",
                                "test",
                                "-s",
                                "/run/lima-boot-done",
                            ],
                            deadline,
                        )
                        .is_some(),
                drained: status.as_deref() == Some("Stopped"),
            })),
            None if allow_cleanup
                && record.join("disposing").is_file()
                && !self.root.join("vm").join(&id).exists() =>
            {
                let image = record.join("base.qcow2");
                match fs::remove_file(image) {
                    Ok(()) => File::open(&record).ok()?.sync_all().ok()?,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    Err(_) => return None,
                }
                Evidence::Disposed
            }
            _ => return None,
        };
        Some(Observation {
            lookup: lookup.clone(),
            evidence,
        })
    }

    /// Stop the exact owned instance, then verify that it is drained.
    pub fn stop(&self, lookup: &Lookup, deadline: Instant) -> Option<Observation> {
        let _lock = self.lock()?;
        let previous = self.observe(lookup, deadline)?;
        let Evidence::Guest(guest) = previous.evidence else {
            return None;
        };
        if !guest.drained {
            self.run(&["stop", &guest.identity.id], deadline)?;
        }
        let stopped = self.observe(lookup, deadline)?;
        matches!(&stopped.evidence, Evidence::Guest(guest) if guest.drained).then_some(stopped)
    }
}

fn unexpired(expires_at_ms: u64) -> bool {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .is_ok_and(|now| now.as_millis() < u128::from(expires_at_ms))
}

fn write_new(path: &Path, bytes: &[u8]) -> Option<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .ok()?;
    output.write_all(bytes).ok()?;
    output.sync_all().ok()?;
    File::open(path.parent()?).ok()?.sync_all().ok()
}

fn copy_image(source: &File, path: &Path, deadline: Instant) -> Option<()> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o400)
        .open(path)
        .ok()?;
    let mut start = 0;
    let mut block = vec![0; 1024 * 1024];
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let count = source.read_at(&mut block, start).ok()?;
        if count == 0 {
            break;
        }
        output.write_all(&block[..count]).ok()?;
        start += count as u64;
    }
    output.sync_all().ok()
}

impl Hypervisor for Lima {
    fn create(&mut self, request: &Boot<'_>, deadline: Instant) -> Option<Observation> {
        let _lock = self.lock()?;
        if !request.mounts.is_empty()
            || !identifier(request.token)
            || !unexpired(request.isolation.expires_at_ms)
        {
            return None;
        }
        let id = instance_name(request.owner, request.token)?;
        let lookup = Lookup {
            host: request.host.to_owned(),
            owner: request.owner.clone(),
            key: Key::CreateToken(request.token.to_owned()),
            operation: request.token.to_owned(),
            query: Query::Settle,
        };
        let record = self.record_dir(&id);
        if record.exists() {
            if let Some(found) = self.observe(&lookup, deadline) {
                return Some(found);
            }
            self.clear_staging(&id, deadline)?;
        }
        if self.status(&id, deadline)?.is_some() || self.root.join("vm").join(&id).exists() {
            return None;
        }
        let image = record.join("base.qcow2");
        let config = lima_vz_config(&image, &request.isolation).ok()?;
        fs::create_dir(&record).ok()?;
        File::open(record.parent()?).ok()?.sync_all().ok()?;
        copy_image(request.image, &image, deadline)?;
        let owner = Owner {
            identity: Identity {
                host: request.host.to_owned(),
                owner: request.owner.clone(),
                id: id.clone(),
                create_token: request.token.to_owned(),
                overlay: request.overlay.clone(),
            },
            isolation: request.isolation.clone(),
        };
        write_new(
            &record.join("owner.json"),
            &serde_json::to_vec(&owner).ok()?,
        )?;
        let template = record.join(format!("{id}.yaml"));
        write_new(&template, &serde_json::to_vec(&config).ok()?)?;
        // Once this intent is durable, a missing or unmarked instance can
        // reflect a limactl process that is still running after a crash.
        // Preserve both record and instance for an operator to reconcile.
        write_new(&record.join("creating"), request.token.as_bytes())?;
        self.run(
            &["create", "--tty=false", "--name", &id, template.to_str()?],
            deadline,
        )?;
        write_new(
            &record.join("instance"),
            self.instance_stamp(&id)?.as_bytes(),
        )?;
        // Record ownership before starting. If start loses its response,
        // observe can still reconcile the running guest by its exact stamp.
        self.run(&["start", "--tty=false", &id], deadline)?;
        self.observe(&lookup, deadline)
    }

    fn lookup(&mut self, request: &Lookup, deadline: Instant) -> Option<Observation> {
        let _lock = self.lock()?;
        self.observe(request, deadline)
    }

    fn dispose(
        &mut self,
        expected: &Guest,
        operation: &str,
        deadline: Instant,
    ) -> Option<Observation> {
        let _lock = self.lock()?;
        let id = &expected.identity.id;
        let lookup = Lookup {
            host: expected.identity.host.clone(),
            owner: expected.identity.owner.clone(),
            key: Key::Guest(id.clone()),
            operation: operation.to_owned(),
            query: Query::Settle,
        };
        let current = self.observe(&lookup, deadline)?;
        if matches!(current.evidence, Evidence::Disposed) {
            return Some(current);
        }
        let Evidence::Guest(guest) = current.evidence else {
            return None;
        };
        if !guest.drained || guest.as_ref() != expected || !identifier(operation) {
            return None;
        }
        let record = self.record_dir(id);
        let intent_path = record.join("disposing");
        if !intent_path.is_file() {
            write_new(&intent_path, operation.as_bytes())?;
        } else if fs::read_to_string(&intent_path).ok()? != operation {
            return None;
        }
        self.run(&["delete", "--tty=false", id], deadline)?;
        self.observe(&lookup, deadline)
    }
}

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
#[test]
#[ignore = "requires Lima 2.3 and a reviewed native Debian cloud image"]
fn recovers_real_owned_guest_after_controller_restart() {
    use std::os::unix::fs::PermissionsExt;
    let binary = PathBuf::from(std::env::var_os("TIX_TEST_LIMACTL").unwrap());
    let image = File::open(std::env::var_os("TIX_TEST_LIMA_IMAGE").unwrap()).unwrap();
    let mut hasher = Sha256::new();
    std::io::copy(&mut &image, &mut hasher).unwrap();
    let image_sha256 = hasher.finalize().into();
    let dir = tempfile::Builder::new()
        .prefix("tv")
        .tempdir_in("/private/tmp")
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // Keep state for scoped recovery if the fixture fails after launch.
    let root = dir.keep();
    eprintln!("Lima test state {}", root.display());
    let driver =
        || Lima::open(binary.clone(), root.clone(), std::env::var("USER").unwrap()).unwrap();
    let fence = Fence {
        project: "probe".into(),
        provider: "lima".into(),
        generation: 1,
        shortage: "probe".into(),
        definition: [1; 32],
        token: [2; 32],
        host_key: "probe".into(),
    };
    struct FixtureCleanup(Lima, String);
    impl Drop for FixtureCleanup {
        fn drop(&mut self) {
            let (driver, id) = (&mut self.0, &self.1);
            if !driver.root.exists() {
                return;
            }
            let Some(owner) = driver.owner(id) else {
                return;
            };
            let deadline = Instant::now() + Duration::from_secs(30);
            let lookup = Lookup {
                host: owner.identity.host,
                owner: owner.identity.owner,
                key: Key::Guest(id.clone()),
                operation: "failed-probe".into(),
                query: Query::Settle,
            };
            let Some(Observation {
                evidence: Evidence::Guest(guest),
                ..
            }) = driver.lookup(&lookup, deadline)
            else {
                return;
            };
            if !guest.drained
                && (driver.instance_stamp(id)
                    != fs::read_to_string(driver.record_dir(id).join("instance")).ok()
                    || driver.run(&["stop", "-f", id], deadline).is_none())
            {
                return;
            }
            if let Some(Observation {
                evidence: Evidence::Guest(stopped),
                ..
            }) = driver.lookup(&lookup, deadline)
                && driver.dispose(&stopped, "failed-probe", deadline).is_some()
            {
                let _ = fs::remove_dir_all(&driver.root);
            }
        }
    }
    let _cleanup = FixtureCleanup(driver(), instance_name(&fence, "create").unwrap());
    let isolation = Isolation {
        image_sha256,
        mounts: vec![],
        network: Network::TrustedNat,
        disk_mib: 8192,
        memory_mib: 1024,
        vcpus: 2,
        expires_at_ms: 4_000_000_000_000,
    };
    let deadline = || Instant::now() + Duration::from_secs(180);
    let call = || Instant::now() + crate::adapter::MAX_TIMEOUT;
    let start = Instant::now();
    // The coordinator deliberately drops the create response and transport.
    let _ = driver().create(
        &Boot {
            host: "probe",
            owner: &fence,
            token: "create",
            overlay: "tix-overlay-create".into(),
            isolation: isolation.clone(),
            image: &image,
            mounts: vec![],
        },
        call(),
    );
    eprintln!("create elapsed {:?}", start.elapsed());
    let create = Lookup {
        host: "probe".into(),
        owner: fence,
        key: Key::CreateToken("create".into()),
        operation: "create".into(),
        query: Query::Settle,
    };
    let mut restarted = driver();
    let settled = Instant::now() + Duration::from_secs(90);
    let running = loop {
        let observation = driver().lookup(&create, call());
        if let Some(Observation {
            evidence: Evidence::Guest(guest),
            ..
        }) = observation
            && guest.boot_ready
        {
            break guest;
        }
        if Instant::now() >= settled {
            panic!("guest not recovered within 90s");
        }
        thread::sleep(Duration::from_millis(250));
    };
    eprintln!("create and reconcile elapsed {:?}", start.elapsed());
    let lookup = Lookup {
        key: Key::Guest(running.identity.id.clone()),
        ..create
    };
    if std::env::var_os("TIX_TEST_LIMA_PODMAN").is_some() {
        let name = &running.identity.id;
        // Provision tools in this disposable qualification guest.
        restarted
            .run(
                &[
                    "shell",
                    "--workdir",
                    "/tmp",
                    name,
                    "--",
                    "sh",
                    "-ec",
                    "sudo apt-get update >&2 && sudo apt-get install -y podman busybox-static >&2",
                ],
                deadline(),
            )
            .expect("install Podman and BusyBox");
        let image = restarted.run(&["shell", "--workdir", "/tmp", name, "--", "sh", "-ec",
            r#"mkdir -p /tmp/tix-rootfs/bin /tmp/tix-rootfs/usr/local/libexec
cp /usr/bin/busybox /tmp/tix-rootfs/bin/
for app in sh find mkdir rm env; do ln -s busybox /tmp/tix-rootfs/bin/$app; done
cat > /tmp/tix-rootfs/usr/local/libexec/tix-assignment <<'RUNNER'
#!/bin/sh
set -eu
[ ! -e marker ] && [ ! -e "$HOME/marker" ]
for shared in /tmp/pollution /run/pollution /dev/shm/pollution /etc/hosts /etc/hostname /etc/resolv.conf; do
    if (printf x >"$shared") 2>/dev/null; then exit 76; fi
done
read -r input
if [ "$input" = orphan ]; then
    /bin/busybox sleep 30 </dev/null >/dev/null 2>&1 &
fi
printf '%s:%s:%s
' "$1" "$2" "$input"
printf x >"$HOME/marker"
RUNNER
chmod +x /tmp/tix-rootfs/usr/local/libexec/tix-assignment
tar -C /tmp/tix-rootfs -cf - . | podman import --change 'CMD ["/bin/busybox","sleep","600"]' - tix-probe"#
        ], deadline()).expect("import pinned local fixture image");
        let image = String::from_utf8(image).unwrap();
        let container = restarted
            .start_workspace_container(&lookup, "fixture", image.trim(), 2, deadline())
            .expect("rootless container starts");
        assert!(container.running);
        restarted
            .exec_workspace(
                &lookup,
                "fixture",
                &container,
                &["/bin/busybox", "touch", "/workspace/first"],
                deadline(),
            )
            .expect("writable workspace");
        assert_eq!(
            driver()
                .inspect_container(&lookup, "fixture", deadline())
                .unwrap(),
            container
        );
        let second = restarted
            .start_workspace_container(&lookup, "second", image.trim(), 2, deadline())
            .unwrap();
        assert_ne!(container.id, second.id);
        restarted
            .exec_workspace(
                &lookup,
                "second",
                &second,
                &["/bin/busybox", "test", "!", "-e", "/workspace/first"],
                deadline(),
            )
            .expect("fresh workspace");
        assert!(
            driver()
                .inspect_container(&lookup, "fixture", deadline())
                .unwrap()
                .running
        );
        assert!(
            driver()
                .start_workspace_container(&lookup, "fixture", image.trim(), 1, deadline())
                .is_none()
        );

        let barrier = std::sync::Barrier::new(2);
        thread::scope(|scope| {
            let execute = |token: &str, handle: &Container| {
                barrier.wait();
                driver()
                    .exec_workspace(
                        &lookup,
                        token,
                        handle,
                        &["/bin/busybox", "sleep", "1"],
                        deadline(),
                    )
                    .expect("Independent workspace commands can overlap");
            };
            let first_handle = &container;
            let first = scope.spawn(move || execute("fixture", first_handle));
            execute("second", &second);
            first.join().unwrap();
        });

        let warm = restarted
            .start_warm_container(&lookup, "warm", image.trim(), 2, deadline())
            .expect("start warm runner");
        for (generation, grade, label) in [
            (1, WarmIsolation::Process, "process"),
            (2, WarmIsolation::Worktree, "worktree"),
        ] {
            let digest = format!("{generation:064x}");
            let output = driver()
                .exec_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    WarmAssignment {
                        generation,
                        digest: &digest,
                        isolation: grade,
                    },
                    b"private fixture
",
                    deadline(),
                )
                .expect("warm assignment completes with exact receipt");
            assert_eq!(
                String::from_utf8(output).unwrap(),
                format!(
                    "{digest}:{label}:private fixture
"
                )
            );
        }
        assert!(
            driver()
                .exec_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    WarmAssignment {
                        generation: 1,
                        digest: &format!("{:064x}", 1),
                        isolation: WarmIsolation::Process
                    },
                    b"replay
",
                    deadline(),
                )
                .is_none()
        );

        let digest = format!("{:064x}", 3);
        let assignment = |generation| WarmAssignment {
            generation,
            digest: digest.as_str(),
            isolation: WarmIsolation::Process,
        };
        let mut settled: Option<[u8; 32]> = None;
        assert!(
            driver()
                .exec_warm_assignment_checked(
                    &lookup,
                    "warm",
                    &warm,
                    assignment(3),
                    b"settle but interrupt\n",
                    deadline(),
                    |output| {
                        settled = Some(Sha256::digest(output).into());
                        false
                    },
                )
                .is_none()
        );
        let settled = settled.expect("runner produced output before interruption");
        assert!(
            driver()
                .recover_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    assignment(2),
                    deadline(),
                    |_| panic!("stale proof callback"),
                )
                .is_none()
        );
        assert!(
            driver()
                .recover_warm_assignment(&lookup, "warm", &warm, assignment(3), deadline(), |_| {
                    false
                },)
                .is_none()
        );
        restarted
            .podman(
                name,
                &[
                    "exec",
                    &warm.id,
                    "/bin/busybox",
                    "touch",
                    "/workspace/unowned",
                ],
                deadline(),
            )
            .unwrap();
        assert!(
            driver()
                .recover_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    assignment(3),
                    deadline(),
                    |hash| hash == settled,
                )
                .is_none()
        );
        restarted
            .podman(
                name,
                &[
                    "exec",
                    &warm.id,
                    "/bin/busybox",
                    "test",
                    "-f",
                    &format!("/workspace/assignment-{digest}/home/marker"),
                ],
                deadline(),
            )
            .expect("dirty recovery preserves owned output");
        restarted
            .podman(
                name,
                &["exec", &warm.id, "/bin/busybox", "rm", "/workspace/unowned"],
                deadline(),
            )
            .unwrap();
        let dirty = format!("/workspace/assignment-{digest}/work/uncommitted");
        restarted
            .podman(
                name,
                &["exec", &warm.id, "/bin/busybox", "touch", &dirty],
                deadline(),
            )
            .unwrap();
        assert!(
            driver()
                .recover_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    assignment(3),
                    deadline(),
                    |hash| hash == settled,
                )
                .is_none()
        );
        restarted
            .podman(
                name,
                &["exec", &warm.id, "/bin/busybox", "test", "-f", &dirty],
                deadline(),
            )
            .expect("uncommitted work is preserved");
        restarted
            .podman(
                name,
                &["exec", &warm.id, "/bin/busybox", "rm", &dirty],
                deadline(),
            )
            .unwrap();
        driver()
            .recover_warm_assignment(&lookup, "warm", &warm, assignment(3), deadline(), |hash| {
                hash == settled
            })
            .expect("restart reconciles exact settled output");
        driver()
            .recover_warm_assignment(&lookup, "warm", &warm, assignment(3), deadline(), |hash| {
                hash == settled
            })
            .expect("settled cleanup replay is idempotent");

        let digest = format!("{:064x}", 4);
        assert!(
            driver()
                .exec_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    WarmAssignment {
                        generation: 4,
                        digest: &digest,
                        isolation: WarmIsolation::Process
                    },
                    b"orphan
",
                    deadline(),
                )
                .is_none()
        );
        restarted
            .podman(
                name,
                &[
                    "exec",
                    &warm.id,
                    "/bin/busybox",
                    "test",
                    "-f",
                    &format!("/workspace/assignment-{digest}/home/marker"),
                ],
                deadline(),
            )
            .expect("uncertain output preserved");
        assert!(
            driver()
                .recover_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    WarmAssignment {
                        generation: 4,
                        digest: &digest,
                        isolation: WarmIsolation::Process,
                    },
                    deadline(),
                    |_| panic!("orphan output must never be recoverable"),
                )
                .is_none()
        );
        assert!(
            driver()
                .exec_warm_assignment(
                    &lookup,
                    "warm",
                    &warm,
                    WarmAssignment {
                        generation: 5,
                        digest: &format!("{:064x}", 5),
                        isolation: WarmIsolation::Process
                    },
                    b"next
",
                    deadline(),
                )
                .is_none()
        );
        restarted
            .remove_container(&lookup, "warm", &warm, deadline())
            .expect("remove warm runner");
        // Old warm profiles may be inspected for explicit retirement.
        let legacy_token = "legacy-warm";
        let legacy_name = instance_name(&running.identity.owner, legacy_token).unwrap();
        let owner = format!("org.tixology.operation={legacy_name}");
        restarted
            .podman(
                name,
                &[
                    "create",
                    "--name",
                    &legacy_name,
                    "--label",
                    &owner,
                    "--network=none",
                    "--ipc=none",
                    "--read-only",
                    "--read-only-tmpfs=false",
                    "--label",
                    "org.tixology.warm=true",
                    "--label",
                    "org.tixology.slots=2",
                    "--tmpfs",
                    "/workspace:rw,nosuid,nodev,size=96m",
                    "--memory=402653184",
                    "--memory-swap=402653184",
                    "--cpu-period=100000",
                    "--cpu-quota=75000",
                    image.trim(),
                ],
                deadline(),
            )
            .expect("old warm profile exists");
        let legacy = restarted
            .inspect_container(&lookup, legacy_token, deadline())
            .unwrap();
        assert!(legacy.declared_warm && !legacy.warm);
        assert!(
            restarted
                .start_warm_container(&lookup, legacy_token, image.trim(), 2, deadline())
                .is_none()
        );
        assert!(
            restarted
                .start_workspace_container(&lookup, legacy_token, image.trim(), 2, deadline())
                .is_none()
        );
        restarted
            .remove_container(&lookup, legacy_token, &legacy, deadline())
            .expect("retire exact legacy container");
        assert!(
            restarted
                .inspect_container(&lookup, legacy_token, deadline())
                .is_none()
        );
        if let Some(tar) = std::env::var_os("TIX_TEST_WARM_ROOTFS") {
            let tar = PathBuf::from(tar).canonicalize().unwrap();
            assert!(tar.is_file());
            let source = File::open(tar).unwrap();
            let image = restarted
                .run_with_stdin(
                    &[
                        "shell",
                        "--workdir",
                        "/tmp",
                        name,
                        "--",
                        "podman",
                        "import",
                        "--change",
                        "CMD [\"/usr/local/libexec/tix-fixture-init\"]",
                        "-",
                        "tix-native-warm-fixture",
                    ],
                    Stdio::from(source),
                    deadline(),
                )
                .expect("stream local native test rootfs into disposable guest");
            let image = std::str::from_utf8(&image).unwrap().trim();
            let native = restarted
                .start_warm_container(&lookup, "native-warm", image, 2, deadline())
                .expect("start native warm runner");
            let mut pids = std::collections::BTreeSet::new();
            let mut sessions = std::collections::BTreeSet::new();
            for (index, tag) in ["codex-1", "codex-2", "opencode-1", "opencode-2"]
                .into_iter()
                .enumerate()
            {
                let generation = index as u64 + 1;
                let digest = format!("{generation:064x}");
                let engine = tag.split_once('-').unwrap().0;
                let model = if engine == "codex" {
                    "gpt-6.2"
                } else {
                    "synthetic"
                };
                let port = 41_371;
                let input = serde_json::to_vec(&serde_json::json!({
                    "generation": generation, "digest": digest, "engine": engine,
                    "model": model, "prompt": format!("warm-ticket-{tag}"), "provider_port": port
                }))
                .unwrap();
                let output = driver()
                    .exec_warm_assignment(
                        &lookup,
                        "native-warm",
                        &native,
                        WarmAssignment {
                            generation,
                            digest: &digest,
                            isolation: WarmIsolation::Worktree,
                        },
                        &input,
                        deadline(),
                    )
                    .unwrap_or_else(|| {
                        if std::env::var_os("TIX_TEST_WARM_DEBUG").is_some() {
                            if let Some(processes) = restarted.podman(
                                name,
                                &["top", &native.id, "pid", "comm", "state"],
                                deadline(),
                            ) {
                                eprintln!(
                                    "native fixture {tag} remaining processes:\n{}",
                                    String::from_utf8_lossy(&processes)
                                );
                            }
                            let workspace = format!("/workspace/assignment-{digest}");
                            let present = restarted
                                .podman(
                                    name,
                                    &[
                                        "exec",
                                        &native.id,
                                        "/bin/sh",
                                        "-c",
                                        "test -d \"$1\"",
                                        "probe",
                                        &workspace,
                                    ],
                                    deadline(),
                                )
                                .is_some();
                            eprintln!("native fixture {tag} workspace preserved: {present}");
                        }
                        panic!("native warm runner failed for {tag}");
                    });
                let receipt: Value =
                    serde_json::from_slice(&output).expect("valid fixture receipt");
                assert!(
                    receipt["engine"].as_str() == Some(engine)
                        && receipt["model"].as_str() == Some(model)
                        && receipt["digest"].as_str() == Some(digest.as_str())
                        && receipt["generation"].as_u64() == Some(generation)
                        && receipt["provider_port"].as_u64() == Some(port),
                    "assignment receipt pins match",
                );
                let pid = receipt["pid"]
                    .as_u64()
                    .filter(|pid| *pid != 0)
                    .expect("positive fixture PID");
                assert!(pids.insert(pid), "fresh fixture process");
                let session = receipt["startup"]["session"]
                    .as_str()
                    .filter(|text| !text.is_empty())
                    .expect("fixture session");
                assert!(sessions.insert(session.to_owned()), "fresh fixture session");
                assert!(
                    receipt["completion"]["turn"]
                        .as_str()
                        .is_some_and(|text| !text.is_empty())
                        && receipt["completion"]["session"].as_str() == Some(session)
                        && receipt["handoff"]["session"].as_str() == Some(session)
                        && receipt["completion"]["turn"] == receipt["handoff"]["turn"]
                        && receipt["handoff"]["status"] == "completed",
                    "fixture handoff matches completed turn",
                );
                eprintln!("native warm fixture {tag} succeeded");
            }
            restarted
                .remove_container(&lookup, "native-warm", &native, deadline())
                .expect("remove native warm fixture");
        }
        // Expire the test guest without waiting for the fixture's long deadline.
        let record = restarted.record_dir(name).join("owner.json");
        let mut expired = restarted.owner(name).unwrap();
        expired.isolation.expires_at_ms = 1;
        fs::write(record, serde_json::to_vec(&expired).unwrap()).unwrap();
        assert!(
            restarted
                .exec_workspace(
                    &lookup,
                    "second",
                    &second,
                    &["/bin/busybox", "true"],
                    deadline()
                )
                .is_none()
        );
        restarted
            .remove_container(&lookup, "fixture", &container, deadline())
            .expect("remove exact container");
        assert!(
            driver()
                .inspect_container(&lookup, "fixture", deadline())
                .is_none()
        );
        restarted
            .remove_container(&lookup, "second", &second, deadline())
            .unwrap();
    }
    let start = Instant::now();
    let Evidence::Guest(stopped) = restarted.stop(&lookup, deadline()).unwrap().evidence else {
        panic!("guest not stopped");
    };
    assert!(stopped.drained);
    let mut foreign = stopped.as_ref().clone();
    foreign.identity.owner.generation += 1;
    assert!(restarted.dispose(&foreign, "wrong", deadline()).is_none());

    assert!(matches!(
        restarted
            .dispose(&stopped, "destroy", deadline())
            .unwrap()
            .evidence,
        Evidence::Disposed
    ));
    assert!(matches!(
        driver().lookup(&lookup, deadline()).unwrap().evidence,
        Evidence::Disposed
    ));
    eprintln!("stop and delete elapsed {:?}", start.elapsed());
    assert!(running.boot_ready);
    fs::remove_dir_all(root).unwrap();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct WorkspaceLimits {
    memory_bytes: u64,
    cpu_quota: u64,
    tmpfs_mib: u64,
}

impl WorkspaceLimits {
    fn new(memory_mib: u32, vcpus: u32, slots: u32) -> Option<Self> {
        if slots == 0 {
            return None;
        }
        let memory_mib = u64::from(memory_mib) * 3 / 4 / u64::from(slots);
        let cpu_quota = u64::from(vcpus) * 75_000 / u64::from(slots);
        if memory_mib < 32 || cpu_quota < 1_000 {
            return None;
        }
        Some(Self {
            memory_bytes: memory_mib * 1_048_576,
            cpu_quota,
            tmpfs_mib: (memory_mib / 4).min(256),
        })
    }

    fn mount_matches(self, actual: &str) -> bool {
        let size = format!("size={}m", self.tmpfs_mib);
        let mut options = actual
            .split(',')
            .filter(|option| !matches!(*option, "rprivate" | "tmpcopyup"))
            .collect::<Vec<_>>();
        options.sort_unstable();
        options == ["nodev", "nosuid", "rw", size.as_str()]
    }

    fn inspect_matches(self, info: &Value) -> bool {
        let host = &info["HostConfig"];
        host["Tmpfs"].as_object().is_some_and(|mounts| {
            mounts.len() == 1
                && mounts
                    .get("/workspace")
                    .and_then(Value::as_str)
                    .is_some_and(|opts| self.mount_matches(opts))
        }) && host["Memory"].as_u64() == Some(self.memory_bytes)
            && host["MemorySwap"].as_u64() == Some(self.memory_bytes)
            && host["CpuPeriod"].as_u64() == Some(100_000)
            && host["CpuQuota"].as_u64() == Some(self.cpu_quota)
    }
}

impl Guest {
    pub fn is_unexpired(&self) -> bool {
        unexpired(self.isolation.expires_at_ms)
    }
}

/// Immutable identity of a rootless container in an owned guest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Container {
    pub id: String,
    pub running: bool,
    limits: Option<WorkspaceLimits>,
    warm: bool,
    declared_warm: bool,
}

impl Lima {
    fn podman(&self, id: &str, args: &[&str], deadline: Instant) -> Option<Vec<u8>> {
        let mut shell = vec!["shell", "--workdir", "/tmp", id, "--", "podman"];
        shell.extend(args);
        self.run(&shell, deadline)
    }

    fn running_guest(&self, guest: &Lookup, deadline: Instant) -> Option<Guest> {
        let Evidence::Guest(found) = self.observe_inner(guest, deadline, false)?.evidence else {
            return None;
        };
        found.boot_ready.then_some(*found)
    }

    fn inspect_owned_container(
        &self,
        guest: &Guest,
        token: &str,
        deadline: Instant,
    ) -> Option<Container> {
        let name = instance_name(&guest.identity.owner, token)?;
        let bytes = self.podman(
            &guest.identity.id,
            &["inspect", "--type", "container", &name],
            deadline,
        )?;
        let response: Value = serde_json::from_slice(&bytes).ok()?;
        let info = response.as_array()?.first()?;
        let id = info["Id"].as_str()?;
        if info["Config"]["Labels"]["org.tixology.operation"].as_str()? != name
            || id.len() != 64
            || !id.bytes().all(|b| b.is_ascii_hexdigit())
            || info["HostConfig"]["NetworkMode"].as_str()? != "none"
            || info["HostConfig"]["Privileged"].as_bool()?
            || info["Mounts"]
                .as_array()?
                .iter()
                .any(|mount| mount["Type"] != "tmpfs" || mount["Destination"] != "/workspace")
        {
            return None;
        }
        let limits = info["Config"]["Labels"]["org.tixology.slots"]
            .as_str()
            .and_then(|slots| slots.parse().ok())
            .and_then(|slots| {
                WorkspaceLimits::new(guest.isolation.memory_mib, guest.isolation.vcpus, slots)
            })
            .filter(|limits| limits.inspect_matches(info));
        let declared_warm = info["Config"]["Labels"]["org.tixology.warm"] == "true";
        let warm = declared_warm
            && info["Config"]["Labels"]["org.tixology.warm-profile"] == "settled-v2"
            && info["HostConfig"]["ReadonlyRootfs"] == true
            && info["HostConfig"]["IpcMode"] == "none"
            && limits.is_some();
        Some(Container {
            warm,
            declared_warm,
            id: id.to_owned(),
            running: info["State"]["Running"].as_bool()?,
            limits,
        })
    }

    /// Start a rootless, networkless container from a preloaded exact image ID.
    /// The image entrypoint runs with a read-only root filesystem and no mounts.
    pub fn start_container(
        &self,
        guest: &Lookup,
        token: &str,
        image: &str,
        deadline: Instant,
    ) -> Option<Container> {
        self.start_container_inner(guest, token, image, deadline, (None, false))
    }

    /// Start a container with a fresh writable, bounded workspace in memory.
    pub fn start_workspace_container(
        &self,
        guest: &Lookup,
        token: &str,
        image: &str,
        slots: u32,
        deadline: Instant,
    ) -> Option<Container> {
        self.start_container_inner(guest, token, image, deadline, (Some(slots), false))
    }

    /// Start a reviewed warm runner with only its assignment tmpfs writable.
    pub fn start_warm_container(
        &self,
        guest: &Lookup,
        token: &str,
        image: &str,
        slots: u32,
        deadline: Instant,
    ) -> Option<Container> {
        self.start_container_inner(guest, token, image, deadline, (Some(slots), true))
    }

    fn start_container_inner(
        &self,
        guest: &Lookup,
        token: &str,
        image: &str,
        deadline: Instant,
        profile: (Option<u32>, bool),
    ) -> Option<Container> {
        let (slots, warm) = profile;
        let _lock = self.lock()?;
        let hash = image.strip_prefix("sha256:")?;
        if hash.len() != 64
            || !hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            || !identifier(token)
        {
            return None;
        }
        let guest = self.running_guest(guest, deadline)?;
        if !guest.is_unexpired() {
            return None;
        }
        let id = &guest.identity.id;
        let mode = self.podman(
            id,
            &["info", "--format", "{{.Host.Security.Rootless}}"],
            deadline,
        )?;
        if std::str::from_utf8(&mode).ok()?.trim() != "true" {
            return None;
        }
        let name = instance_name(&guest.identity.owner, token)?;
        let label = format!("org.tixology.operation={name}");
        let limits = if let Some(slots) = slots {
            Some(WorkspaceLimits::new(
                guest.isolation.memory_mib,
                guest.isolation.vcpus,
                slots,
            )?)
        } else {
            None
        };
        let quota = limits
            .map_or(u64::from(guest.isolation.vcpus) * 100_000, |l| l.cpu_quota)
            .to_string();
        let memory = limits
            .map_or(u64::from(guest.isolation.memory_mib) * 1_048_576, |l| {
                l.memory_bytes
            })
            .to_string();
        let mut arguments = vec![
            "create",
            "--name",
            &name,
            "--label",
            &label,
            "--pull=never",
            "--network=none",
            "--security-opt=no-new-privileges",
            "--cap-drop=ALL",
            "--read-only",
            "--image-volume=ignore",
            "--http-proxy=false",
            "--pids-limit=256",
            "--memory",
            &memory,
            "--memory-swap",
            &memory,
            "--cpu-period=100000",
            "--cpu-quota",
            &quota,
        ];
        let workspace;
        let slots_label;
        if let (Some(limits), Some(slots)) = (limits, slots) {
            workspace = format!("/workspace:rw,nosuid,nodev,size={}m", limits.tmpfs_mib);
            slots_label = format!("org.tixology.slots={slots}");
            arguments.extend(["--tmpfs", &workspace, "--label", &slots_label]);
        }
        if warm {
            arguments.extend([
                "--read-only-tmpfs=false",
                "--no-hosts",
                "--no-hostname",
                "--ipc=none",
                "--label",
                "org.tixology.warm=true",
                "--label",
                "org.tixology.warm-profile=settled-v2",
            ]);
        }
        arguments.push(image);
        let _ = self.podman(id, &arguments, deadline);
        let container = self.inspect_owned_container(&guest, token, deadline)?;
        let reported = self.podman(
            id,
            &[
                "inspect",
                "--type",
                "container",
                "--format",
                "{{.Image}}",
                &container.id,
            ],
            deadline,
        )?;
        let reported = std::str::from_utf8(&reported).ok()?.trim();
        if reported.strip_prefix("sha256:").unwrap_or(reported) != hash {
            return None;
        }
        if container.limits != limits || container.warm != warm || container.declared_warm != warm {
            return None;
        }
        if !container.running {
            let state = self.podman(
                id,
                &[
                    "inspect",
                    "--type",
                    "container",
                    "--format",
                    "{{.State.Status}}",
                    &container.id,
                ],
                deadline,
            )?;
            if matches!(
                std::str::from_utf8(&state).ok()?.trim(),
                "created" | "configured"
            ) {
                self.podman(id, &["start", &container.id], deadline)?;
            }
        }
        self.inspect_owned_container(&guest, token, deadline)
    }

    /// Run a bounded trusted command in an exact workspace container.
    /// The guest receives only the command arguments and the container workspace.
    pub fn exec_workspace(
        &self,
        guest: &Lookup,
        token: &str,
        expected: &Container,
        command: &[&str],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        if command
            .first()
            .is_none_or(|program| !program.starts_with('/'))
        {
            return None;
        }
        let _lock = self.exec_lock()?;
        let guest = self.running_guest(guest, deadline)?;
        if !guest.is_unexpired() {
            return None;
        }
        let current = self.inspect_owned_container(&guest, token, deadline)?;
        if !current.running
            || current.id != expected.id
            || current.declared_warm
            || current.limits.is_none()
            || current.limits != expected.limits
        {
            return None;
        }
        let _container = self.container_exec_lock(&guest.identity.id, &current.id)?;
        if self
            .record_dir(&guest.identity.id)
            .join(format!("warm-{}.json", current.id))
            .exists()
        {
            return None;
        }
        let mut args = vec!["exec", "--workdir", "/workspace", &current.id];
        args.extend_from_slice(command);
        self.podman(&guest.identity.id, &args, deadline)
    }

    /// Inspect ownership for explicit retirement, including older warm
    /// profiles which do not satisfy the current execution contract.
    pub fn inspect_container(
        &self,
        guest: &Lookup,
        token: &str,
        deadline: Instant,
    ) -> Option<Container> {
        let _lock = self.lock()?;
        self.inspect_owned_container(&self.running_guest(guest, deadline)?, token, deadline)
    }

    /// Stop and remove only the exact container currently owned by the operation.
    pub fn remove_container(
        &self,
        guest: &Lookup,
        token: &str,
        expected: &Container,
        deadline: Instant,
    ) -> Option<()> {
        let _lock = self.lock()?;
        let guest = self.running_guest(guest, deadline)?;
        let current = self.inspect_owned_container(&guest, token, deadline)?;
        if current.id != expected.id {
            return None;
        }
        if current.running {
            self.podman(
                &guest.identity.id,
                &["stop", "--time", "5", &current.id],
                deadline,
            )?;
        }
        self.podman(&guest.identity.id, &["rm", &current.id], deadline)?;
        let record = self.record_dir(&guest.identity.id);
        for extension in ["json", "lock"] {
            let path = record.join(format!("warm-{}.{extension}", current.id));
            match fs::remove_file(path) {
                Ok(()) => (),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return None,
            }
        }
        File::open(record).ok()?.sync_all().ok()
    }
}

#[cfg(test)]
#[test]
fn retries_pre_create_staging_and_preserves_ambiguous_state() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let host = Lima::open(
        "/usr/bin/true".into(),
        temp.path().canonicalize().unwrap(),
        "tester".into(),
    )
    .unwrap();
    let id = "tix-123";
    let record = host.record_dir(id);
    fs::create_dir(&record).unwrap();
    fs::write(record.join("base.qcow2"), "incomplete").unwrap();
    assert_eq!(
        host.clear_staging(id, Instant::now() + Duration::from_secs(1)),
        Some(())
    );
    assert!(!record.exists());

    fs::create_dir(&record).unwrap();
    fs::write(record.join("creating"), "").unwrap();
    assert_eq!(
        host.clear_staging(id, Instant::now() + Duration::from_secs(1)),
        None
    );
    assert!(record.join("creating").is_file());
    fs::remove_file(record.join("creating")).unwrap();
    fs::create_dir(host.root.join("vm").join(id)).unwrap();
    assert_eq!(
        host.clear_staging(id, Instant::now() + Duration::from_secs(1)),
        None
    );
    assert!(host.root.join("vm").join(id).is_dir());
}

#[test]
fn validates_exact_workspace_options_and_divides_limits() {
    let limits = WorkspaceLimits::new(2048, 4, 2).unwrap();
    assert_eq!(
        (limits.memory_bytes, limits.cpu_quota, limits.tmpfs_mib),
        (768 * 1048576, 150000, 192)
    );
    assert!(WorkspaceLimits::new(2048, 4, 0).is_none());
    assert!(limits.mount_matches("rw,nosuid,nodev,size=192m"));
    assert!(limits.mount_matches("rw,nosuid,nodev,size=192m,rprivate,tmpcopyup"));
    assert!(!limits.mount_matches("rw,nosuid,nodev,size=192m,rshared"));
    assert!(!limits.mount_matches("rw,nosuid,nodev,size=192mbad"));
    assert!(!limits.mount_matches("rw,nosuid,size=192m"));
    assert!(!limits.mount_matches("rw,nosuid,nodev,size=192m,size=1000m"));
}

#[test]
fn independent_exec_locks_compose_and_exclude_teardown() {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let driver = Lima {
        binary: "/usr/bin/true".into(),
        root: temp.path().to_owned(),
        username: "probe".into(),
    };
    drop(driver.lock().unwrap());
    let one = driver.exec_lock().unwrap();
    let two = driver.exec_lock().unwrap();
    assert!(driver.lock().is_none());
    drop(one);
    assert!(driver.lock().is_none());
    drop(two);
    let write = driver.lock().unwrap();
    assert!(driver.exec_lock().is_none());
    drop(write);
}

mod warm;
pub use warm::{WarmAssignment, WarmIsolation};

#[cfg(all(test, target_os = "macos", target_arch = "aarch64"))]
mod benchmark;
