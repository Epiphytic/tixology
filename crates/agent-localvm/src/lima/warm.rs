#[cfg(test)]
#[test]
fn warm_receipt_fences_replay_and_quarantines_uncertainty() {
    let clean = WarmReceipt {
        generation: 2,
        digest: "a".repeat(64),
        clean: true,
    };
    assert!(accepts(Some(&clean), 3));
    assert!(!accepts(Some(&clean), 2));
    assert!(!accepts(Some(&clean), 1));
    assert!(!accepts(
        Some(&WarmReceipt {
            clean: false,
            ..clean
        }),
        3
    ));
    assert!(!accepts(None, 0));
}

use super::*;

/// Reuse is available only within a trusted project and guest.
#[derive(Clone, Copy, Debug)]
pub enum WarmIsolation {
    Process,
    Worktree,
}

/// Assign a strictly increasing generation to each use of this container.
pub struct WarmAssignment<'a> {
    pub generation: u64,
    pub digest: &'a str,
    pub isolation: WarmIsolation,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WarmReceipt {
    generation: u64,
    digest: String,
    clean: bool,
}

fn accepts(receipt: Option<&WarmReceipt>, generation: u64) -> bool {
    generation != 0 && receipt.is_none_or(|old| old.clean && old.generation < generation)
}

fn save_receipt(path: &Path, receipt: &WarmReceipt) -> Option<()> {
    let dir = path.parent()?;
    let mut pending = tempfile::NamedTempFile::new_in(dir).ok()?;
    serde_json::to_writer(&mut pending, receipt).ok()?;
    pending.as_file().sync_all().ok()?;
    pending.persist(path).ok()?;
    File::open(dir).ok()?.sync_all().ok()
}

// The reviewed image supplies these utilities and the assignment runner.
const SCRIPT: &str = r#"
set -eu
umask 077
if [ -n "$(find /workspace -mindepth 1 -maxdepth 1 -print -quit)" ]; then exit 75; fi
run="/workspace/assignment-$1"
mkdir "$run" "$run/home" "$run/work" "$run/tmp"
cd "$run/work"
env -i HOME="$run/home" TMPDIR="$run/tmp" PATH=/usr/local/bin:/usr/bin:/bin     /usr/local/libexec/tix-assignment "$1" "$2" <&0
"#;

const CLEAN: &str = r#"
set -eu
run="/workspace/assignment-$1"
[ -d "$run" ] && [ ! -L "$run" ]
if [ "$(find /workspace -mindepth 1 -maxdepth 1 -print)" != "$run" ]; then exit 75; fi
rm -r -- "$run"
if [ -n "$(find /workspace -mindepth 1 -maxdepth 1 -print -quit)" ]; then exit 75; fi
"#;

impl Lima {
    pub(super) fn container_exec_lock(&self, guest_id: &str, id: &str) -> Option<File> {
        let dir = self.record_dir(guest_id);
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(dir.join(format!("warm-{id}.lock")))
            .ok()?;
        lock.try_lock().ok()?;
        Some(lock)
    }

    fn idle_container(&self, guest: &str, id: &str, deadline: Instant) -> Option<()> {
        let output = self.podman(guest, &["top", id, "pid"], deadline)?;
        let lines = std::str::from_utf8(&output).ok()?.lines().map(str::trim);
        lines.eq(["PID", "1"]).then_some(())
    }

    /// Invoke the reviewed image's fixed runner in an idle workspace container.
    /// The runner receives a public digest and isolation grade as arguments.
    /// It receives private input on stdin (up to 64 KiB), fresh HOME and TMPDIR,
    /// and a fresh current directory under the workspace tmpfs.
    /// A failed or uncertain call keeps a pending receipt and fences reuse.
    pub fn exec_warm_assignment(
        &self,
        lookup: &Lookup,
        container_token: &str,
        expected: &Container,
        assignment: WarmAssignment<'_>,
        input: &[u8],
        deadline: Instant,
    ) -> Option<Vec<u8>> {
        self.exec_warm_assignment_checked(
            lookup,
            container_token,
            expected,
            assignment,
            input,
            deadline,
            |_| true,
        )
    }

    /// Keep the pending receipt if the supervisor cannot verify and settle output.
    #[allow(clippy::too_many_arguments)]
    pub fn exec_warm_assignment_checked(
        &self,
        lookup: &Lookup,
        container_token: &str,
        expected: &Container,
        assignment: WarmAssignment<'_>,
        input: &[u8],
        deadline: Instant,
        verify: impl FnOnce(&[u8]) -> bool,
    ) -> Option<Vec<u8>> {
        if assignment.digest.len() != 64
            || !assignment
                .digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            || input.len() > 65_536
        {
            return None;
        }
        let _namespace = self.exec_lock()?;
        let guest = self.running_guest(lookup, deadline)?;
        let current = self.inspect_owned_container(&guest, container_token, deadline)?;
        if !guest.is_unexpired() || !current.running || current != *expected || !current.warm {
            return None;
        }

        let guest_id = &guest.identity.id;
        let dir = self.record_dir(guest_id);
        let _container = self.container_exec_lock(guest_id, &current.id)?;
        // Keep the slot's generation floor if its container is replaced.
        let slot = instance_name(&guest.identity.owner, container_token)?;
        let path = dir.join(format!("warm-slot-{slot}.json"));
        let previous = match File::open(&path) {
            Ok(record) => Some(serde_json::from_reader::<_, WarmReceipt>(record.take(4096)).ok()?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return None,
        };
        if !accepts(previous.as_ref(), assignment.generation) {
            return None;
        }
        let mut receipt = WarmReceipt {
            generation: assignment.generation,
            digest: assignment.digest.to_owned(),
            clean: false,
        };
        save_receipt(&path, &receipt)?;
        self.idle_container(guest_id, &current.id, deadline)?;

        let grade = match assignment.isolation {
            WarmIsolation::Process => "process",
            WarmIsolation::Worktree => "worktree",
        };
        let output = self.run_with_input(
            &[
                "shell",
                "--workdir",
                "/tmp",
                guest_id,
                "--",
                "podman",
                "exec",
                "-i",
                "--workdir",
                "/workspace",
                &current.id,
                "/bin/sh",
                "-c",
                SCRIPT,
                "tix-assignment",
                assignment.digest,
                grade,
            ],
            Some(input),
            deadline,
        )?;
        self.idle_container(guest_id, &current.id, deadline)?;
        if !guest.is_unexpired() || Instant::now() >= deadline || !verify(&output) {
            return None;
        }
        if Instant::now() >= deadline || !guest.is_unexpired() {
            return None;
        }
        self.podman(
            guest_id,
            &[
                "exec",
                "--workdir",
                "/",
                &current.id,
                "/bin/sh",
                "-c",
                CLEAN,
                "tix-clean",
                assignment.digest,
            ],
            deadline,
        )?;
        self.idle_container(guest_id, &current.id, deadline)?;
        receipt.clean = true;
        save_receipt(&path, &receipt)?;
        Some(output)
    }
}
