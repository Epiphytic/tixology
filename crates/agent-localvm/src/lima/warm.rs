#[cfg(test)]
#[test]
fn warm_receipt_fences_replay_and_quarantines_uncertainty() {
    let clean = WarmReceipt {
        generation: 2,
        digest: "a".repeat(64),
        clean: true,
        container: None,
        isolation: None,
        output: None,
        cleaning: false,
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
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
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
    #[serde(default)]
    container: Option<String>,
    #[serde(default)]
    isolation: Option<WarmIsolation>,
    #[serde(default)]
    output: Option<[u8; 32]>,
    #[serde(default)]
    cleaning: bool,
}

impl WarmReceipt {
    fn settled_output(&self, container: &str, assignment: &WarmAssignment<'_>) -> Option<[u8; 32]> {
        if self.generation != assignment.generation
            || self.digest != assignment.digest
            || self.container.as_deref() != Some(container)
            || self.isolation != Some(assignment.isolation)
        {
            return None;
        }
        self.output
    }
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

// Check the exact directory before recording destructive intent. After a
// restart an empty workspace is valid only with a recorded cleanup intent.
const CHECK_AND_CLEAN: &str = r#"
set -eu
run="/workspace/assignment-$1"
entries=$(find /workspace -mindepth 1 -maxdepth 1 -print)
if [ "$2" = empty ]; then [ -z "$entries" ]; exit; fi
if [ "$2" = resume ] && [ -z "$entries" ]; then exit 0; fi
[ "$entries" = "$run" ] && [ -d "$run" ] && [ ! -L "$run" ] || exit 75
extra=$(find "$run" -mindepth 1 -maxdepth 1 ! -name home ! -name work ! -name tmp -print -quit)
[ -z "$extra" ] || exit 75
for part in home work tmp; do
    path="$run/$part"
    if [ "$2" = resume ] && [ ! -e "$path" ] && [ ! -L "$path" ]; then continue; fi
    [ -d "$path" ] && [ ! -L "$path" ] || exit 75
done
if [ -d "$run/work" ]; then
    work=$(find "$run/work" -mindepth 1 -maxdepth 1 -print -quit)
    [ -z "$work" ] || exit 75
fi
if [ "$3" = remove ]; then
    rm -r -- "$run"
    entries=$(find /workspace -mindepth 1 -maxdepth 1 -print -quit)
    [ -z "$entries" ]
fi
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
            container: Some(current.id.clone()),
            isolation: Some(assignment.isolation),
            output: None,
            cleaning: false,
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
        if !guest.is_unexpired() || Instant::now() >= deadline {
            return None;
        }
        // Persist the exact output hash before the external settlement callback.
        receipt.output = Some(Sha256::digest(&output).into());
        save_receipt(&path, &receipt)?;
        if !verify(&output) {
            return None;
        }
        self.clean_warm_receipt(&guest, &current, &path, receipt, deadline)?;
        Some(output)
    }

    /// Reconcile the exact output-backed assignment without running it again.
    /// The callback must only verify already durable external settlement for
    /// this assignment and its exact output digest. The caller holds custody.
    pub fn recover_warm_assignment(
        &self,
        lookup: &Lookup,
        container_token: &str,
        expected: &Container,
        assignment: WarmAssignment<'_>,
        deadline: Instant,
        verify_settled: impl FnOnce([u8; 32]) -> bool,
    ) -> Option<()> {
        let _namespace = self.exec_lock()?;
        let guest = self.running_guest(lookup, deadline)?;
        let current = self.inspect_owned_container(&guest, container_token, deadline)?;
        if !guest.is_unexpired() || !current.running || current != *expected || !current.warm {
            return None;
        }
        let _container = self.container_exec_lock(&guest.identity.id, &current.id)?;
        let slot = instance_name(&guest.identity.owner, container_token)?;
        let path = self
            .record_dir(&guest.identity.id)
            .join(format!("warm-slot-{slot}.json"));
        let receipt: WarmReceipt =
            serde_json::from_reader(File::open(&path).ok()?.take(4096)).ok()?;
        let output = receipt.settled_output(&current.id, &assignment)?;
        self.idle_container(&guest.identity.id, &current.id, deadline)?;
        if Instant::now() >= deadline || !verify_settled(output) {
            return None;
        }
        self.clean_warm_receipt(&guest, &current, &path, receipt, deadline)
    }

    fn clean_warm_receipt(
        &self,
        guest: &Guest,
        current: &Container,
        path: &Path,
        mut receipt: WarmReceipt,
        deadline: Instant,
    ) -> Option<()> {
        if !guest.is_unexpired() || Instant::now() >= deadline {
            return None;
        }
        let mode = if receipt.clean {
            "empty"
        } else if receipt.cleaning {
            "resume"
        } else {
            "known"
        };
        self.podman(
            &guest.identity.id,
            &[
                "exec",
                "--workdir",
                "/",
                &current.id,
                "/bin/sh",
                "-c",
                CHECK_AND_CLEAN,
                "tix-check",
                &receipt.digest,
                mode,
                "check",
            ],
            deadline,
        )?;
        if !receipt.clean {
            receipt.cleaning = true;
            save_receipt(path, &receipt)?;
            self.podman(
                &guest.identity.id,
                &[
                    "exec",
                    "--workdir",
                    "/",
                    &current.id,
                    "/bin/sh",
                    "-c",
                    CHECK_AND_CLEAN,
                    "tix-clean",
                    &receipt.digest,
                    "resume",
                    "remove",
                ],
                deadline,
            )?;
        }
        self.idle_container(&guest.identity.id, &current.id, deadline)?;
        if !receipt.clean {
            receipt.clean = true;
            receipt.cleaning = false;
            save_receipt(path, &receipt)?;
        }
        Some(())
    }
}

#[test]
fn durable_output_rejects_wrong_generation_digest_and_container() {
    let receipt = WarmReceipt {
        generation: 2,
        digest: "a".repeat(64),
        clean: false,
        container: Some("exact".into()),
        isolation: Some(WarmIsolation::Process),
        output: Some([3; 32]),
        cleaning: false,
    };
    let assignment = |generation, digest| WarmAssignment {
        generation,
        digest,
        isolation: WarmIsolation::Process,
    };
    let digest = "a".repeat(64);
    assert_eq!(
        receipt.settled_output("exact", &assignment(2, &digest)),
        Some([3; 32])
    );
    assert_eq!(
        receipt.settled_output("other", &assignment(2, &digest)),
        None
    );
    assert_eq!(
        receipt.settled_output("exact", &assignment(1, &digest)),
        None
    );
    assert_eq!(
        receipt.settled_output("exact", &assignment(2, "wrong")),
        None
    );
}
