//! Offline static enrollment for the two disposable MS-06 Linux guests.
//! Python and the guest image are checked by the operator's preflight, since
//! the signed host schema represents an agent runtime, not a guest image.
use std::{
    fs::{DirBuilder, File, Metadata, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::Serialize;
use serde_json::json;
use tixology_agent_host::{
    Arch, Budget, Capability, CheckpointAnchor, Enrollment, HostSpec, HostState, LedgerPolicy,
    MAX_CHECKPOINT_BYTES, Operation, Os, Registry, Runtime, Sandbox, sign_checkpoint,
    sign_enrollment,
};
use tixology_identity::public_key;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const HOSTS: [(&str, &str, Capability); 2] = [
    ("ms06-build", "tixbuild", Capability::Build),
    ("ms06-review", "tixreview", Capability::Review),
];
const POLICY: &str = "lifecycle-policy.json";
const CHECKPOINT: &str = "registry-checkpoint.json";
const USAGE: &str = "qualification create PROJECT RUNTIME VERSION BUILD_PUB REVIEW_PUB NEW_OUTPUT_DIR NEW_ANCHOR_FILE
qualification verify PROJECT OPERATOR_PUB OUTPUT_DIR ANCHOR_FILE
RUNTIME is codex, claude, or sol. Create reads TIXOLOGY_SECRET_KEY.";
const BUDGET: Budget = Budget {
    slots: 1,
    cpu_millis: 1000,
    memory_mib: 1024,
};

fn runtime(name: &str) -> Result<Runtime> {
    Ok(match name {
        "codex" => Runtime::Codex,
        "claude" => Runtime::Claude,
        "sol" => Runtime::Sol,
        _ => return Err("expected runtime codex, claude, or sol".into()),
    })
}

fn spec(index: usize, public: &str, runtime: Runtime, version: &str) -> HostSpec {
    let (id, account, role) = &HOSTS[index];
    HostSpec {
        id: (*id).into(),
        dedicated_account: (*account).into(),
        public_key: public.into(),
        os: Os::Linux,
        arch: Arch::Aarch64,
        maximum: BUDGET,
        sandboxes: [Sandbox::Namespaces].into(),
        runtimes: [(runtime, version.into())].into(),
        capabilities: [role.clone(), Capability::Test].into(),
        operations: [
            Operation::Admit,
            Operation::Drain,
            Operation::Maintain,
            Operation::Return,
            Operation::Retire,
        ]
        .into(),
    }
}

fn make_registry(
    project: &str,
    issuer: &str,
    runtime: Runtime,
    version: &str,
    keys: [&str; 2],
) -> Result<(Registry, Vec<LedgerPolicy>)> {
    if keys[0] == keys[1] {
        return Err("host public keys must be distinct".into());
    }
    let operator = public_key(issuer)?;
    let mut registry = Registry::new(project, &operator)?;
    let mut policies = Vec::with_capacity(HOSTS.len());
    for (index, key) in keys.into_iter().enumerate() {
        let enrollment = sign_enrollment(
            issuer,
            Enrollment {
                project: project.into(),
                host: spec(index, key, runtime.clone(), version),
            },
        )?;
        registry.enroll(&enrollment)?;
        let policy = LedgerPolicy {
            operator: operator.clone(),
            enrollment,
            cadence_ms: 1000,
            ttl_ms: 5000,
            max_recovery_attempts: 2,
        };
        policy.validate()?;
        policies.push(policy);
    }
    Ok((registry, policies))
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid takes no arguments and has no memory preconditions.
    unsafe { libc::geteuid() }
}

fn require_owner(metadata: &Metadata, owner: u32) -> Result<()> {
    if metadata.uid() != owner {
        return Err("qualification path is owned by a different user".into());
    }
    Ok(())
}

fn private_directory(path: &Path) -> Result<()> {
    let metadata = path.symlink_metadata()?;
    require_owner(&metadata, effective_uid())?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !metadata.is_dir()
        || metadata.mode() & 0o077 != 0
    {
        return Err("expected a canonical absolute private directory".into());
    }
    Ok(())
}

fn parents(output: &Path, anchor: &Path) -> Result<()> {
    let output_parent = output.parent().ok_or("output parent is required")?;
    let anchor_parent = anchor.parent().ok_or("anchor parent is required")?;
    private_directory(output_parent)?;
    private_directory(anchor_parent)?;
    if output_parent == anchor_parent || anchor_parent.starts_with(output) {
        return Err("keep the independent anchor outside the checkpoint directories".into());
    }
    Ok(())
}

fn write_record(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    Ok(())
}

fn directory(path: &Path) -> Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}

fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let expected = path.symlink_metadata()?;
    let owner = effective_uid();
    require_owner(&expected, owner)?;
    if !expected.is_file() || expected.mode() & 0o077 != 0 || expected.nlink() != 1 {
        return Err("expected a private regular qualification file".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let actual = file.metadata()?;
    require_owner(&actual, owner)?;
    if actual.ino() != expected.ino()
        || actual.dev() != expected.dev()
        || actual.mode() != expected.mode()
        || actual.nlink() != 1
    {
        return Err("qualification file changed while opening".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err("qualification file exceeds the size limit".into());
    }
    Ok(bytes)
}

fn write_bundle(
    registry: &Registry,
    policies: &[LedgerPolicy],
    issuer: &str,
    output: &Path,
    anchor: &Path,
) -> Result<()> {
    parents(output, anchor)?;
    if !matches!(anchor.symlink_metadata(), Err(ref error) if error.kind() == std::io::ErrorKind::NotFound)
    {
        return Err("anchor path already exists or cannot be inspected".into());
    }
    let checkpoint = registry.checkpoint();
    let trusted = checkpoint.anchor()?;
    let signed = sign_checkpoint(issuer, checkpoint)?;
    directory(output)?;
    for policy in policies {
        let host_root = output.join(&policy.enrollment.value.host.id);
        directory(&host_root)?;
        write_record(&host_root.join(POLICY), policy)?;
        File::open(host_root)?.sync_all()?;
    }
    write_record(&output.join(CHECKPOINT), &signed)?;
    File::open(output)?.sync_all()?;
    File::open(output.parent().ok_or("output parent is required")?)?.sync_all()?;
    // Publish the anchor last. Never derive it from the checkpoint on reopen.
    write_record(anchor, &trusted)?;
    File::open(anchor.parent().ok_or("anchor parent is required")?)?.sync_all()?;
    Ok(())
}

fn verify(
    project: &str,
    operator: &str,
    output: &Path,
    anchor: &Path,
) -> Result<serde_json::Value> {
    parents(output, anchor)?;
    private_directory(output)?;
    let anchor: CheckpointAnchor = serde_json::from_slice(&read(anchor, 4096)?)?;
    let checkpoint = read(&output.join(CHECKPOINT), MAX_CHECKPOINT_BYTES)?;
    let now = u64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis())?;
    let registry = Registry::restore(project, operator, &anchor, Some(&checkpoint), now)?;
    let mut verified = Vec::with_capacity(HOSTS.len());
    for (index, (id, _, _)) in HOSTS.iter().enumerate() {
        let root = output.join(id);
        private_directory(&root)?;
        let policy: LedgerPolicy = serde_json::from_slice(&read(&root.join(POLICY), 8192)?)?;
        policy.validate()?;
        let host = registry
            .host(id)
            .ok_or("checkpoint missing qualification host")?;
        let enrolled = &policy.enrollment.value;
        let mut runtimes = enrolled.host.runtimes.iter();
        let (runtime, version) = runtimes.next().ok_or("missing qualification runtime")?;
        if policy.operator != operator
            || enrolled.project != project
            || &enrolled.host != host.spec()
            || enrolled.host != spec(index, &enrolled.host.public_key, runtime.clone(), version)
            || host.generation() != 1
            || host.state() != HostState::Ready
            || policy.cadence_ms != 1000
            || policy.ttl_ms != 5000
            || policy.max_recovery_attempts != 2
        {
            return Err("daemon policy and initial qualification enrollment differ".into());
        }
        verified.push(host.spec());
    }
    if anchor.revision != HOSTS.len() as u64 || verified[0].runtimes != verified[1].runtimes {
        return Err("expected the exact two-host qualification checkpoint".into());
    }
    Ok(
        json!({"project":project, "operator":operator, "revision":anchor.revision, "hosts":verified}),
    )
}

fn main() -> Result<()> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [
            mode,
            project,
            name,
            version,
            build_key,
            review_key,
            output,
            anchor,
        ] if mode == "create" => {
            let issuer = std::env::var("TIXOLOGY_SECRET_KEY")
                .map_err(|_| "set TIXOLOGY_SECRET_KEY to the enrollment issuer")?;
            let (registry, policies) = make_registry(
                project,
                &issuer,
                runtime(name)?,
                version,
                [build_key, review_key],
            )?;
            let (output, anchor) = (Path::new(output), Path::new(anchor));
            write_bundle(&registry, &policies, &issuer, output, anchor)?;
            println!(
                "{}",
                verify(project, &policies[0].operator, output, anchor)?
            );
        }
        [mode, project, operator, output, anchor] if mode == "verify" => {
            println!(
                "{}",
                verify(project, operator, Path::new(output), Path::new(anchor))?
            );
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn random_secret() -> String {
        let mut bytes = [0u8; 32];
        let mut random = File::open("/dev/urandom").unwrap();
        loop {
            random.read_exact(&mut bytes).unwrap();
            let value: String = bytes.iter().map(|value| format!("{value:02x}")).collect();
            if public_key(&value).is_ok() {
                return value;
            }
        }
    }

    struct PrivateRoot(std::path::PathBuf);

    impl PrivateRoot {
        fn new() -> Self {
            let path = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("tix-qualification-{}", random_secret()));
            directory(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for PrivateRoot {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn rejects_private_metadata_owned_by_a_different_user() {
        let root = PrivateRoot::new();
        let path = root.0.join("fixture.json");
        write_record(&path, &json!({"fixture":true})).unwrap();
        for entry in [&root.0, &path] {
            let metadata = entry.symlink_metadata().unwrap();
            assert!(require_owner(&metadata, metadata.uid()).is_ok());
            assert!(require_owner(&metadata, metadata.uid() ^ 1).is_err());
        }
    }

    #[test]
    fn rejects_duplicate_host_public_keys() {
        let issuer = random_secret();
        let same = public_key(&random_secret()).unwrap();
        assert!(
            make_registry("project", &issuer, Runtime::Codex, "1.2.3", [&same, &same]).is_err()
        );
    }

    #[test]
    fn verifies_bundle_after_reopen_with_independent_anchor_and_operator() {
        let root = PrivateRoot::new();
        let retained = root.0.join("retained");
        directory(&retained).unwrap();
        let output = root.0.join("bundle");
        let anchor = retained.join("anchor.json");
        let issuer = random_secret();
        let operator = public_key(&issuer).unwrap();
        let build = public_key(&random_secret()).unwrap();
        let review = public_key(&random_secret()).unwrap();
        let (registry, policies) = make_registry(
            "project",
            &issuer,
            Runtime::Codex,
            "1.2.3",
            [&build, &review],
        )
        .unwrap();
        write_bundle(&registry, &policies, &issuer, &output, &anchor).unwrap();
        assert!(write_bundle(&registry, &policies, &issuer, &output, &anchor).is_err());
        drop((registry, policies, issuer));
        let report = verify("project", &operator, &output, &anchor).unwrap();
        assert_eq!(report["hosts"][0]["public_key"], build);
        assert_eq!(report["hosts"][1]["dedicated_account"], "tixreview");
        assert_eq!(report["hosts"][1]["maximum"]["memory_mib"], 1024);
        assert!(verify("another-project", &operator, &output, &anchor).is_err());
        assert!(verify("project", &build, &output, &anchor).is_err());
        let wrong = retained.join("wrong-anchor.json");
        let mut stored: CheckpointAnchor =
            serde_json::from_slice(&read(&anchor, 4096).unwrap()).unwrap();
        stored.digest[0] ^= 1;
        write_record(&wrong, &stored).unwrap();
        assert!(verify("project", &operator, &output, &wrong).is_err());

        let build_policy = output.join("ms06-build").join(POLICY);
        let review_policy = output.join("ms06-review").join(POLICY);
        fs::write(&build_policy, read(&review_policy, 8192).unwrap()).unwrap();
        assert!(verify("project", &operator, &output, &anchor).is_err());
    }
}
