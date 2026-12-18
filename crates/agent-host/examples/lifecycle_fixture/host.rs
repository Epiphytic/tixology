//! The operator and host keys are the public fixture keys from the caller.

use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::Path,
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_agent_host::{
    Budget, Capability, Capacity, CheckpointAnchor, Enrollment, Error, HostSpec, HostState,
    Lifecycle, MAX_CHECKPOINT_BYTES, Operation, Os, Registry, Requirement, Runtime, Sandbox,
    sign_capacity, sign_checkpoint, sign_enrollment, sign_lifecycle,
};
use tixology_identity::public_key;

type FixtureResult<T> = Result<T, Box<dyn std::error::Error>>;
const PROJECT: &str = "fixture-project";
const HOST: &str = "fixture-host";
const ASSIGNMENT: &str = "fixture-assignment";
const GENERATION: u64 = 1;
const RESTART_AT: u64 = 200;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    anchor: CheckpointAnchor,
    reservation: u64,
}

pub(super) fn run(
    mode: &str,
    checkpoint: &Path,
    floor: &Path,
    operator_key: &str,
    host_key: &str,
) -> FixtureResult<Value> {
    let operator = public_key(operator_key)?;
    let (os, arch) = super::fixture_platform()?;
    let sandbox = match os {
        Os::Linux => Sandbox::Namespaces,
        Os::Macos => Sandbox::Seatbelt,
    };
    let budget = Budget {
        slots: 1,
        cpu_millis: 1000,
        memory_mib: 1024,
    };
    let requirement = Requirement {
        budget,
        os: os.clone(),
        arch: arch.clone(),
        sandbox: sandbox.clone(),
        runtime: Runtime::Sol,
        capabilities: [Capability::Test].into(),
    };
    let spec = HostSpec {
        id: HOST.into(),
        dedicated_account: "fixture-worker".into(),
        public_key: public_key(host_key)?,
        os,
        arch,
        maximum: budget,
        sandboxes: [sandbox].into(),
        runtimes: [(Runtime::Sol, "1.2.3".into())].into(),
        capabilities: [Capability::Test].into(),
        operations: [Operation::Admit, Operation::Drain].into(),
    };

    let (mut registry, trusted, now) = if mode == "host-create" {
        let mut registry = Registry::new(PROJECT, &operator)?;
        registry.enroll(&sign_enrollment(
            operator_key,
            Enrollment {
                project: PROJECT.into(),
                host: spec.clone(),
            },
        )?)?;
        registry.update_capacity(
            &sign_capacity(
                host_key,
                Capacity {
                    project: PROJECT.into(),
                    host: HOST.into(),
                    generation: GENERATION,
                    sequence: 1,
                    issued_at: 100,
                    expires_at: 160,
                    total: budget,
                },
            )?,
            100,
        )?;
        let reservation = registry.admit(HOST, ASSIGNMENT, &requirement, 101)?;
        registry.transition(
            &sign_lifecycle(
                operator_key,
                Lifecycle {
                    project: PROJECT.into(),
                    host: HOST.into(),
                    generation: GENERATION,
                    sequence: 1,
                    operation: Operation::Drain,
                    issued_at: 102,
                    expires_at: 160,
                },
            )?,
            102,
        )?;
        let state = registry.checkpoint();
        let trusted = Floor {
            anchor: state.anchor()?,
            reservation,
        };
        persist(checkpoint, &sign_checkpoint(operator_key, state)?)?;
        persist(floor, &trusted)?;
        (registry, trusted, 102)
    } else {
        let trusted: Floor = serde_json::from_slice(&read_bounded(floor, 4096)?)?;
        let bytes = read_bounded(checkpoint, MAX_CHECKPOINT_BYTES)?;
        let registry = Registry::restore(
            PROJECT,
            &operator,
            &trusted.anchor,
            Some(&bytes),
            RESTART_AT,
        )?;
        (registry, trusted, RESTART_AT)
    };

    let host = registry.host(HOST).ok_or("missing fixture host")?;
    if host.spec() != &spec
        || host.generation() != GENERATION
        || host.state() != HostState::Draining
        || registry.checkpoint().anchor()? != trusted.anchor
    {
        return Err("fixture host enrollment or draining checkpoint changed".into());
    }
    let state = host.state();
    if registry.admit(HOST, "new-assignment", &requirement, now) != Err(Error::Lifecycle)
        || registry.admit(HOST, ASSIGNMENT, &requirement, now) != Err(Error::Conflict)
    {
        return Err(
            "expected draining host to retain its assignment and to refuse admission".into(),
        );
    }
    // Verify the original reservation token against a disposable in-memory
    // copy of the checkpoint. The persisted assignment remains intact.
    registry.release(HOST, ASSIGNMENT, trusted.reservation, now)?;
    Ok(json!({
        "host": HOST, "generation": GENERATION, "state": state,
        "anchor": trusted.anchor, "reservation": trusted.reservation,
        "new_admission_denied": true,
    }))
}

fn persist(path: &Path, value: &impl Serialize) -> FixtureResult<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&serde_json::to_vec(value)?)?;
    file.sync_all()?;
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn read_bounded(path: &Path, max: usize) -> FixtureResult<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err("host fixture input exceeds limit".into());
    }
    Ok(bytes)
}
