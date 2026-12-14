//! Explicit offline approval and retirement of signed registry rehearsal bundles.
use crate::registry_sync::{ManifestPin, cached_workflow_bundle};

use super::*;

const DIRECTORY: &str = "registry-rehearsal";

#[derive(clap::Args)]
pub(crate) struct Candidate {
    #[command(flatten)]
    pin: ManifestPin,
    #[arg(long)]
    cache: PathBuf,
    #[arg(long)]
    expected_generation: u64,
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Qualify a cached signed bundle and print the exact approval input
    Qualify(Candidate),
    /// Install the qualified bundle with the independently reviewed approval digest
    Install {
        #[command(flatten)]
        candidate: Candidate,
        #[arg(long)]
        approval_sha256: String,
    },
    /// Inspect active and historical local registry rehearsal state
    Inspect,
    /// Pin one execution rehearsal to the active exact bundle
    Pin {
        execution: String,
        #[arg(long)]
        cache: PathBuf,
        #[arg(long)]
        expected_generation: u64,
    },
    /// Record a reviewed withdrawal for an exact manifest digest
    Retire {
        manifest_digest: String,
        #[arg(long)]
        expected_generation: u64,
    },
    /// Restore the previous qualified bundle from verified cached bytes
    Rollback {
        #[arg(long)]
        cache: PathBuf,
        #[arg(long)]
        expected_generation: u64,
    },
}

fn qualified(cache: &Path, pin: &ManifestPin) -> Result<Qualified> {
    let (request, lock) = cached_workflow_bundle(cache, pin)?;
    resolution::qualify_bytes(&request, &lock)
}

fn approval(candidate: &Candidate, qualified: &Qualified) -> Result<Vec<u8>> {
    let mut report = json!({
        "format_version": 1,
        "manifest": candidate.pin,
        "expected_generation": candidate.expected_generation,
        "lock_digest": qualified.lock_digest,
        "qualification_sha256": sha256(qualified.report.as_bytes()),
        "qualification": serde_json::from_str::<Value>(&qualified.report).map_err(failure)?,
        "execution_authorized": false,
    });
    let mut bytes = discovery::canonical_json(&mut report)?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn recheck(state: &State, target: &str, cache: &Path) -> Result<()> {
    state.require_available(target)?;
    let installed = state
        .versions
        .get(target)
        .ok_or_else(|| invalid("unknown registry installation"))?;
    let source = installed
        .registry
        .as_ref()
        .ok_or_else(|| invalid("missing registry source pin"))?;
    let qualified = qualified(cache, source)?;
    if qualified.lock != installed.lock || qualified.report != installed.qualification {
        return Err(invalid(
            "registry qualification differs from the approved installation",
        ));
    }
    Ok(())
}

pub(crate) fn run(command: &Command) -> Result<()> {
    let directory = session_directory(DIRECTORY)?;
    let state = match command {
        Command::Inspect => State::read(&directory)?,
        Command::Qualify(candidate) => {
            let state = State::read(&directory)?;
            if state.generation != candidate.expected_generation {
                return Err(invalid("rehearsal generation changed"));
            }
            state.require_available(&candidate.pin.manifest_digest)?;
            let qualified = qualified(&candidate.cache, &candidate.pin)?;
            return io::stdout()
                .lock()
                .write_all(&approval(candidate, &qualified)?)
                .map_err(failure);
        }
        Command::Install {
            candidate,
            approval_sha256,
        } => update(
            &directory,
            candidate.expected_generation,
            |state| {
                state.require_available(&candidate.pin.manifest_digest)?;
                let qualified = qualified(&candidate.cache, &candidate.pin)?;
                if sha256(&approval(candidate, &qualified)?) != *approval_sha256 {
                    return Err(invalid(
                        "registry install approval digest differs from the qualified bundle",
                    ));
                }
                state.install_with_source(qualified, Some(candidate.pin.clone()))
            },
            || {},
        )?,
        Command::Pin {
            execution,
            cache,
            expected_generation,
        } => update(
            &directory,
            *expected_generation,
            |state| {
                let target = state
                    .active
                    .as_deref()
                    .ok_or_else(|| invalid("no active registry rehearsal bundle"))?;
                recheck(state, target, cache)?;
                state.pin(execution)
            },
            || {},
        )?,
        Command::Retire {
            manifest_digest,
            expected_generation,
        } => update(
            &directory,
            *expected_generation,
            |state| state.retire(manifest_digest),
            || {},
        )?,
        Command::Rollback {
            cache,
            expected_generation,
        } => update(
            &directory,
            *expected_generation,
            |state| {
                let target = state
                    .previous
                    .as_deref()
                    .ok_or_else(|| invalid("no previous registry rehearsal bundle"))?;
                recheck(state, target, cache)?;
                state.rollback()
            },
            || {},
        )?,
    };
    let mut report = state.report();
    report["retired"] = json!(state.retired);
    report["registry_manifests"] = json!(
        state
            .versions
            .iter()
            .filter_map(|(digest, installed)| installed.registry.as_ref().map(|pin| (digest, pin)))
            .collect::<BTreeMap<_, _>>()
    );
    writeln!(io::stdout().lock(), "{report}").map_err(failure)
}
