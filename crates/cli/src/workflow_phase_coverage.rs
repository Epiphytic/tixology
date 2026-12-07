use std::{
    fs::OpenOptions,
    io::Read,
    path::{Path, PathBuf},
};

use clap::Subcommand;
use serde::{Deserialize, Serialize};

use crate::{Method, Request, Result, execution_trace::hex_id, json, validate_id};

const MAX_MANIFEST_BYTES: u64 = 64 * 1024;
const MAX_CHILDREN: usize = 32;

#[derive(Subcommand)]
pub(super) enum Command {
    /// Designate an existing phase coverage reviewer grant
    Designate {
        phase: String,
        #[arg(long)]
        grant: String,
    },
    /// Read the phase's current coverage scope
    Scope { phase: String },
    /// Attest a declared subset of the phase's owned children
    Attest {
        phase: String,
        /// Exact phase revision, a 40- or 64-character lowercase commit hash
        #[arg(long, value_parser = phase_revision)]
        revision: String,
        /// Current phase progress epoch from coverage scope
        #[arg(long, value_parser = phase_epoch)]
        epoch: i64,
        /// Exact designated phase coverage reviewer grant
        #[arg(long)]
        grant: String,
        /// Reuse this key with identical evidence to recover a lost reply
        #[arg(long)]
        key: String,
        /// JSON file containing an array of 1 to 32 exact child receipts
        #[arg(long)]
        manifest: PathBuf,
    },
    /// Read a retained coverage receipt using its grant and key
    Receipt {
        phase: String,
        #[arg(long)]
        grant: String,
        #[arg(long)]
        key: String,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Child {
    task_id: String,
    attempt: i64,
    work_revision: i64,
    integration_event_id: String,
    closeout_event_id: String,
}

#[derive(Serialize)]
struct Attestation {
    phase_revision: String,
    phase_epoch: i64,
    grant_id: String,
    idempotency_key: String,
    children: Vec<Child>,
}

fn phase_revision(value: &str) -> std::result::Result<String, &'static str> {
    hex_id::<40>(value)
        .or_else(|_| hex_id::<64>(value))
        .map_err(|_| "expected a 40- or 64-character lowercase phase revision")
}

fn phase_epoch(value: &str) -> std::result::Result<i64, &'static str> {
    match value.parse::<i64>() {
        Ok(epoch) if epoch > 0 && epoch.to_string() == value => Ok(epoch),
        _ => Err("expected a canonical positive decimal phase epoch"),
    }
}

fn read_children(path: &Path) -> Result<Vec<Child>> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err("coverage manifest must be a regular file".into());
    }
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err("coverage manifest exceeds 64 KiB".into());
    }
    let mut source = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut source)?;
    if source.len() as u64 > MAX_MANIFEST_BYTES {
        return Err("coverage manifest exceeds 64 KiB".into());
    }
    let mut children: Vec<Child> = serde_json::from_slice(&source)?;
    if !(1..=MAX_CHILDREN).contains(&children.len()) {
        return Err("coverage manifest must contain 1 to 32 children".into());
    }
    for child in &children {
        validate_id(&child.task_id)?;
        if !(1..=8).contains(&child.attempt) || child.work_revision <= 0 {
            return Err(
                "coverage children require an attempt from 1 to 8 and a positive work revision"
                    .into(),
            );
        }
        hex_id::<64>(&child.integration_event_id)?;
        hex_id::<64>(&child.closeout_event_id)?;
    }
    children.sort_unstable_by(|left, right| left.task_id.cmp(&right.task_id));
    if children
        .windows(2)
        .any(|pair| pair[0].task_id == pair[1].task_id)
    {
        return Err("coverage manifest contains a duplicate child task ID".into());
    }
    Ok(children)
}

fn phase_route(phase: &str) -> Result<String> {
    validate_id(phase)?;
    Ok(format!("/phases/{phase}"))
}

fn post(route: String, body: impl Serialize) -> Result<Request> {
    Ok(Request::new(
        Method::POST,
        route,
        Some(serde_json::to_vec(&body)?),
    ))
}

impl Command {
    pub(super) fn request(self) -> Result<Request> {
        match self {
            Self::Designate { phase, grant } => {
                validate_id(&grant)?;
                post(
                    format!("{}/coverage-authority", phase_route(&phase)?),
                    json!({"grant_id": grant}),
                )
            }
            Self::Scope { phase } => Ok(Request::new(
                Method::GET,
                format!("{}/coverage-scope", phase_route(&phase)?),
                None,
            )),
            Self::Attest {
                phase,
                revision,
                epoch,
                grant,
                key,
                manifest,
            } => {
                validate_id(&grant)?;
                validate_id(&key)?;
                let route = format!("{}/coverage", phase_route(&phase)?);
                let children = read_children(&manifest)?;
                post(
                    route,
                    Attestation {
                        phase_revision: revision,
                        phase_epoch: epoch,
                        grant_id: grant,
                        idempotency_key: key,
                        children,
                    },
                )
            }
            Self::Receipt { phase, grant, key } => {
                validate_id(&grant)?;
                validate_id(&key)?;
                Ok(Request::new(
                    Method::GET,
                    format!("{}/coverage-receipts/{grant}/{key}", phase_route(&phase)?),
                    None,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;
    use std::fs;

    const INTEGRATION_EVENT: &str =
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const CLOSEOUT_EVENT: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn child(task: &str) -> Value {
        json!({
            "task_id": task, "attempt": 2, "work_revision": 9,
            "integration_event_id": INTEGRATION_EVENT, "closeout_event_id": CLOSEOUT_EVENT,
        })
    }

    #[test]
    fn phase_revision_and_epoch_must_be_canonical() {
        for hash in ["a".repeat(40), "a".repeat(64)] {
            assert_eq!(phase_revision(&hash).unwrap(), hash);
        }
        for hash in ["a".repeat(39), "A".repeat(64), "x".repeat(40)] {
            assert!(phase_revision(&hash).is_err());
        }
        assert_eq!(phase_epoch("1").unwrap(), 1);
        assert_eq!(phase_epoch(&i64::MAX.to_string()).unwrap(), i64::MAX);
        for epoch in ["0", "01", "-1", "+1", "1.0", "9223372036854775808"] {
            assert!(phase_epoch(epoch).is_err(), "{epoch}");
        }
    }

    #[test]
    fn manifest_enforces_regular_file_size_count_and_unique_task_ids() {
        let source = tempfile::NamedTempFile::new().unwrap();
        let mut children: Vec<_> = (0..32)
            .rev()
            .map(|index| child(&format!("child-{index:02}")))
            .collect();
        let mut padded = serde_json::to_string(&children).unwrap();
        padded.extend(std::iter::repeat_n(
            ' ',
            MAX_MANIFEST_BYTES as usize - padded.len(),
        ));
        fs::write(source.path(), &padded).unwrap();
        let validated = read_children(source.path()).unwrap();
        assert_eq!(validated.len(), 32);
        assert_eq!(validated.first().unwrap().task_id, "child-00");
        assert_eq!(validated.last().unwrap().task_id, "child-31");
        fs::write(source.path(), format!("{padded} ")).unwrap();
        assert!(
            read_children(source.path())
                .err()
                .unwrap()
                .to_string()
                .contains("64 KiB")
        );

        children.push(child("child-32"));
        fs::write(source.path(), serde_json::to_vec(&children).unwrap()).unwrap();
        assert!(
            read_children(source.path())
                .err()
                .unwrap()
                .to_string()
                .contains("1 to 32")
        );
        fs::write(source.path(), "[]").unwrap();
        assert!(
            read_children(source.path())
                .err()
                .unwrap()
                .to_string()
                .contains("1 to 32")
        );

        let mut other_attempt = child("same");
        other_attempt["attempt"] = json!(3);
        fs::write(
            source.path(),
            json!([child("same"), other_attempt]).to_string(),
        )
        .unwrap();
        assert!(
            read_children(source.path())
                .err()
                .unwrap()
                .to_string()
                .contains("duplicate child task ID")
        );

        let directory = tempfile::tempdir().unwrap();
        assert!(
            read_children(directory.path())
                .err()
                .unwrap()
                .to_string()
                .contains("regular file")
        );
    }

    #[test]
    fn manifest_rejects_malformed_child_identifiers_witnesses_and_integers() {
        let source = tempfile::NamedTempFile::new().unwrap();
        for (field, invalid) in [
            ("task_id", json!("../another-task")),
            ("attempt", json!(0)),
            ("attempt", json!(9)),
            ("attempt", json!("2")),
            ("work_revision", json!(-1)),
            ("work_revision", json!(9.0)),
            (
                "integration_event_id",
                json!(INTEGRATION_EVENT.to_uppercase()),
            ),
            ("closeout_event_id", json!("short")),
            ("extra", json!(true)),
        ] {
            let mut changed = child("task");
            changed[field] = invalid;
            fs::write(source.path(), json!([changed]).to_string()).unwrap();
            assert!(read_children(source.path()).is_err(), "{field}");
        }
    }
}
