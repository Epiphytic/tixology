use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    time::{SystemTime, UNIX_EPOCH},
};

use clap::{Parser, Subcommand};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use tixology_agent_bootstrap::{MAX_TTL_MS, Pins, SignedChallenge, SignedReadiness};
use tixology_identity::public_key;
use zeroize::Zeroizing;

const JSON_CAP: u64 = 65_536;
const COMPONENT_CAP: u64 = 1_073_741_824;
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    action: Action,
}

#[derive(Subcommand)]
enum Action {
    /// Create one private signing key and print only its public identity.
    Keygen {
        #[arg(long)]
        state: PathBuf,
    },
    /// Sign a readiness challenge on the controller.
    Issue {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        pins: PathBuf,
        #[arg(long, default_value_t = 120_000, value_parser = clap::value_parser!(u64).range(1..=MAX_TTL_MS))]
        ttl_ms: u64,
    },
    /// Answer exactly one readiness challenge on the guest.
    Answer {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        pins: PathBuf,
    },
    /// Verify guest readiness and record initial enrollment in an existing provider ledger.
    Enroll {
        #[arg(long)]
        pins: PathBuf,
        #[arg(long)]
        challenge: PathBuf,
        #[arg(long)]
        ledger: PathBuf,
        #[arg(long)]
        provider_policy: PathBuf,
        #[arg(long)]
        authorization: PathBuf,
    },
    /// Check guest readiness on the controller without modifying its provider ledger.
    Verify {
        #[arg(long)]
        pins: PathBuf,
        #[arg(long)]
        challenge: PathBuf,
    },
}

fn now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_millis()
        .try_into()?)
}

fn uid() -> u32 {
    // SAFETY: geteuid has no pointer arguments.
    unsafe { libc::geteuid() }
}

fn state(path: &Path) -> Result<&Path> {
    let metadata = fs::symlink_metadata(path)?;
    if !path.is_absolute()
        || path.canonicalize()? != path
        || !metadata.is_dir()
        || metadata.uid() != uid()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err("state must be an exact user-owned private directory".into());
    }
    Ok(path)
}

fn open(path: &Path) -> Result<File> {
    if !path.is_absolute() || path.canonicalize()? != path {
        return Err("bootstrap files must use their exact absolute path".into());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err("bootstrap inputs must be regular files".into());
    }
    Ok(file)
}

fn private_file(path: &Path, cap: u64) -> Result<File> {
    let file = open(path)?;
    let metadata = file.metadata()?;
    if metadata.uid() != uid()
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > cap
    {
        return Err(
            "bootstrap inputs must be private user-owned files within the size limit".into(),
        );
    }
    Ok(file)
}

fn json_input<T: DeserializeOwned>(input: impl Read) -> Result<T> {
    let mut bytes = Vec::new();
    input.take(JSON_CAP + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > JSON_CAP {
        return Err("bootstrap JSON exceeds the size limit".into());
    }
    Ok(serde_json::from_slice(&bytes).map_err(|_| "invalid bootstrap JSON")?)
}

fn secret(path: &Path) -> Result<Zeroizing<String>> {
    let mut key = Zeroizing::new(String::new());
    private_file(&state(path)?.join("key"), 64)?
        .take(65)
        .read_to_string(&mut key)?;
    if key.len() != 64 {
        return Err("invalid bootstrap state".into());
    }
    Ok(key)
}

fn create_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or("invalid state path")?)?.sync_all()?;
    Ok(())
}

fn check_components(pins: &Pins) -> Result<()> {
    pins.validate()?;
    for (path, expected) in &pins.components {
        let mut input = open(Path::new(path))?.take(COMPONENT_CAP + 1);
        let mut hasher = Sha256::new();
        let count = io::copy(&mut input, &mut hasher)?;
        let got: [u8; 32] = hasher.finalize().into();
        if count == 0 || count > COMPONENT_CAP || &got != expected {
            return Err("installed component differs from the pinned runtime".into());
        }
    }
    Ok(())
}

fn print(value: &impl Serialize) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}

fn execute(action: Action) -> Result<()> {
    match action {
        Action::Keygen { state: path } => {
            let path = state(&path)?;
            let mut raw = Zeroizing::new([0u8; 32]);
            getrandom::fill(raw.as_mut()).map_err(|_| "could not generate bootstrap key")?;
            let key = Zeroizing::new(hex::encode(&raw[..]));
            let public = public_key(&key).map_err(|_| "could not derive guest public identity")?;
            create_private(&path.join("key"), key.as_bytes())?;
            print(&serde_json::json!({"public_key":public}))
        }
        Action::Issue {
            state,
            pins,
            ttl_ms,
        } => {
            let pins = json_input(private_file(&pins, JSON_CAP)?)?;
            let issued_at = now()?;
            print(&tixology_agent_bootstrap::issue(
                &pins,
                &secret(&state)?,
                issued_at,
                issued_at
                    .checked_add(ttl_ms)
                    .ok_or("invalid challenge time")?,
            )?)
        }
        Action::Answer { state: path, pins } => {
            let pins = json_input(private_file(&pins, JSON_CAP)?)?;
            let challenge = json_input(io::stdin().lock())?;
            let state_dir = state(&path)?;
            check_components(&pins)?;
            let answer =
                tixology_agent_bootstrap::answer(&pins, &challenge, &secret(state_dir)?, now()?)?;
            // If output is lost after this write, retire the instance and key.
            create_private(&state_dir.join("used"), &challenge.challenge.nonce)?;
            print(&answer)
        }
        Action::Enroll {
            pins,
            challenge,
            ledger,
            provider_policy,
            authorization,
        } => {
            use tixology_agent_provider::{
                Authorization, Intent, Ledger, SignedGrant, SignedRequest,
            };
            #[derive(serde::Deserialize)]
            #[serde(deny_unknown_fields)]
            struct SignedAuthorization {
                intent: Intent,
                grant: SignedGrant,
                signed: SignedRequest,
            }
            let pins: Pins = json_input(private_file(&pins, JSON_CAP)?)?;
            let challenge = json_input(private_file(&challenge, JSON_CAP)?)?;
            let response = json_input(io::stdin().lock())?;
            let policy = json_input(private_file(&provider_policy, JSON_CAP)?)?;
            let SignedAuthorization {
                intent,
                grant,
                signed,
            } = json_input(private_file(&authorization, JSON_CAP)?)?;
            let mut ledger = Ledger::open(&ledger, &policy)?;
            let row = tixology_agent_bootstrap::enroll(
                &mut ledger,
                &Authorization {
                    intent,
                    grant,
                    signed,
                },
                &pins,
                &challenge,
                &response,
                now()?,
            )?;
            print(
                &serde_json::json!({"enrolled":true, "project":row.fence.project,
                "instance":pins.resource_id, "generation":row.fence.generation,
                "guest_public_key":row.fence.host_key}),
            )
        }
        Action::Verify { pins, challenge } => {
            let pins = json_input(private_file(&pins, JSON_CAP)?)?;
            let challenge: SignedChallenge = json_input(private_file(&challenge, JSON_CAP)?)?;
            let answer: SignedReadiness = json_input(io::stdin().lock())?;
            tixology_agent_bootstrap::verify(&pins, &challenge, &answer, now()?)?;
            print(
                &serde_json::json!({"verified":true, "project":pins.fence.project, "instance":pins.resource_id,
                "generation":pins.fence.generation,"guest_public_key":pins.fence.host_key}),
            )
        }
    }
}

fn main() -> ExitCode {
    match execute(Cli::parse().action) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("tix-agent-bootstrap: input, authority, or single-use state check failed");
            ExitCode::FAILURE
        }
    }
}
