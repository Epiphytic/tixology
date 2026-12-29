use std::{io::Read, path::Path};

use tixology_identity::public_key;
use zeroize::Zeroizing;

use crate::{CliError, failure, input_error};
use worker_store::Area;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as native;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as native;

#[cfg(target_os = "macos")]
pub(crate) use macos::configure_interaction;

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod native {
    use super::Secret;
    pub(super) fn delete(_: &str) -> Result<(), &'static str> {
        Err("unsupported platform")
    }
    pub(super) fn delete_pinned(_: &str, _: &str) -> Result<(), &'static str> {
        Err("unsupported platform")
    }
    pub(super) fn load(_: &str) -> Result<Option<Secret>, &'static str> {
        Err("native signing key storage requires macOS Keychain or Linux Secret Service")
    }
    pub(super) use self::{
        delete as delete_noninteractive, delete_pinned as delete_pinned_noninteractive,
        load as load_noninteractive,
    };
    pub(super) fn create(_: &str, _: &Secret) -> Result<(), &'static str> {
        Err("native signing key storage requires macOS Keychain or Linux Secret Service")
    }
}

pub(crate) const DEFAULT_PROFILE: &str = "default";
type Secret = Zeroizing<[u8; 32]>;

pub(crate) fn profile_name(name: &str) -> Result<&str, CliError> {
    if name.len() > 32
        || !name
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
    {
        return Err(input_error(
            "invalid signing profile. Use 1 to 32 lowercase letters, digits, hyphens or underscores, starting with a letter or digit",
        ));
    }
    Ok(name)
}

pub(crate) fn profile_error_prefix(name: &str) -> String {
    format!("signing profile {name}: ")
}

pub(crate) fn profile_error(name: &str, error: &str) -> CliError {
    input_error(format!("{}{error}", profile_error_prefix(name)))
}

pub(crate) fn load(name: &str) -> Result<Zeroizing<String>, CliError> {
    load_in(name, None)
}

pub(crate) fn load_in(name: &str, keychain: Option<&Path>) -> Result<Zeroizing<String>, CliError> {
    find(name, keychain)?.ok_or_else(|| {
        if name == DEFAULT_PROFILE {
            input_error(
                "default signing key not found. For an enrolled checkout, inspect tix credentials workspace and restore the original signer. For a new identity, use tix --profile NAME signup",
            )
        } else {
            input_error(format!(
                "signing profile {name} not found. For an enrolled checkout, inspect tix credentials workspace and restore the original signer matching its public key or contact the enrollment operator. For a new identity, use tix --profile {name} signup"
            ))
        }
    })
}

pub(crate) fn find(
    name: &str,
    keychain: Option<&Path>,
) -> Result<Option<Zeroizing<String>>, CliError> {
    require_native()?;
    let name = profile_name(name)?;
    #[cfg(test)]
    if keychain.is_none()
        && let Some(path) = fixture_worker_path(name)
    {
        return match std::fs::read(path) {
            Ok(bytes) => Ok(Some(Zeroizing::new(hex::encode(Zeroizing::new(bytes))))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failure(error)),
        };
    }
    if keychain.is_none() && is_ephemeral_worker_profile(name) {
        if let Some(secret) = find_ephemeral(name)? {
            return Ok(Some(secret));
        }
        return native::load_noninteractive(name)
            .map_err(|error| profile_error(name, error))?
            .map(encode_signing_key)
            .transpose();
    }
    let stored = match keychain {
        None => native::load(name),
        Some(path) => {
            #[cfg(target_os = "macos")]
            {
                native::load_at(path, name)
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                return Err(input_error("--cold-keychain requires macOS"));
            }
        }
    }
    .map_err(|error| profile_error(name, error))?;
    stored.map(encode_signing_key).transpose()
}

pub(crate) fn find_ephemeral(name: &str) -> Result<Option<Zeroizing<String>>, CliError> {
    require_native()?;
    let name = profile_name(name)?;
    #[cfg(test)]
    if let Some(path) = fixture_worker_path(name) {
        return match std::fs::read(path) {
            Ok(bytes) => {
                let bytes = Zeroizing::new(bytes);
                let mut secret = Secret::default();
                if bytes.len() != secret.len() {
                    return Err(input_error("stored signing key has the wrong length"));
                }
                secret.copy_from_slice(&bytes);
                encode_signing_key(secret).map(Some)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failure(error)),
        };
    }
    worker_store::load(Area::Workers, name)
        .map_err(|error| profile_error(name, error))?
        .map(encode_signing_key)
        .transpose()
}

fn encode_signing_key(secret: Secret) -> Result<Zeroizing<String>, CliError> {
    k256::SecretKey::from_slice(secret.as_ref())
        .map_err(|_| input_error("stored signing key is invalid"))?;
    Ok(Zeroizing::new(hex::encode(secret.as_ref())))
}

pub(crate) fn generate(name: &str) -> Result<String, CliError> {
    generate_in(name, None)
}

pub(crate) fn generate_in(name: &str, keychain: Option<&Path>) -> Result<String, CliError> {
    generate_recorded(name, keychain, |_| Ok(()))
}

pub(crate) fn generate_recorded(
    name: &str,
    keychain: Option<&Path>,
    record: impl FnOnce(&str) -> Result<(), CliError>,
) -> Result<String, CliError> {
    require_native()?;
    let name = profile_name(name)?;
    let mut secret = Secret::default();
    loop {
        getrandom::fill(secret.as_mut())
            .map_err(|_| failure("could not generate a Nostr signing key"))?;
        if let Ok(public) = public_key(&Zeroizing::new(hex::encode(secret.as_ref()))) {
            record(&public)?;
            return store(name, &secret, public, keychain);
        }
    }
}

pub(crate) fn import(name: &str, input: impl Read) -> Result<String, CliError> {
    require_native()?;
    let name = profile_name(name)?;
    let (secret, public) = read_import(input)?;
    store(name, &secret, public, None)
}

pub(crate) fn signup(
    name: &str,
    expected: Option<&str>,
    input: Option<impl Read>,
) -> Result<String, CliError> {
    let existing = find(name, None)?
        .map(|secret| public_key(&secret).map_err(input_error))
        .transpose()?;
    if let Some(input) = input {
        let (secret, public) = read_import(input)?;
        check_expected(expected, &public)?;
        check_expected(existing.as_deref(), &public)?;
        return if existing.is_some() {
            Ok(public)
        } else {
            store(name, &secret, public, None)
        };
    }
    if let Some(public) = existing {
        check_expected(expected, &public)?;
        return Ok(public);
    }
    if expected.is_some() {
        return Err(input_error(
            "no local signing key for this identity; use --import-stdin to migrate it",
        ));
    }
    generate(name)
}

fn check_expected(expected: Option<&str>, actual: &str) -> Result<(), CliError> {
    if expected.is_some_and(|key| key != actual) {
        return Err(input_error(
            "the signing key does not match the expected identity or the existing profile",
        ));
    }
    Ok(())
}

fn read_import(input: impl Read) -> Result<(Secret, String), CliError> {
    // Allow 64 hex bytes or a 63-byte nsec and one optional LF or CRLF.
    let mut data = Zeroizing::new(Vec::with_capacity(68));
    input.take(67).read_to_end(&mut data).map_err(failure)?;
    if data.len() > 66 {
        return Err(input_error("key import exceeds 66 bytes"));
    }
    let encoded = if let Some(line) = data.strip_suffix(b"\n") {
        line.strip_suffix(b"\r").unwrap_or(line)
    } else {
        &data
    };
    let mut secret = Secret::default();
    let invalid = || input_error("invalid Nostr secret key");
    if encoded.len() == 63 && encoded.starts_with(b"nsec1") {
        use bech32::{Bech32, primitives::decode::CheckedHrpstring};
        let encoded = std::str::from_utf8(encoded).map_err(|_| invalid())?;
        let checked = CheckedHrpstring::new::<Bech32>(encoded).map_err(|_| invalid())?;
        checked.validate_segwit_padding().map_err(|_| invalid())?;
        let bytes = checked.byte_iter();
        if bytes.len() != secret.len() {
            return Err(invalid());
        }
        for (destination, byte) in secret.iter_mut().zip(bytes) {
            *destination = byte;
        }
    } else {
        hex::decode_to_slice(encoded, secret.as_mut()).map_err(|_| invalid())?;
    }
    let public = public_key(&Zeroizing::new(hex::encode(secret.as_ref()))).map_err(input_error)?;
    Ok((secret, public))
}

fn store(
    name: &str,
    secret: &Secret,
    public: String,
    keychain: Option<&Path>,
) -> Result<String, CliError> {
    #[cfg(test)]
    if keychain.is_none()
        && let Some(path) = fixture_worker_path(name)
    {
        use std::{io::Write, os::unix::fs::OpenOptionsExt};
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .and_then(|mut file| file.write_all(secret.as_ref()))
            .map_err(failure)?;
        return Ok(public);
    }
    match keychain {
        None if is_ephemeral_worker_profile(name) => {
            worker_store::create(Area::Workers, name, secret)
        }
        None => native::create(name, secret),
        Some(path) => {
            #[cfg(target_os = "macos")]
            {
                native::create_at(path, name, secret)
            }
            #[cfg(not(target_os = "macos"))]
            {
                let _ = path;
                return Err(input_error("--cold-keychain requires macOS"));
            }
        }
    }
    .map_err(|error| profile_error(name, error))?;
    Ok(public)
}

#[cfg(test)]
fn fixture_worker_path(name: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("TIX_TEST_WORKER_STORE").map(|path| Path::new(&path).join(name))
}

// The colon prefix is outside the profile-name alphabet, so lease entries
// cannot be selected as signing identities.
pub(crate) fn lease_entry(origin: &str, project: &str, claim: &str) -> Result<String, CliError> {
    use sha2::{Digest, Sha256};
    crate::validate_id(claim).map_err(input_error)?;
    Ok(format!(
        "lease:{}",
        hex::encode(Sha256::digest(
            serde_json::json!([origin, project, claim])
                .to_string()
                .as_bytes()
        ))
    ))
}

pub(crate) fn save_lease(
    origin: &str,
    project: &str,
    claim: &str,
    token: &str,
) -> Result<(), CliError> {
    require_native()?;
    let entry = lease_entry(origin, project, claim)?;
    let mut secret = Secret::default();
    hex::decode_to_slice(token, secret.as_mut())
        .map_err(|_| input_error("invalid server lease token"))?;
    #[cfg(test)]
    if let Some(path) = fixture_lease_path(&entry) {
        return std::fs::write(path, secret.as_ref()).map_err(failure);
    }
    let hash = validate_lease_entry(&entry)?;
    match worker_store::create(Area::Leases, hash, &secret) {
        Ok(()) => Ok(()),
        Err("already exists")
            if worker_store::load(Area::Leases, hash)
                .map_err(failure)?
                .as_deref()
                == Some(&*secret) =>
        {
            Ok(())
        }
        Err(error) => Err(failure(error)),
    }
}

pub(crate) fn load_lease(
    origin: &str,
    project: &str,
    claim: &str,
) -> Result<Option<Zeroizing<String>>, CliError> {
    let entry = lease_entry(origin, project, claim)?;
    if crate::session::active() {
        return crate::session::load_lease(entry);
    }
    load_native_lease(&entry)
}

pub(crate) fn load_native_lease(entry: &str) -> Result<Option<Zeroizing<String>>, CliError> {
    if let Some(token) = load_ephemeral_lease(entry)? {
        return Ok(Some(token));
    }
    #[cfg(test)]
    if fixture_lease_path(entry).is_some() {
        return Ok(None);
    }
    let stored = match native::load_noninteractive(entry) {
        Err("noninteractive fixture requires an explicit keychain") => None,
        #[cfg(target_os = "linux")]
        Err(native::UNAVAILABLE) => None,
        result => result.map_err(failure)?,
    };
    Ok(stored.map(|secret| Zeroizing::new(hex::encode(secret.as_ref()))))
}

pub(crate) fn load_ephemeral_lease(entry: &str) -> Result<Option<Zeroizing<String>>, CliError> {
    require_native()?;
    let hash = validate_lease_entry(entry)?;
    #[cfg(test)]
    if let Some(path) = fixture_lease_path(entry) {
        return match std::fs::read(path) {
            Ok(secret) => Ok(Some(Zeroizing::new(hex::encode(Zeroizing::new(secret))))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failure(error)),
        };
    }
    let stored = worker_store::load(Area::Leases, hash).map_err(failure)?;
    Ok(stored.map(|secret| Zeroizing::new(hex::encode(secret.as_ref()))))
}

pub(crate) fn delete_lease(entry: &str) -> Result<(), CliError> {
    delete_lease_with_source(entry).map_err(|(_, error)| error)
}

pub(crate) fn delete_lease_with_source(entry: &str) -> Result<(), (bool, CliError)> {
    delete_lease_entry(entry, true)
}

pub(crate) fn delete_lease_private(entry: &str) -> Result<(), (bool, CliError)> {
    delete_lease_entry(entry, false)
}

fn delete_lease_entry(entry: &str, allow_legacy: bool) -> Result<(), (bool, CliError)> {
    require_native().map_err(|error| (false, error))?;
    let hash = validate_lease_entry(entry).map_err(|error| (false, error))?;
    #[cfg(test)]
    if let Some(path) = fixture_lease_path(entry) {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result.map_err(|error| (false, failure(error))),
        };
    }
    match worker_store::delete_lease(hash) {
        Ok(false) if allow_legacy => {
            native::delete_noninteractive(entry).map_err(|error| (true, failure(error)))
        }
        Ok(_) => Ok(()),
        Err(error) => Err((false, failure(error))),
    }
}

fn validate_lease_entry(entry: &str) -> Result<&str, CliError> {
    entry
        .strip_prefix("lease:")
        .filter(|hash| lower_hex(hash, 64))
        .ok_or_else(|| input_error("invalid managed lease reference"))
}

#[cfg(test)]
fn fixture_lease_path(entry: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("TIX_TEST_LEASE_STORE").map(|path| Path::new(&path).join(entry))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn delete_worker(profile: &str, pinned: &str) -> Result<(), CliError> {
    delete_worker_with_source(profile, pinned).map_err(|(_, error)| error)
}

pub(crate) fn delete_worker_with_source(
    profile: &str,
    pinned: &str,
) -> Result<(), (bool, CliError)> {
    delete_worker_entry(profile, pinned, true)
}

pub(crate) fn delete_worker_private(profile: &str, pinned: &str) -> Result<(), (bool, CliError)> {
    delete_worker_entry(profile, pinned, false)
}

fn delete_worker_entry(
    profile: &str,
    pinned: &str,
    allow_legacy: bool,
) -> Result<(), (bool, CliError)> {
    require_native().map_err(|error| (false, error))?;
    if !is_ephemeral_worker_profile(profile) {
        return Err((false, input_error("invalid managed worker reference")));
    }
    let profile = profile_name(profile).map_err(|error| (false, error))?;
    #[cfg(test)]
    if fixture_worker_path(profile).is_some() {
        return delete_pinned(profile, pinned).map_err(|error| (false, error));
    }
    match worker_store::delete_pinned(profile, pinned) {
        Ok(false) if allow_legacy => native::delete_pinned_noninteractive(profile, pinned)
            .map_err(|error| (true, profile_error(profile, error))),
        Ok(_) => Ok(()),
        Err(error) => Err((false, profile_error(profile, error))),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn inspect_worker<'a>(
    profile: &'a str,
    pinned: &'a str,
) -> Result<impl FnOnce() -> Result<(), CliError> + use<'a>, CliError> {
    require_native()?;
    let profile = profile_name(profile)?;
    let item =
        native::inspect_pinned(profile, pinned).map_err(|error| profile_error(profile, error))?;
    Ok(move || {
        item.remove(profile, pinned)
            .map_err(|error| profile_error(profile, error))
    })
}

pub(crate) fn delete_hid(profile: &str, pinned: &str) -> Result<(), CliError> {
    if !tixology_cli::human_custody::hid_profile(profile) {
        return Err(input_error("invalid HID signing profile"));
    }
    delete_pinned(profile, pinned)
}

fn delete_pinned(profile: &str, pinned: &str) -> Result<(), CliError> {
    require_native()?;
    let profile = profile_name(profile)?;
    #[cfg(test)]
    if let Some(path) = fixture_worker_path(profile) {
        let secret = match std::fs::read(&path) {
            Ok(secret) => Zeroizing::new(secret),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(failure(error)),
        };
        verify_pinned_secret(&secret, pinned).map_err(|error| profile_error(profile, error))?;
        return std::fs::remove_file(path).map_err(failure);
    }
    native::delete_pinned(profile, pinned).map_err(|error| profile_error(profile, error))
}

fn verify_pinned_secret(secret: &[u8], pinned: &str) -> Result<(), &'static str> {
    if secret.len() != 32 {
        return Err("stored signing key has the wrong length");
    }
    let public = public_key(&Zeroizing::new(hex::encode(secret)))
        .map_err(|_| "stored signing key is invalid")?;
    if public != pinned {
        return Err("refusing to remove a replaced signing identity");
    }
    Ok(())
}

#[test]
fn pinned_removal_requires_the_inspected_items_public_key() {
    let mut first = [0; 32];
    first[31] = 1;
    let expected = public_key(&hex::encode(first)).unwrap();
    let mut replacement = [0; 32];
    replacement[31] = 2;
    assert_eq!(verify_pinned_secret(&first, &expected), Ok(()));
    assert_eq!(
        verify_pinned_secret(&replacement, &expected),
        Err("refusing to remove a replaced signing identity")
    );
}

pub(crate) fn session(profile: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    require_native()?;
    native::session(profile_name(profile)?, oidc_service()).map_err(failure)
}
pub(crate) fn store_session(profile: &str, value: Option<&[u8]>) -> Result<(), CliError> {
    require_native()?;
    native::store_session(profile_name(profile)?, oidc_service(), value).map_err(failure)
}

fn oidc_service() -> &'static str {
    if cfg!(target_os = "macos") {
        "org.tixology.cli.oidc.v1"
    } else {
        "oidc-session-v1"
    }
}

const CHATGPT_SERVICE: &str = "org.tixology.cli.chatgpt.v1";

pub(crate) fn chatgpt_session(label: &str) -> Result<Option<Zeroizing<Vec<u8>>>, CliError> {
    require_native()?;
    native::session(label, CHATGPT_SERVICE).map_err(failure)
}

pub(crate) fn store_chatgpt_session(label: &str, value: &[u8]) -> Result<(), CliError> {
    require_native()?;
    native::store_session(label, CHATGPT_SERVICE, Some(value)).map_err(failure)
}

fn memory_origin_entry(capability: &str) -> Result<String, CliError> {
    use sha2::{Digest, Sha256};

    let capability = Zeroizing::new(
        hex::decode(capability).map_err(|_| input_error("invalid memory session capability"))?,
    );
    if capability.len() != 32 {
        return Err(input_error("invalid memory session capability"));
    }
    Ok(format!(
        "memory-origin:{}",
        hex::encode(Sha256::digest(capability.as_slice()))
    ))
}

fn memory_origin_capability() -> Result<Option<Zeroizing<String>>, CliError> {
    match std::env::var("TIXOLOGY_MEMORY_SESSION") {
        Ok(value) => Ok(Some(Zeroizing::new(value))),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(input_error("invalid memory session capability"))
        }
    }
}

pub(crate) fn create_memory_origin() -> Result<Zeroizing<String>, CliError> {
    require_native()?;
    let mut capability = Secret::default();
    getrandom::fill(capability.as_mut())
        .map_err(|_| failure("could not generate a memory session capability"))?;
    let capability = Zeroizing::new(hex::encode(capability.as_ref()));
    let entry = memory_origin_entry(&capability)?;
    let mut secret = Secret::default();
    loop {
        getrandom::fill(secret.as_mut())
            .map_err(|_| failure("could not generate a memory session key"))?;
        if public_key(&Zeroizing::new(hex::encode(secret.as_ref()))).is_ok() {
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            native::create_memory_origin(&entry, &secret).map_err(input_error)?;
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            native::create(&entry, &secret).map_err(input_error)?;
            return Ok(capability);
        }
    }
}

pub(crate) fn retire_memory_origin() -> Result<(), CliError> {
    require_native()?;
    let capability =
        memory_origin_capability()?.ok_or_else(|| input_error("no current memory session"))?;
    let entry = memory_origin_entry(&capability)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    return native::delete_memory_origin(&entry).map_err(input_error);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    native::delete(&entry).map_err(input_error)
}

pub(crate) fn memory_origin_key() -> Result<Option<Zeroizing<String>>, CliError> {
    let Some(capability) = memory_origin_capability()? else {
        return Ok(None);
    };
    let entry = memory_origin_entry(&capability)?;
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    let stored = native::load_memory_origin(&entry);
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let stored = native::load(&entry);
    let secret = stored.map_err(input_error)?.ok_or_else(|| {
        input_error("memory session key unavailable in native credential storage")
    })?;
    Ok(Some(Zeroizing::new(hex::encode(secret.as_ref()))))
}

pub(crate) fn memory_origin_proof(
    project: &str,
    route: &str,
    principal: &str,
    mutation: &serde_json::Value,
) -> Result<Option<(String, String)>, CliError> {
    let Some(secret) = memory_origin_key()? else {
        return Ok(None);
    };
    let handle = public_key(&secret).map_err(input_error)?;
    let (url, body) =
        tixology_identity::memory_session::statement(project, route, principal, mutation);
    let (now, nonce) = crate::auth::signing_inputs()?;
    let proof =
        tixology_identity::sign(&secret, &url, "POST", &body, now, &nonce).map_err(input_error)?;
    Ok(Some((proof, handle)))
}

fn require_native() -> Result<(), CliError> {
    if crate::session::active() {
        return Err(input_error(
            "native credential storage is disabled in a signing session",
        ));
    }
    Ok(())
}

pub(crate) fn lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_ephemeral_worker_profile(name: &str) -> bool {
    crate::lifecycle::is_worktree_profile(name)
        || name
            .strip_prefix("agent-")
            .is_some_and(|suffix| lower_hex(suffix, 26))
}

pub(crate) fn sweep_ephemeral_temps() -> Result<usize, CliError> {
    worker_store::sweep_temps().map_err(failure)
}

mod worker_store {
    use std::{
        ffi::{CStr, CString},
        fs::{self, File, OpenOptions},
        io::{self, Read, Write},
        os::{
            fd::{AsRawFd, FromRawFd},
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
        path::Path,
    };

    use super::Secret;

    const DIRECTORY: libc::c_int =
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    const READ: libc::c_int =
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;
    const UNAVAILABLE: &str = "private worker credential store unavailable";
    const UNSAFE: &str = "unsafe private worker credential store entry";

    #[derive(Clone, Copy)]
    pub(super) enum Area {
        Workers,
        Leases,
    }

    fn open(parent: &File, name: &CStr, flags: libc::c_int) -> io::Result<File> {
        let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags, 0o600) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn checked(file: &File, directory: bool, private: bool) -> Result<(), &'static str> {
        let meta = file.metadata().map_err(|_| UNAVAILABLE)?;
        if (if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }) || meta.uid() != unsafe { libc::geteuid() }
            || (private && meta.mode() & 0o077 != 0)
        {
            return Err(UNSAFE);
        }
        Ok(())
    }

    fn directory(area: Area, create: bool) -> Result<Option<File>, &'static str> {
        let base = crate::lifecycle::inventory_base().ok_or(UNAVAILABLE)?;
        let namespace =
            CString::new(crate::lifecycle::inventory_namespace()).map_err(|_| UNSAFE)?;
        directory_at(&base, &namespace, area, create)
    }

    fn directory_at(
        base: &Path,
        namespace: &CStr,
        area: Area,
        create: bool,
    ) -> Result<Option<File>, &'static str> {
        if create {
            fs::create_dir_all(base).map_err(|_| UNAVAILABLE)?;
        }
        let mut dir = match OpenOptions::new()
            .read(true)
            .custom_flags(DIRECTORY & !libc::O_NOFOLLOW)
            .open(base)
        {
            Ok(dir) => dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound && !create => return Ok(None),
            Err(_) => return Err(UNAVAILABLE),
        };
        let leaf = match area {
            Area::Workers => c"workers",
            Area::Leases => c"leases",
        };
        for (name, private) in [
            (c"tixology", false),
            (c"worker-credentials", true),
            (namespace, true),
            (leaf, true),
        ] {
            if create {
                let result = unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) };
                if result == -1 && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
                {
                    return Err(UNAVAILABLE);
                }
                if result == 0 {
                    dir.sync_all().map_err(|_| UNAVAILABLE)?;
                }
            }
            dir = match open(&dir, name, DIRECTORY) {
                Ok(child) => child,
                Err(error) if !create && error.kind() == io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(_) => return Err(UNSAFE),
            };
            checked(&dir, true, private)?;
        }
        Ok(Some(dir))
    }

    fn entry(area: Area, name: &str) -> Result<CString, &'static str> {
        let valid = match area {
            Area::Workers => super::is_ephemeral_worker_profile(name),
            Area::Leases => super::lower_hex(name, 64),
        };
        if !valid {
            return Err(UNSAFE);
        }
        CString::new(name).map_err(|_| UNSAFE)
    }

    fn unlink(dir: &File, name: &CStr) -> io::Result<()> {
        if unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn is_temp_name(bytes: &[u8]) -> bool {
        bytes.strip_prefix(b".tmp-").is_some_and(|rest| {
            rest.len() == 32 && rest.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    }

    struct DirStream(*mut libc::DIR);

    impl Drop for DirStream {
        fn drop(&mut self) {
            // SAFETY: fdopendir transferred ownership of the duplicate descriptor.
            unsafe { libc::closedir(self.0) };
        }
    }

    // The caller holds the directory's exclusive lock through the scan and removal.
    fn sweep_temp_files_in(dir: &File) -> Result<usize, &'static str> {
        let fd = dir.as_raw_fd();
        // SAFETY: The live File owns fd. The duplicate is owned by the stream on success.
        let duplicate = unsafe { libc::dup(fd) };
        if duplicate == -1 {
            return Err(UNAVAILABLE);
        }
        let stream = unsafe { libc::fdopendir(duplicate) };
        if stream.is_null() {
            unsafe { libc::close(duplicate) };
            return Err(UNAVAILABLE);
        }
        let stream = DirStream(stream);
        unsafe { libc::rewinddir(stream.0) };
        let mut candidates = Vec::new();
        loop {
            let item = unsafe { libc::readdir(stream.0) };
            if item.is_null() {
                break;
            }
            // SAFETY: readdir returned a live entry with a NUL-terminated name.
            let name = unsafe { CStr::from_ptr((*item).d_name.as_ptr()) };
            if is_temp_name(name.to_bytes()) {
                candidates.push(name.to_owned());
            }
        }
        drop(stream);

        let mut removed = 0;
        let mut failed = false;
        for name in candidates {
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: fd and name are valid, and stat is read only on success.
            if unsafe {
                libc::fstatat(
                    fd,
                    name.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            } == -1
            {
                failed |= io::Error::last_os_error().kind() != io::ErrorKind::NotFound;
                continue;
            }
            if unsafe { stat.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFREG {
                match unlink(dir, &name) {
                    Ok(()) => removed += 1,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => failed = true,
                }
            }
        }
        if removed > 0 {
            dir.sync_all().map_err(|_| UNAVAILABLE)?;
        }
        if failed {
            return Err(UNAVAILABLE);
        }
        Ok(removed)
    }

    pub(super) fn sweep_temps() -> Result<usize, &'static str> {
        let [workers, leases] = [Area::Workers, Area::Leases].map(|area| {
            let Some(dir) = directory(area, false)? else {
                return Ok(0);
            };
            dir.lock().map_err(|_| UNAVAILABLE)?;
            sweep_temp_files_in(&dir)
        });
        Ok(workers? + leases?)
    }

    struct Temporary<'a> {
        dir: &'a File,
        name: CString,
    }

    impl Drop for Temporary<'_> {
        fn drop(&mut self) {
            let _ = unlink(self.dir, &self.name);
        }
    }

    pub(super) fn create(area: Area, name: &str, secret: &Secret) -> Result<(), &'static str> {
        let name = entry(area, name)?;
        let dir = directory(area, true)?.ok_or(UNAVAILABLE)?;
        dir.lock().map_err(|_| UNAVAILABLE)?;
        let _ = sweep_temp_files_in(&dir);
        create_in(&dir, &name, secret)
    }

    fn create_in(dir: &File, name: &CStr, secret: &Secret) -> Result<(), &'static str> {
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| UNAVAILABLE)?;
        let tmp = CString::new(format!(".tmp-{}", hex::encode(nonce))).map_err(|_| UNAVAILABLE)?;
        let mut file = open(
            dir,
            &tmp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
        .map_err(|_| UNAVAILABLE)?;
        let tmp = Temporary { dir, name: tmp };
        checked(&file, false, true)?;
        file.write_all(secret.as_ref()).map_err(|_| UNAVAILABLE)?;
        file.sync_all().map_err(|_| UNAVAILABLE)?;
        if unsafe {
            libc::linkat(
                dir.as_raw_fd(),
                tmp.name.as_ptr(),
                dir.as_raw_fd(),
                name.as_ptr(),
                0,
            )
        } == -1
        {
            return Err(
                if io::Error::last_os_error().kind() == io::ErrorKind::AlreadyExists {
                    "already exists"
                } else {
                    UNAVAILABLE
                },
            );
        }
        unlink(dir, &tmp.name).map_err(|_| UNAVAILABLE)?;
        dir.sync_all().map_err(|_| UNAVAILABLE)
    }

    pub(super) fn load(area: Area, name: &str) -> Result<Option<Secret>, &'static str> {
        let name = entry(area, name)?;
        let Some(dir) = directory(area, false)? else {
            return Ok(None);
        };
        read(&dir, &name)
    }

    fn read(dir: &File, name: &CStr) -> Result<Option<Secret>, &'static str> {
        let mut file = match open(dir, name, READ) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(UNSAFE),
        };
        checked(&file, false, true)?;
        let mut secret = Secret::default();
        if file.metadata().map_err(|_| UNAVAILABLE)?.len() != 32 {
            return Err("stored credential has the wrong length");
        }
        file.read_exact(secret.as_mut()).map_err(|_| UNAVAILABLE)?;
        let mut trailing = zeroize::Zeroizing::new([0]);
        if file.read(trailing.as_mut()).map_err(|_| UNAVAILABLE)? != 0 {
            return Err("stored credential has the wrong length");
        }
        Ok(Some(secret))
    }

    fn remove(dir: &File, name: &CStr) -> Result<bool, &'static str> {
        match unlink(dir, name) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(UNAVAILABLE),
        }
        dir.sync_all().map_err(|_| UNAVAILABLE)?;
        match open(dir, name, READ) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(true),
            _ => Err("private worker credential was not deleted"),
        }
    }

    pub(super) fn delete_pinned(profile: &str, pinned: &str) -> Result<bool, &'static str> {
        let name = entry(Area::Workers, profile)?;
        let Some(dir) = directory(Area::Workers, false)? else {
            return Ok(false);
        };
        dir.lock().map_err(|_| UNAVAILABLE)?;
        remove_pinned(&dir, &name, pinned)
    }

    fn remove_pinned(dir: &File, name: &CStr, pinned: &str) -> Result<bool, &'static str> {
        let Some(secret) = read(dir, name)? else {
            return Ok(false);
        };
        super::verify_pinned_secret(secret.as_ref(), pinned)?;
        if !remove(dir, name)? {
            return Err("private worker credential disappeared during deletion");
        }
        Ok(true)
    }

    pub(super) fn delete_lease(hash: &str) -> Result<bool, &'static str> {
        let name = entry(Area::Leases, hash)?;
        let Some(dir) = directory(Area::Leases, false)? else {
            return Ok(false);
        };
        dir.lock().map_err(|_| UNAVAILABLE)?;
        remove(&dir, &name)
    }
    #[test]
    fn create_cleans_stale_private_temps() {
        use std::process::Command;

        const CHILD: &str = "TIX_TEST_PRIVATE_TEMPS_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let state = tempfile::tempdir().unwrap();
            let result = Command::new(std::env::current_exe().unwrap())
                .env_clear()
                .env(CHILD, "1")
                .env("HOME", state.path())
                .env("XDG_STATE_HOME", state.path())
                .args([
                    "--exact",
                    "keystore::worker_store::create_cleans_stale_private_temps",
                ])
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            return;
        }

        let area = Area::Workers;
        let live = "agent-0123456789abcdef0123456789";
        let mut secret = Secret::default();
        secret.as_mut().fill(42);
        create(area, live, &secret).unwrap();
        let root = crate::lifecycle::inventory_base()
            .unwrap()
            .join("tixology/worker-credentials")
            .join(crate::lifecycle::inventory_namespace())
            .join("workers");
        let stale = root.join(format!(".tmp-{}", "ab".repeat(16)));
        let hard_link = root.join(format!(".tmp-{}", "bc".repeat(16)));
        let symlink = root.join(format!(".tmp-{}", "cd".repeat(16)));
        let directory = root.join(format!(".tmp-{}", "de".repeat(16)));
        let unrelated = root.join(format!(".tmp-{}", "EF".repeat(16)));
        fs::write(&stale, secret.as_ref()).unwrap();
        fs::write(&unrelated, b"unrelated").unwrap();
        fs::hard_link(root.join(live), &hard_link).unwrap();
        std::os::unix::fs::symlink(root.join(live), &symlink).unwrap();
        fs::create_dir(&directory).unwrap();

        create(area, "agent-ffffffffffffffffffffffffff", &secret).unwrap();
        assert!(!stale.exists(), "stale temporary file survived create");
        assert!(!hard_link.exists());
        assert_eq!(fs::read(root.join(live)).unwrap(), secret.as_ref());
        assert!(symlink.is_symlink());
        assert!(directory.is_dir());
        assert!(unrelated.is_file());
    }

    #[test]
    fn store_permissions_roundtrip_and_no_overwrite() {
        use std::os::unix::fs::PermissionsExt;

        let base = tempfile::tempdir().unwrap();
        let tixology = base.path().join("tixology");
        fs::create_dir(&tixology).unwrap();
        fs::set_permissions(&tixology, fs::Permissions::from_mode(0o755)).unwrap();
        let dir = directory_at(base.path(), c"provider", Area::Workers, true)
            .unwrap()
            .unwrap();
        let secret = Secret::new([1; 32]);
        let name = c"agent-0123456789abcdef0123456789";
        let provider = tixology.join("worker-credentials/provider");
        let workers = provider.join("workers");
        for path in [provider.parent().unwrap(), &provider, &workers] {
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o700);
        }
        create_in(&dir, name, &secret).unwrap();
        assert_eq!(
            create_in(&dir, name, &Secret::new([2; 32])),
            Err("already exists")
        );
        let path = workers.join(name.to_str().unwrap());
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        let found = read(&dir, name).unwrap().unwrap();
        assert!(found.as_ref() == secret.as_ref());
        assert_eq!(fs::read_dir(&workers).unwrap().count(), 1);
        assert_eq!(
            remove_pinned(&dir, name, "wrong"),
            Err("refusing to remove a replaced signing identity")
        );
        let pin =
            super::public_key(&zeroize::Zeroizing::new(hex::encode(secret.as_ref()))).unwrap();
        assert_eq!(remove_pinned(&dir, name, &pin), Ok(true));
        assert!(read(&dir, name).unwrap().is_none());
    }

    #[test]
    fn store_rejects_symlinks_and_group_or_world_access() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        let base = tempfile::tempdir().unwrap();
        let root = base.path().join("tixology/worker-credentials");
        let dir = directory_at(base.path(), c"provider", Area::Workers, true)
            .unwrap()
            .unwrap();
        let path = root.join("provider/workers/entry");
        symlink(base.path().join("missing"), &path).unwrap();
        assert!(matches!(read(&dir, c"entry"), Err(UNSAFE)));
        fs::remove_file(&path).unwrap();
        create_in(&dir, c"entry", &Secret::new([1; 32])).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(matches!(read(&dir, c"entry"), Err(UNSAFE)));
        fs::set_permissions(&root, fs::Permissions::from_mode(0o701)).unwrap();
        assert!(matches!(
            directory_at(base.path(), c"provider", Area::Workers, false),
            Err(UNSAFE)
        ));
        let relocated = base.path().join("relocated");
        fs::rename(&root, &relocated).unwrap();
        fs::set_permissions(&relocated, fs::Permissions::from_mode(0o700)).unwrap();
        symlink(&relocated, &root).unwrap();
        assert!(matches!(
            directory_at(base.path(), c"provider", Area::Workers, true),
            Err(UNSAFE)
        ));
    }
}

#[cfg(test)]
#[test]
fn private_routes_without_a_native_provider() {
    use std::{env, process::Command};

    const CHILD: &str = "TIX_TEST_PRIVATE_ROUTES_CHILD";
    if env::var_os(CHILD).is_none() {
        let state = tempfile::tempdir().unwrap();
        let target = state.path().join("fixture.keychain");
        for namespace in [None, Some(target.as_path())] {
            let mut cmd = Command::new(env::current_exe().unwrap());
            cmd.env_clear()
                .env(CHILD, "1")
                .env("HOME", state.path())
                .env("XDG_STATE_HOME", state.path())
                .env("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE", "1")
                .args([
                    "--exact",
                    "keystore::private_routes_without_a_native_provider",
                ]);
            if let Some(path) = namespace {
                cmd.env("TIXOLOGY_KEYCHAIN", path);
            }
            let result = cmd.output().unwrap();
            assert!(result.status.success(), "{result:?}");
        }
        return;
    }

    let agent = "agent-0123456789abcdef0123456789";
    let tree = "tree-0123456789abcdef01234567";
    let first = generate(agent).unwrap();
    let second = generate(tree).unwrap();
    assert!(generate(agent).is_err());
    assert_eq!(
        public_key(&find_ephemeral(agent).unwrap().unwrap()).unwrap(),
        first
    );
    assert!(!delete_worker_with_source(agent, &second).unwrap_err().0);
    assert_eq!(
        public_key(&find(agent, None).unwrap().unwrap()).unwrap(),
        first
    );
    delete_worker(tree, &second).unwrap();
    assert!(find_ephemeral(tree).unwrap().is_none());

    let (origin, project, claim) = ("https://fixture.invalid", "test", "fixture-claim");
    let token = "ab".repeat(32);
    save_lease(origin, project, claim, &token).unwrap();
    save_lease(origin, project, claim, &token).unwrap();
    assert!(save_lease(origin, project, claim, &"cd".repeat(32)).is_err());
    let loaded = load_lease(origin, project, claim).unwrap().unwrap();
    assert_eq!(loaded.as_str(), token);
    delete_lease(&lease_entry(origin, project, claim).unwrap()).unwrap();

    for name in [
        "default",
        "operator",
        "hid-01",
        "repo-01",
        "agent-1234",
        "agent-0123456789ABCDEF0123456789",
        "tree-0123456789ABCDEF01234567",
    ] {
        assert!(!is_ephemeral_worker_profile(name), "{name}");
    }
    #[cfg(target_os = "macos")]
    if env::var_os("TIXOLOGY_KEYCHAIN").is_none() {
        let Err((_, error)) = find("operator", None) else {
            panic!("operator credential must use the guarded native store");
        };
        assert!(
            error
                .to_string()
                .contains("noninteractive fixture requires an explicit keychain")
        );
    }
}
