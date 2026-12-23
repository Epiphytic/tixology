use std::{io::Read, path::Path};

use tixology_identity::public_key;
use zeroize::Zeroizing;

use crate::{CliError, failure, input_error};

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
    let Some(secret) = stored else {
        return Ok(None);
    };
    // Fail before entering a request path on corrupt provider data.
    k256::SecretKey::from_slice(secret.as_ref())
        .map_err(|_| input_error("stored signing key is invalid"))?;
    Ok(Some(Zeroizing::new(hex::encode(secret.as_ref()))))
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
    if let Err(error) = native::create(&entry, &secret) {
        let existing = native::load(&entry).map_err(failure)?;
        if existing.as_deref() != Some(&*secret) {
            return Err(failure(error));
        }
    }
    Ok(())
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
    require_native()?;
    validate_lease_entry(entry)?;
    #[cfg(test)]
    if let Some(path) = fixture_lease_path(entry) {
        return match std::fs::read(path) {
            Ok(secret) => Ok(Some(Zeroizing::new(hex::encode(Zeroizing::new(secret))))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(failure(error)),
        };
    }
    Ok(native::load(entry)
        .map_err(failure)?
        .map(|s| Zeroizing::new(hex::encode(s.as_ref()))))
}

pub(crate) fn delete_lease(entry: &str) -> Result<(), CliError> {
    require_native()?;
    validate_lease_entry(entry)?;
    #[cfg(test)]
    if let Some(path) = fixture_lease_path(entry) {
        return match std::fs::remove_file(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result.map_err(failure),
        };
    }
    native::delete(entry).map_err(failure)
}

fn validate_lease_entry(entry: &str) -> Result<(), CliError> {
    if !entry
        .strip_prefix("lease:")
        .is_some_and(|s| s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(input_error("invalid managed lease reference"));
    }
    Ok(())
}

#[cfg(test)]
fn fixture_lease_path(entry: &str) -> Option<std::path::PathBuf> {
    std::env::var_os("TIX_TEST_LEASE_STORE").map(|path| Path::new(&path).join(entry))
}

pub(crate) fn delete_worker(profile: &str, pinned: &str) -> Result<(), CliError> {
    if !crate::lifecycle::is_worktree_profile(profile)
        && !profile
            .strip_prefix("agent-")
            .is_some_and(|s| s.len() == 26 && s.bytes().all(|c| c.is_ascii_hexdigit()))
    {
        return Err(input_error("invalid managed worker reference"));
    }
    delete_pinned(profile, pinned)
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
