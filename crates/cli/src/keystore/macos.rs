use security_framework::{base::Error, os::macos::keychain::SecKeychain};

use super::Secret;

const SERVICE: &str = "org.tixology.cli.nostr.v1";

fn native_error(error: Error) -> &'static str {
    match error.code() {
        -25299 => "already exists",
        -25294 | -25291 => "macOS Keychain unavailable",
        -25293 | -25308 | -128 => "macOS Keychain locked or access denied",
        _ => "macOS Keychain operation failed",
    }
}

pub(super) fn load(name: &str) -> Result<Option<Secret>, &'static str> {
    load_from(&SecKeychain::default().map_err(native_error)?, name)
}

fn load_from(keychain: &SecKeychain, name: &str) -> Result<Option<Secret>, &'static str> {
    let (data, _) = match keychain.find_generic_password(SERVICE, name) {
        Ok(found) => found,
        Err(error) if error.code() == -25300 => return Ok(None),
        Err(error) => return Err(native_error(error)),
    };
    let mut secret = Secret::default();
    if data.len() != secret.len() {
        return Err("stored signing key has the wrong length");
    }
    secret.copy_from_slice(&data);
    Ok(Some(secret))
}

pub(super) fn create(name: &str, secret: &Secret) -> Result<(), &'static str> {
    create_in(&SecKeychain::default().map_err(native_error)?, name, secret)
}

fn create_in(keychain: &SecKeychain, name: &str, secret: &Secret) -> Result<(), &'static str> {
    // Keychain enforces uniqueness for the service/account pair in this keychain.
    keychain
        .add_generic_password(SERVICE, name, secret.as_ref())
        .map_err(native_error)
}
