use security_framework::{base::Error, os::macos::keychain::SecKeychain};

use super::Secret;

const SERVICE: &str = "org.tixology.cli.nostr.v1";

fn native_error(error: Error) -> &'static str {
    match error.code() {
        -25299 => "already exists",
        -25300 => "key not found. Create it with key generate or key import",
        -25294 | -25291 => "macOS Keychain unavailable",
        -25293 | -25308 | -128 => "macOS Keychain locked or access denied",
        _ => "macOS Keychain operation failed",
    }
}

pub(super) fn load(name: &str) -> Result<Secret, &'static str> {
    load_from(&SecKeychain::default().map_err(native_error)?, name)
}

fn load_from(keychain: &SecKeychain, name: &str) -> Result<Secret, &'static str> {
    let (data, _) = keychain
        .find_generic_password(SERVICE, name)
        .map_err(native_error)?;
    let mut secret = Secret::default();
    if data.len() != secret.len() {
        return Err("stored signing key has the wrong length");
    }
    secret.copy_from_slice(&data);
    Ok(secret)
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
