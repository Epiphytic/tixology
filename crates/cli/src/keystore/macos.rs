use std::path::Path;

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

fn selected_keychain(path: Option<&Path>) -> Result<SecKeychain, &'static str> {
    match path {
        Some(path) if path.is_absolute() => SecKeychain::open(path).map_err(native_error),
        Some(_) => Err("TIXOLOGY_KEYCHAIN requires an absolute path"),
        None => SecKeychain::default().map_err(native_error),
    }
}

fn current_keychain() -> Result<SecKeychain, &'static str> {
    let selected = std::env::var_os("TIXOLOGY_KEYCHAIN");
    selected_keychain(selected.as_deref().map(Path::new))
}

pub(super) fn load(name: &str) -> Result<Option<Secret>, &'static str> {
    load_from(&current_keychain()?, name)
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
    create_in(&current_keychain()?, name, secret)
}

fn create_in(keychain: &SecKeychain, name: &str, secret: &Secret) -> Result<(), &'static str> {
    // Keychain enforces uniqueness for the service/account pair in this keychain.
    keychain
        .add_generic_password(SERVICE, name, secret.as_ref())
        .map_err(native_error)
}

pub(super) fn load_at(path: &Path, name: &str) -> Result<Option<Secret>, &'static str> {
    load_from(&SecKeychain::open(path).map_err(native_error)?, name)
}

pub(super) fn create_at(path: &Path, name: &str, secret: &Secret) -> Result<(), &'static str> {
    create_in(
        &SecKeychain::open(path).map_err(native_error)?,
        name,
        secret,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use security_framework::os::macos::keychain::CreateOptions;
    use std::{fs, process::Command};

    #[test]
    #[ignore = "requires a macOS session that can create disposable keychain files"]
    fn dedicated_keychains_keep_same_named_profiles_isolated() {
        struct DisposableKeychains {
            directory: std::path::PathBuf,
            paths: [std::path::PathBuf; 2],
        }

        impl Drop for DisposableKeychains {
            fn drop(&mut self) {
                for path in &self.paths {
                    if path.exists() {
                        let _ = Command::new("/usr/bin/security")
                            .arg("delete-keychain")
                            .arg(path)
                            .output();
                    }
                }
                let _ = fs::remove_dir_all(&self.directory);
            }
        }

        let default_before = Command::new("/usr/bin/security")
            .arg("default-keychain")
            .output()
            .unwrap();
        let search_before = Command::new("/usr/bin/security")
            .arg("list-keychains")
            .output()
            .unwrap();
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let directory =
            std::env::temp_dir().join(format!("tixology-keychains-{}", hex::encode(nonce)));
        fs::create_dir(&directory).unwrap();
        let temporary = DisposableKeychains {
            paths: [
                directory.join("first.keychain-db"),
                directory.join("second.keychain-db"),
            ],
            directory,
        };
        let (first, second) = (&temporary.paths[0], &temporary.paths[1]);
        for path in &temporary.paths {
            CreateOptions::new()
                .password("disposable-test-password")
                .create(path)
                .unwrap();
        }
        let mut secret = Secret::default();
        secret[31] = 1;
        assert!(load_at(first, "dev-cold").unwrap().is_none());
        create_at(first, "dev-cold", &secret).unwrap();
        assert!(load_at(second, "dev-cold").unwrap().is_none());
        assert_eq!(
            load_at(first, "dev-cold").unwrap().unwrap().as_ref(),
            secret.as_ref()
        );
        assert_eq!(create_at(first, "dev-cold", &secret), Err("already exists"));
        secret[31] = 2;
        create_at(second, "dev-cold", &secret).unwrap();
        assert_eq!(
            load_at(second, "dev-cold").unwrap().unwrap().as_ref(),
            secret.as_ref()
        );
        drop(temporary);
        let default_after = Command::new("/usr/bin/security")
            .arg("default-keychain")
            .output()
            .unwrap();
        let search_after = Command::new("/usr/bin/security")
            .arg("list-keychains")
            .output()
            .unwrap();
        assert!(default_before.stdout == default_after.stdout);
        assert!(search_before.stdout == search_after.stdout);
    }
}

#[cfg(test)]
mod binding_tests {
    use super::*;
    #[test]
    fn signer_keychain_override_requires_an_absolute_path() {
        assert!(selected_keychain(Some(Path::new("untrusted.keychain"))).is_err());
    }
}

pub(super) fn delete(name: &str) -> Result<(), &'static str> {
    let keychain = current_keychain()?;
    match keychain.find_generic_password(SERVICE, name) {
        Ok((_, item)) => item.delete(),
        Err(err) if err.code() == -25300 => return Ok(()),
        Err(err) => return Err(native_error(err)),
    }
    match keychain.find_generic_password(SERVICE, name) {
        Err(err) if err.code() == -25300 => Ok(()),
        _ => Err("macOS Keychain item was not deleted"),
    }
}

const SESSION_SERVICE: &str = "org.tixology.cli.oidc.v1";

pub(super) fn session(name: &str) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, &'static str> {
    match current_keychain()?.find_generic_password(SESSION_SERVICE, name) {
        Ok((data, _)) => Ok(Some(zeroize::Zeroizing::new(data.to_vec()))),
        Err(err) if err.code() == -25300 => Ok(None),
        Err(err) => Err(native_error(err)),
    }
}
pub(super) fn store_session(name: &str, value: Option<&[u8]>) -> Result<(), &'static str> {
    let kc = current_keychain()?;
    match value {
        Some(value) => kc
            .set_generic_password(SESSION_SERVICE, name, value)
            .map_err(native_error),
        None => match kc.find_generic_password(SESSION_SERVICE, name) {
            Ok((_, item)) => {
                item.delete();
                match kc.find_generic_password(SESSION_SERVICE, name) {
                    Err(e) if e.code() == -25300 => Ok(()),
                    _ => Err("macOS Keychain session was not deleted"),
                }
            }
            Err(err) if err.code() == -25300 => Ok(()),
            Err(err) => Err(native_error(err)),
        },
    }
}
