use std::{
    env,
    path::Path,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use security_framework::{
    base::Error,
    os::macos::{
        keychain::{KeychainUserInteractionLock, SecKeychain},
        keychain_item::SecKeychainItem,
    },
};

use super::Secret;

const SERVICE: &str = "org.tixology.cli.nostr.v1";
const MEMORY_ORIGIN_SERVICE: &str = "org.tixology.cli.memory-origin.v1";

fn native_error(error: Error) -> &'static str {
    match error.code() {
        -25299 => "already exists",
        -25294 | -25291 => "macOS Keychain unavailable",
        -25293 | -25308 | -128 => "macOS Keychain locked or access denied",
        _ => "macOS Keychain operation failed",
    }
}

fn qa_noninteractive() -> bool {
    env::var_os("TIXOLOGY_QA_KEYCHAIN_NONINTERACTIVE").is_some()
}

static ALLOW_INTERACTION: AtomicBool = AtomicBool::new(false);

pub(crate) fn configure_interaction(allowed: bool) {
    ALLOW_INTERACTION.store(allowed, Ordering::Relaxed);
}

fn enforce_interaction_policy() -> Result<(), &'static str> {
    if !qa_noninteractive() && ALLOW_INTERACTION.load(Ordering::Relaxed) {
        return Ok(());
    }
    // Security.framework's switch is process-local. Keep it set until process exit.
    static INTERACTION_LOCK: OnceLock<Result<KeychainUserInteractionLock, Error>> = OnceLock::new();
    INTERACTION_LOCK
        .get_or_init(SecKeychain::disable_user_interaction)
        .as_ref()
        .map(|_| ())
        .map_err(|_| "could not disable macOS Keychain interaction")
}

fn selected_keychain(path: Option<&Path>) -> Result<SecKeychain, &'static str> {
    if crate::session::active() {
        return Err("native Keychain access is disabled in a signing session");
    }
    select_without_interaction_guard(path)
}

// The caller has checked whether this storage service is available to a
// managed process. Only the separate memory-origin service can bypass it.
fn select_without_interaction_guard(path: Option<&Path>) -> Result<SecKeychain, &'static str> {
    enforce_interaction_policy()?;
    open_keychain(path)
}

fn open_keychain(path: Option<&Path>) -> Result<SecKeychain, &'static str> {
    match path {
        Some(path) if path.is_absolute() => SecKeychain::open(path).map_err(native_error),
        Some(_) => Err("TIXOLOGY_KEYCHAIN requires an absolute path"),
        None if qa_noninteractive() => Err("noninteractive fixture requires an explicit keychain"),
        None => SecKeychain::default().map_err(native_error),
    }
}

fn current_keychain() -> Result<SecKeychain, &'static str> {
    let selected = std::env::var_os("TIXOLOGY_KEYCHAIN");
    selected_keychain(selected.as_deref().map(Path::new))
}

pub(super) fn load(name: &str) -> Result<Option<Secret>, &'static str> {
    load_from(&current_keychain()?, SERVICE, name)
}

fn noninteractive<T>(
    action: impl FnOnce(&SecKeychain) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    let selected = env::var_os("TIXOLOGY_KEYCHAIN");
    if selected.is_none() && qa_noninteractive() {
        return Err("noninteractive fixture requires an explicit keychain");
    }
    // The framework switch is process-wide. Avoid nested guards, whose
    // destructors would enable interaction while an outer guard is active.
    static SERIAL: Mutex<()> = Mutex::new(());
    let _serial = SERIAL
        .lock()
        .map_err(|_| "could not disable macOS Keychain interaction")?;
    let guard_error = |_| "could not disable macOS Keychain interaction";
    let _interaction = SecKeychain::user_interaction_allowed()
        .map_err(guard_error)?
        .then(SecKeychain::disable_user_interaction)
        .transpose()
        .map_err(guard_error)?;
    action(&open_keychain(selected.as_deref().map(Path::new))?)
}

pub(super) fn load_noninteractive(name: &str) -> Result<Option<Secret>, &'static str> {
    noninteractive(|keychain| load_from(keychain, SERVICE, name))
}

pub(super) fn delete_noninteractive(name: &str) -> Result<(), &'static str> {
    noninteractive(|keychain| delete_from(keychain, name, None))
}

pub(super) fn delete_pinned_noninteractive(name: &str, pinned: &str) -> Result<(), &'static str> {
    noninteractive(|keychain| delete_from(keychain, name, Some(pinned)))
}

fn load_from(
    keychain: &SecKeychain,
    service: &str,
    name: &str,
) -> Result<Option<Secret>, &'static str> {
    let (data, _) = match keychain.find_generic_password(service, name) {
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
    load_from(&selected_keychain(Some(path))?, SERVICE, name)
}

pub(super) fn create_at(path: &Path, name: &str, secret: &Secret) -> Result<(), &'static str> {
    create_in(&selected_keychain(Some(path))?, name, secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use security_framework::os::macos::keychain::CreateOptions;
    use std::{fs, os::unix::fs::DirBuilderExt, process::Command};

    #[test]
    #[ignore = "requires an isolated macOS VM with TIX_QA_MACOS_VM=1"]
    fn dedicated_keychains_keep_same_named_profiles_isolated() {
        struct DisposableKeychains {
            directory: std::path::PathBuf,
            paths: [std::path::PathBuf; 2],
        }

        impl Drop for DisposableKeychains {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.directory);
            }
        }

        let guidance = concat!(
            "Native Keychain QA requires an isolated macOS VM with TIX_QA_MACOS_VM=1. ",
            "For Linux coverage, use the disposable Linux keyring via qa/secret-service.sh."
        );
        assert!(
            std::env::var("TIX_QA_MACOS_VM").as_deref() == Ok("1"),
            "{guidance}"
        );
        let guest = Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.hv_vmm_present"])
            .output()
            .is_ok_and(|output| output.status.success() && output.stdout.trim_ascii() == b"1");
        assert!(guest, "{guidance}");

        let _noninteractive = SecKeychain::disable_user_interaction().unwrap();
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
        let parent = std::env::temp_dir().canonicalize().unwrap();
        assert!(!parent.to_string_lossy().contains("/login.keychain"));
        let directory = parent.join(format!("tixology-keychains-{}", hex::encode(nonce)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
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

pub(super) fn delete_pinned(name: &str, pinned: &str) -> Result<(), &'static str> {
    delete_item(name, Some(pinned))
}

pub(super) struct InspectedItem {
    keychain: SecKeychain,
    item: Option<SecKeychainItem>,
}

pub(super) fn inspect_pinned(name: &str, pinned: &str) -> Result<InspectedItem, &'static str> {
    let keychain = current_keychain()?;
    let item = match keychain.find_generic_password(SERVICE, name) {
        Ok((secret, item)) => {
            super::verify_pinned_secret(&secret, pinned)?;
            Some(item)
        }
        Err(error) if error.code() == -25300 => None,
        Err(error) => return Err(native_error(error)),
    };
    Ok(InspectedItem { keychain, item })
}

impl InspectedItem {
    pub(super) fn remove(self, name: &str, pinned: &str) -> Result<(), &'static str> {
        let _interaction = SecKeychain::disable_user_interaction().map_err(native_error)?;
        match self.keychain.find_generic_password(SERVICE, name) {
            Ok((secret, current)) => {
                super::verify_pinned_secret(&secret, pinned)?;
                let item = self
                    .item
                    .filter(|item| item == &current)
                    .ok_or("refusing to remove a replaced signing identity")?;
                item.delete();
                verify_removed(&self.keychain, name)
            }
            Err(error) if error.code() == -25300 => Ok(()),
            Err(error) => Err(native_error(error)),
        }
    }
}

fn delete_item(name: &str, pinned: Option<&str>) -> Result<(), &'static str> {
    delete_from(&current_keychain()?, name, pinned)
}

fn delete_from(
    keychain: &SecKeychain,
    name: &str,
    pinned: Option<&str>,
) -> Result<(), &'static str> {
    match keychain.find_generic_password(SERVICE, name) {
        Ok((secret, item)) => {
            if let Some(pinned) = pinned {
                super::verify_pinned_secret(&secret, pinned)?;
            }
            item.delete();
        }
        Err(err) if err.code() == -25300 => return Ok(()),
        Err(err) => return Err(native_error(err)),
    }
    verify_removed(keychain, name)
}

fn verify_removed(keychain: &SecKeychain, name: &str) -> Result<(), &'static str> {
    match keychain.find_generic_password(SERVICE, name) {
        Err(err) if err.code() == -25300 => Ok(()),
        Err(err) if matches!(err.code(), -25293 | -25308 | -128) => Err(native_error(err)),
        _ => Err("macOS Keychain item was not deleted"),
    }
}

fn memory_keychain() -> Result<SecKeychain, &'static str> {
    let name = env::var_os("TIXOLOGY_KEYCHAIN");
    select_without_interaction_guard(name.as_deref().map(Path::new))
}

pub(super) fn create_memory_origin(name: &str, secret: &Secret) -> Result<(), &'static str> {
    memory_keychain()?
        .add_generic_password(MEMORY_ORIGIN_SERVICE, name, secret.as_ref())
        .map_err(native_error)
}

pub(super) fn load_memory_origin(name: &str) -> Result<Option<Secret>, &'static str> {
    load_from(&memory_keychain()?, MEMORY_ORIGIN_SERVICE, name)
}

pub(super) fn delete_memory_origin(name: &str) -> Result<(), &'static str> {
    let keychain = memory_keychain()?;
    match keychain.find_generic_password(MEMORY_ORIGIN_SERVICE, name) {
        Ok((_, item)) => item.delete(),
        Err(err) if err.code() == -25300 => return Ok(()),
        Err(err) => return Err(native_error(err)),
    }
    match keychain.find_generic_password(MEMORY_ORIGIN_SERVICE, name) {
        Err(err) if err.code() == -25300 => Ok(()),
        _ => Err("macOS memory session key was not deleted"),
    }
}

pub(super) fn session(
    name: &str,
    service: &str,
) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, &'static str> {
    match current_keychain()?.find_generic_password(service, name) {
        Ok((data, _)) => Ok(Some(zeroize::Zeroizing::new(data.to_vec()))),
        Err(err) if err.code() == -25300 => Ok(None),
        Err(err) => Err(native_error(err)),
    }
}
pub(super) fn store_session(
    name: &str,
    service: &str,
    value: Option<&[u8]>,
) -> Result<(), &'static str> {
    let kc = current_keychain()?;
    match value {
        Some(value) => kc
            .set_generic_password(service, name, value)
            .map_err(native_error),
        None => match kc.find_generic_password(service, name) {
            Ok((_, item)) => {
                item.delete();
                match kc.find_generic_password(service, name) {
                    Err(e) if e.code() == -25300 => Ok(()),
                    _ => Err("macOS Keychain session was not deleted"),
                }
            }
            Err(err) if err.code() == -25300 => Ok(()),
            Err(err) => Err(native_error(err)),
        },
    }
}
