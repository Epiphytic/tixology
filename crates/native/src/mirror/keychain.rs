#[cfg(target_os = "macos")]
pub(super) fn load(alias: &str) -> Option<String> {
    use std::sync::OnceLock;

    use security_framework::{
        base::Error,
        os::macos::keychain::{KeychainUserInteractionLock, SecKeychain},
    };

    const SERVICE: &str = "org.tixology.rdf-mirror.github.v1";
    static NO_PROMPT: OnceLock<Result<KeychainUserInteractionLock, Error>> = OnceLock::new();
    NO_PROMPT
        .get_or_init(SecKeychain::disable_user_interaction)
        .as_ref()
        .ok()?;
    let keychain = SecKeychain::default().ok()?;
    let (password, _) = keychain.find_generic_password(SERVICE, alias).ok()?;
    std::str::from_utf8(&password).ok().map(str::to_owned)
}

#[cfg(target_os = "linux")]
pub(super) fn load(alias: &str) -> Option<String> {
    use std::collections::HashMap;

    use secret_service::{EncryptionType, blocking::SecretService};

    let service = SecretService::connect(EncryptionType::Dh).ok()?;
    let result = service
        .search_items(HashMap::from([
            ("application", "org.tixology.rdf-mirror"),
            ("purpose", "github-delivery"),
            ("version", "1"),
            ("alias", alias),
        ]))
        .ok()?;
    match (result.unlocked.as_slice(), result.locked.as_slice()) {
        ([item], []) => String::from_utf8(item.get_secret().ok()?).ok(),
        _ => None,
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(super) fn load(_alias: &str) -> Option<String> {
    None
}
