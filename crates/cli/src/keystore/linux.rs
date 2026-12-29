use std::collections::HashMap;

use secret_service::{
    EncryptionType, Error,
    blocking::{Item, SecretService},
};
use zbus::{
    blocking::{Connection, Proxy},
    fdo::{RequestNameFlags, RequestNameReply},
    zvariant::OwnedObjectPath,
};
use zeroize::Zeroizing;

use super::Secret;

pub(super) const UNAVAILABLE: &str = "could not connect to Secret Service. For headless use, omit --profile and set TIXOLOGY_SECRET_KEY";
const CREATION_NAME: &str = "org.tixology.CliSigningKeyCreate";
const LOCKED: &str = "Secret Service collection locked or access denied";

#[derive(Clone, Copy)]
enum KeyPurpose {
    Account,
    MemoryOrigin,
}

impl KeyPurpose {
    fn attributes(self, name: &str) -> HashMap<&str, &str> {
        let purpose = match self {
            Self::Account => "nostr-signing",
            Self::MemoryOrigin => "memory-origin",
        };
        HashMap::from([
            ("application", "org.tixology.cli"),
            ("purpose", purpose),
            ("version", "1"),
            ("profile", name),
        ])
    }

    fn label(self, name: &str) -> String {
        match self {
            Self::Account => format!("Tixology Nostr signing key ({name})"),
            Self::MemoryOrigin => format!("Tixology memory origin key ({name})"),
        }
    }
}

fn native_error(error: Error) -> &'static str {
    match error {
        Error::Locked | Error::Prompt | Error::PromptDisconnected => LOCKED,
        _ => "Secret Service operation failed",
    }
}

fn require_unlocked(item: &Item<'_>) -> Result<(), &'static str> {
    if item.is_locked().map_err(native_error)? {
        return Err(LOCKED);
    }
    Ok(())
}

pub(super) fn load_noninteractive(name: &str) -> Result<Option<Secret>, &'static str> {
    load(name)
}

pub(super) fn delete_noninteractive(name: &str) -> Result<(), &'static str> {
    delete_key(KeyPurpose::Account, name, None, false)
}

pub(super) fn delete_pinned_noninteractive(name: &str, pinned: &str) -> Result<(), &'static str> {
    delete_key(KeyPurpose::Account, name, Some(pinned), false)
}

fn find<'a>(
    service: &'a SecretService<'a>,
    purpose: KeyPurpose,
    name: &str,
) -> Result<Option<Item<'a>>, &'static str> {
    let mut found = service
        .search_items(purpose.attributes(name))
        .map_err(native_error)?;
    match (found.unlocked.len(), found.locked.len()) {
        (0, 0) => Ok(None),
        (1, 0) => Ok(found.unlocked.pop()),
        (0, 1) => Err(LOCKED),
        _ => Err("multiple Secret Service items match this profile"),
    }
}

pub(super) fn load(name: &str) -> Result<Option<Secret>, &'static str> {
    load_key(KeyPurpose::Account, name)
}

pub(super) fn load_memory_origin(name: &str) -> Result<Option<Secret>, &'static str> {
    load_key(KeyPurpose::MemoryOrigin, name)
}

fn load_key(purpose: KeyPurpose, name: &str) -> Result<Option<Secret>, &'static str> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| UNAVAILABLE)?;
    let Some(item) = find(&service, purpose, name)? else {
        return Ok(None);
    };
    require_unlocked(&item)?;
    let data = Zeroizing::new(item.get_secret().map_err(native_error)?);
    let mut secret = Secret::default();
    if data.len() != secret.len() {
        return Err("stored signing key has the wrong length");
    }
    secret.copy_from_slice(&data);
    Ok(Some(secret))
}

fn reserve_creation(connection: &Connection) -> Result<(), &'static str> {
    // Secret Service's replace=false still allows duplicates. Claim a name on
    // the same bus as the provider through discovery, insertion and readback.
    match connection.request_name_with_flags(CREATION_NAME, RequestNameFlags::DoNotQueue.into()) {
        Ok(RequestNameReply::PrimaryOwner) => Ok(()),
        Err(zbus::Error::NameTaken) | Ok(RequestNameReply::Exists) => {
            Err("another signing key creation is running. Retry after it exits")
        }
        _ => Err("could not reserve signing key creation on the session bus"),
    }
}

pub(super) fn create(name: &str, secret: &Secret) -> Result<(), &'static str> {
    create_key(KeyPurpose::Account, name, secret)
}

pub(super) fn create_memory_origin(name: &str, secret: &Secret) -> Result<(), &'static str> {
    create_key(KeyPurpose::MemoryOrigin, name, secret)
}

fn create_key(purpose: KeyPurpose, name: &str, secret: &Secret) -> Result<(), &'static str> {
    let connection = Connection::session().map_err(|_| UNAVAILABLE)?;
    reserve_creation(&connection)?;
    let service = SecretService::connect_with_existing(EncryptionType::Dh, connection)
        .map_err(|_| UNAVAILABLE)?;
    if find(&service, purpose, name)?.is_some() {
        return Err("already exists");
    }
    let collection = service
        .get_default_collection()
        .map_err(|error| match error {
            Error::NoResult => "Secret Service has no default collection",
            error => native_error(error),
        })?;
    if collection.is_locked().map_err(native_error)? {
        return Err(LOCKED);
    }
    let created = collection
        .create_item(
            &purpose.label(name),
            purpose.attributes(name),
            secret.as_ref(),
            false,
            "application/octet-stream",
        )
        .map_err(native_error)?;
    let checked = (|| {
        let item =
            find(&service, purpose, name)?.ok_or("created signing key could not be found")?;
        if item.item_path != created.item_path {
            return Err("created signing key did not match its lookup");
        }
        let data = Zeroizing::new(item.get_secret().map_err(native_error)?);
        if data.as_slice() != secret.as_ref() {
            return Err("created signing key did not match its readback");
        }
        Ok(())
    })();
    if checked.is_err() {
        // Remove only the item returned by this create call.
        let _ = created.delete();
    }
    checked
}

pub(super) fn delete_memory_origin(name: &str) -> Result<(), &'static str> {
    delete_key(KeyPurpose::MemoryOrigin, name, None, true)
}

pub(super) fn delete_pinned(name: &str, pinned: &str) -> Result<(), &'static str> {
    delete_key(KeyPurpose::Account, name, Some(pinned), true)
}

fn delete_key(
    purpose: KeyPurpose,
    name: &str,
    pinned: Option<&str>,
    allow_prompt: bool,
) -> Result<(), &'static str> {
    let connection = Connection::session().map_err(|_| UNAVAILABLE)?;
    reserve_creation(&connection)?;
    let service = SecretService::connect_with_existing(EncryptionType::Dh, connection.clone())
        .map_err(|_| UNAVAILABLE)?;
    if let Some(item) = find(&service, purpose, name)? {
        if let Some(pinned) = pinned {
            require_unlocked(&item)?;
            let secret = Zeroizing::new(item.get_secret().map_err(native_error)?);
            super::verify_pinned_secret(&secret, pinned)?;
        }
        require_unlocked(&item)?;
        if allow_prompt {
            item.delete().map_err(native_error)?;
        } else {
            // Item::delete runs a provider prompt even for an unlocked item.
            let proxy = Proxy::new(
                &connection,
                "org.freedesktop.secrets",
                item.item_path.clone(),
                "org.freedesktop.Secret.Item",
            )
            .map_err(|error| native_error(error.into()))?;
            let prompt: OwnedObjectPath = proxy
                .call("Delete", &())
                .map_err(|error| native_error(error.into()))?;
            if prompt.as_str() != "/" {
                return Err(LOCKED);
            }
        }
    }
    if find(&service, purpose, name)?.is_some() {
        return Err("Secret Service item was not deleted");
    }
    Ok(())
}

fn session_attrs<'a>(name: &'a str, purpose: &'a str) -> HashMap<&'a str, &'a str> {
    HashMap::from([
        ("application", "org.tixology.cli"),
        ("purpose", purpose),
        ("profile", name),
    ])
}

pub(super) fn session(
    name: &str,
    purpose: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, &'static str> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| UNAVAILABLE)?;
    let mut items = service
        .search_items(session_attrs(name, purpose))
        .map_err(native_error)?;
    match (items.unlocked.len(), items.locked.len()) {
        (0, 0) => Ok(None),
        (1, 0) => items
            .unlocked
            .pop()
            .unwrap()
            .get_secret()
            .map(Zeroizing::new)
            .map(Some)
            .map_err(native_error),
        _ => Err("ambiguous or locked OIDC session"),
    }
}

pub(super) fn store_session(
    name: &str,
    purpose: &str,
    value: Option<&[u8]>,
) -> Result<(), &'static str> {
    let service = SecretService::connect(EncryptionType::Dh).map_err(|_| UNAVAILABLE)?;
    if let Some(value) = value {
        service
            .get_default_collection()
            .map_err(native_error)?
            .create_item(
                "Tixology OAuth session",
                session_attrs(name, purpose),
                value,
                true,
                "application/json",
            )
            .map_err(native_error)?;
    } else {
        let items = service
            .search_items(session_attrs(name, purpose))
            .map_err(native_error)?;
        if !items.locked.is_empty() {
            return Err(LOCKED);
        }
        for item in items.unlocked {
            item.delete().map_err(native_error)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_origin_and_account_lookups_are_disjoint() {
        let name = "same-key-selector";
        let account = KeyPurpose::Account.attributes(name);
        let memory = KeyPurpose::MemoryOrigin.attributes(name);
        assert_eq!(account["purpose"], "nostr-signing");
        assert_eq!(memory["purpose"], "memory-origin");
        assert_ne!(account, memory);
        let oidc = session_attrs(name, super::super::oidc_service());
        let chatgpt = session_attrs(name, super::super::CHATGPT_SERVICE);
        assert_ne!(oidc["purpose"], memory["purpose"]);
        assert_ne!(chatgpt["purpose"], memory["purpose"]);
        assert_ne!(oidc, chatgpt);
    }

    #[test]
    #[ignore = "requires an isolated session bus. Run under dbus-run-session"]
    fn creation_reservation_cannot_be_preempted() {
        let creator = Connection::session().unwrap();
        let contender = Connection::session().unwrap();
        reserve_creation(&creator).unwrap();
        assert!(reserve_creation(&contender).is_err());
        assert!(
            contender
                .request_name_with_flags(
                    CREATION_NAME,
                    RequestNameFlags::ReplaceExisting | RequestNameFlags::DoNotQueue,
                )
                .is_err()
        );
        assert!(creator.release_name(CREATION_NAME).unwrap());
        reserve_creation(&contender).unwrap();
    }
}
