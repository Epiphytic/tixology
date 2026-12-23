use std::{collections::BTreeMap, io::Read};

use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod ci_log;
pub mod objects;

#[cfg(feature = "worker")]
pub mod r2;

pub const MAX_PAYLOAD: usize = 1024 * 1024;
const FORMAT: u8 = 1;
const NONCE_BYTES: usize = 24;
const HEADER: usize = 1 + NONCE_BYTES;
const OVERHEAD: usize = HEADER + 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveError {
    Invalid,
    Entropy,
    Integrity,
    Missing,
    MissingKey,
    Storage,
}

/// Persist this record in the trusted manifest. Encoding and decoding each
/// revalidate deserialized values before using them for object access.
#[derive(Clone, Serialize, Deserialize)]
pub struct ArchiveRecord {
    project: String,
    id: String,
    revision: u64,
    digest: [u8; 32],
    #[serde(skip)]
    ci_log: bool,
}

impl ArchiveRecord {
    pub fn new(project: &str, id: &str, revision: u64, bytes: &[u8]) -> Result<Self, ArchiveError> {
        let record = Self {
            project: project.into(),
            id: id.into(),
            revision,
            digest: Sha256::digest(bytes).into(),
            ci_log: false,
        };
        record.check_payload(bytes)?;
        record.binding(1)?;
        Ok(record)
    }

    /// Bind readback to a digest from an authorized ticket pointer or trusted recovery manifest.
    pub fn from_digest(
        project: &str,
        id: &str,
        revision: u64,
        digest: [u8; 32],
    ) -> Result<Self, ArchiveError> {
        let record = Self {
            project: project.into(),
            id: id.into(),
            revision,
            digest,
            ci_log: false,
        };
        record.binding(1)?;
        Ok(record)
    }

    fn check_payload(&self, bytes: &[u8]) -> Result<(), ArchiveError> {
        if bytes.len() > MAX_PAYLOAD || self.digest != <[u8; 32]>::from(Sha256::digest(bytes)) {
            return Err(ArchiveError::Integrity);
        }
        Ok(())
    }

    fn binding(&self, key_version: u32) -> Result<Vec<u8>, ArchiveError> {
        let mut data = if self.ci_log {
            b"tixology/ci-log/object".to_vec()
        } else {
            b"tixology/ticket-archive/object".to_vec()
        };
        data.push(FORMAT);
        for field in [&self.project, &self.id] {
            if field.is_empty() || field.len() > 4096 {
                return Err(ArchiveError::Invalid);
            }
            data.extend_from_slice(&(field.len() as u32).to_be_bytes());
            data.extend_from_slice(field.as_bytes());
        }
        data.extend_from_slice(&self.revision.to_be_bytes());
        data.extend_from_slice(&self.digest);
        data.extend_from_slice(&key_version.to_be_bytes());
        Ok(data)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectReference {
    pub key: String,
    pub key_version: u32,
}

pub struct ArchiveKeys {
    version: u32,
    cipher: XChaCha20Poly1305,
    naming: Hmac<Sha256>,
}

impl ArchiveKeys {
    pub fn new(version: u32, encryption: [u8; 32], naming: [u8; 32]) -> Result<Self, ArchiveError> {
        if version == 0 || encryption == naming {
            return Err(ArchiveError::Invalid);
        }
        Ok(Self {
            version,
            cipher: XChaCha20Poly1305::new((&encryption).into()),
            naming: <Hmac<Sha256> as Mac>::new_from_slice(&naming)
                .map_err(|_| ArchiveError::Invalid)?,
        })
    }

    /// Read raw 32-byte secrets from independent providers.
    /// Errors omit source details so they can be reported safely.
    pub fn from_readers(
        version: u32,
        encryption: impl Read,
        naming: impl Read,
    ) -> Result<Self, ArchiveError> {
        fn read_key(mut reader: impl Read) -> Result<[u8; 32], ArchiveError> {
            let mut key = [0; 32];
            reader
                .read_exact(&mut key)
                .map_err(|_| ArchiveError::Invalid)?;
            let mut extra = [0; 1];
            if reader.read(&mut extra).map_err(|_| ArchiveError::Invalid)? != 0 {
                return Err(ArchiveError::Invalid);
            }
            Ok(key)
        }
        Self::new(version, read_key(encryption)?, read_key(naming)?)
    }

    fn object_reference(&self, binding: &[u8]) -> ObjectReference {
        let mut mac = self.naming.clone();
        mac.update(binding);
        ObjectReference {
            key: format!("v1/{}", hex::encode(mac.finalize().into_bytes())),
            key_version: self.version,
        }
    }

    pub fn seal(
        &self,
        record: &ArchiveRecord,
        bytes: &[u8],
    ) -> Result<(ObjectReference, Vec<u8>), ArchiveError> {
        record.check_payload(bytes)?;
        let binding = record.binding(self.version)?;
        let mut nonce = [0; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|_| ArchiveError::Entropy)?;
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: bytes,
                    aad: &binding,
                },
            )
            .map_err(|_| ArchiveError::Integrity)?;
        let mut envelope = Vec::with_capacity(HEADER + ciphertext.len());
        envelope.push(FORMAT);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        Ok((self.object_reference(&binding), envelope))
    }

    pub fn open(
        &self,
        record: &ArchiveRecord,
        reference: &ObjectReference,
        envelope: &[u8],
    ) -> Result<Vec<u8>, ArchiveError> {
        let binding = record.binding(self.version)?;
        if self.object_reference(&binding) != *reference
            || !(OVERHEAD..=MAX_PAYLOAD + OVERHEAD).contains(&envelope.len())
            || envelope[0] != FORMAT
        {
            return Err(ArchiveError::Integrity);
        }
        let decoded = self
            .cipher
            .decrypt(
                XNonce::from_slice(&envelope[1..HEADER]),
                Payload {
                    msg: &envelope[HEADER..],
                    aad: &binding,
                },
            )
            .map_err(|_| ArchiveError::Integrity)?;
        record.check_payload(&decoded)?;
        Ok(decoded)
    }
}

/// The caller chooses the authorized active version. Every other key can
/// only open records tied to its exact version in the trusted manifest.
pub struct ArchiveKeyRing {
    active: Option<u32>,
    versions: BTreeMap<u32, ArchiveKeys>,
}

impl ArchiveKeyRing {
    pub fn new(
        active: Option<u32>,
        keys: impl IntoIterator<Item = ArchiveKeys>,
    ) -> Result<Self, ArchiveError> {
        let mut versions = BTreeMap::new();
        for key in keys {
            if versions.insert(key.version, key).is_some() {
                return Err(ArchiveError::Invalid);
            }
        }
        if active.is_some_and(|version| !versions.contains_key(&version)) {
            return Err(ArchiveError::MissingKey);
        }
        Ok(Self { active, versions })
    }

    fn active_key(&self) -> Result<&ArchiveKeys, ArchiveError> {
        self.active
            .and_then(|version| self.versions.get(&version))
            .ok_or(ArchiveError::MissingKey)
    }

    fn read_key(&self, reference: &ObjectReference) -> Result<&ArchiveKeys, ArchiveError> {
        self.versions
            .get(&reference.key_version)
            .ok_or(ArchiveError::MissingKey)
    }

    /// Verify an exact durable pointer under its original key version without reading payload bytes.
    pub fn verify_reference(
        &self,
        record: &ArchiveRecord,
        reference: &ObjectReference,
    ) -> Result<(), ArchiveError> {
        let key = self.read_key(reference)?;
        if key.object_reference(&record.binding(key.version)?) != *reference {
            return Err(ArchiveError::Integrity);
        }
        Ok(())
    }

    /// Determine the active storage reference before an authorized write.
    pub fn reference(&self, record: &ArchiveRecord) -> Result<ObjectReference, ArchiveError> {
        let key = self.active_key()?;
        Ok(key.object_reference(&record.binding(key.version)?))
    }

    pub fn seal(
        &self,
        record: &ArchiveRecord,
        bytes: &[u8],
    ) -> Result<(ObjectReference, Vec<u8>), ArchiveError> {
        self.active_key()?.seal(record, bytes)
    }

    /// Recover from a bounded encrypted backup stream and trusted manifest.
    /// No bytes are returned before authenticating the complete envelope.
    pub fn recover(
        &self,
        record: &ArchiveRecord,
        reference: &ObjectReference,
        envelope: impl Read,
    ) -> Result<Vec<u8>, ArchiveError> {
        let keys = self.read_key(reference)?;
        let mut bytes = Vec::new();
        envelope
            .take((MAX_PAYLOAD + OVERHEAD + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| ArchiveError::Storage)?;
        keys.open(record, reference, &bytes)
    }

    pub fn open(
        &self,
        record: &ArchiveRecord,
        reference: &ObjectReference,
        envelope: &[u8],
    ) -> Result<Vec<u8>, ArchiveError> {
        self.read_key(reference)?.open(record, reference, envelope)
    }
}
