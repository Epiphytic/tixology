use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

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
}

impl ArchiveRecord {
    pub fn new(project: &str, id: &str, revision: u64, bytes: &[u8]) -> Result<Self, ArchiveError> {
        let record = Self {
            project: project.into(),
            id: id.into(),
            revision,
            digest: Sha256::digest(bytes).into(),
        };
        record.check_payload(bytes)?;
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
        let mut data = b"tixology/ticket-archive/object".to_vec();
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
