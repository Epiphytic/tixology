//! Offline verification for immutable registry manifests, separate from quality decisions.
use k256::schnorr::VerifyingKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use url::Url;

use super::{STATEMENT_TYPE, Subject, SubjectDigest, decode, event_hex, open_payload};

pub mod checkpoint;

pub const PREDICATE_TYPE: &str = "https://tixology.dev/attestations/registry-manifest/v1";
pub const MAX_FILES: usize = 16;
pub const MAX_TOTAL_BYTES: u64 = 32 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Workflow,
    Policy,
    ProviderAdapter,
    Skill,
    HostIntegration,
    QualificationFixture,
    Benchmark,
    OntologyModule,
    OptimizationFinding,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub origin: String,
    pub publisher: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub manifest_digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct File {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub origin: String,
    pub publisher: String,
    pub namespace: String,
    pub name: String,
    pub version: String,
    pub kind: Kind,
    pub license: String,
    pub payloads: Vec<File>,
    pub dependencies: Vec<Dependency>,
    pub evidence: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Statement<T> {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: [Subject; 1],
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Envelope,
    Signature,
    Manifest,
    Scope,
    Payload,
    Signing,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Envelope => "invalid registry manifest DSSE envelope",
            Self::Signature => "invalid registry manifest signature",
            Self::Manifest => "invalid registry manifest or root commitment",
            Self::Scope => "registry manifest is outside the pinned origin or publisher",
            Self::Payload => "registry payload differs from its manifest commitment",
            Self::Signing => "registry manifest signing failed",
        })
    }
}

impl std::error::Error for Error {}

pub fn origin(value: &str) -> bool {
    value.len() <= 192
        && Url::parse(value)
            .is_ok_and(|url| url.scheme() == "https" && url.origin().ascii_serialization() == value)
}

fn token(value: &str, dot: bool) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !matches!(value, "." | "..")
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || matches!(byte, b'-' | b'_')
                || (dot && byte == b'.')
        })
}

pub fn namespace(value: &str) -> bool {
    value.len() <= 128 && value.split('/').all(|segment| token(segment, false))
}

pub fn object_name(value: &str) -> bool {
    token(value, false)
}
pub fn version(value: &str) -> bool {
    token(value, true)
}
pub fn digest(value: &str) -> bool {
    event_hex::<32>(value).is_ok()
}
pub fn publisher(value: &str) -> bool {
    key(value).is_ok()
}

fn key(value: &str) -> Result<VerifyingKey, Error> {
    let bytes = event_hex::<32>(value).map_err(|_| Error::Signature)?;
    VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Signature)
}

pub fn path(value: &str) -> bool {
    !value.is_empty() && value.len() <= 192 && value.split('/').all(|segment| token(segment, true))
}

pub fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

impl Manifest {
    pub fn validate(&self) -> Result<(), Error> {
        let permitted_license = !self.license.is_empty()
            && self.license.len() <= 128
            && self.license.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'-' | b'.' | b'+' | b' ' | b'(' | b')')
            });
        if self.schema != 1
            || !origin(&self.origin)
            || !publisher(&self.publisher)
            || !namespace(&self.namespace)
            || !object_name(&self.name)
            || !version(&self.version)
            || !permitted_license
            || !(1..=MAX_FILES).contains(&self.payloads.len())
            || self.dependencies.len() > MAX_FILES
            || self.evidence.len() > MAX_FILES
            || !self.payloads.iter().all(|file| {
                path(&file.path) && digest(&file.sha256) && file.size <= MAX_TOTAL_BYTES
            })
            || self.payloads.iter().map(|file| file.size).sum::<u64>() > MAX_TOTAL_BYTES
            || !self
                .payloads
                .windows(2)
                .all(|pair| pair[0].path < pair[1].path)
            || !self.evidence.iter().all(|value| digest(value))
            || !self.evidence.windows(2).all(|pair| pair[0] < pair[1])
            || !self.dependencies.iter().all(|item| {
                origin(&item.origin)
                    && publisher(&item.publisher)
                    && namespace(&item.namespace)
                    && object_name(&item.name)
                    && version(&item.version)
                    && digest(&item.manifest_digest)
            })
            || !self.dependencies.windows(2).all(|pair| {
                let [first, second] = pair else {
                    unreachable!()
                };
                (
                    &first.origin,
                    &first.publisher,
                    &first.namespace,
                    &first.name,
                    &first.version,
                ) < (
                    &second.origin,
                    &second.publisher,
                    &second.namespace,
                    &second.name,
                    &second.version,
                )
            })
        {
            return Err(Error::Manifest);
        }
        Ok(())
    }

    fn subject(&self) -> Result<Subject, Error> {
        let mut canonical = serde_json::to_value(self).map_err(|_| Error::Manifest)?;
        canonical.sort_all_objects();
        Ok(Subject {
            name: format!(
                "{}/{}/{}@{}",
                self.origin, self.namespace, self.name, self.version
            ),
            digest: SubjectDigest {
                sha256: sha256(&serde_json::to_vec(&canonical).map_err(|_| Error::Manifest)?),
            },
        })
    }
}

impl File {
    /// Check exact decoded bytes and return their canonical base64 representation.
    pub fn verify(&self, encoded: &str) -> Result<String, Error> {
        if encoded.len() > (MAX_TOTAL_BYTES as usize).div_ceil(3) * 4 {
            return Err(Error::Payload);
        }
        let bytes = decode(encoded).map_err(|_| Error::Payload)?;
        if bytes.len() as u64 != self.size || sha256(&bytes) != self.sha256 {
            return Err(Error::Payload);
        }
        use base64::{Engine, engine::general_purpose::STANDARD};
        Ok(STANDARD.encode(bytes))
    }
}

pub struct VerifiedManifest {
    pub manifest: Manifest,
    pub manifest_digest: String,
}

/// The expected publisher and origin are pins from local trust outside the statement.
pub fn verify(
    bytes: &[u8],
    expected_publisher: &str,
    expected_origin: &str,
) -> Result<VerifiedManifest, Error> {
    let payload = open_payload(bytes, || {
        key(expected_publisher).map_err(|_| super::Error::Signature)
    })
    .map_err(|error| match error {
        super::Error::Signature => Error::Signature,
        _ => Error::Envelope,
    })?;
    let statement: Statement<Manifest> =
        serde_json::from_slice(&payload).map_err(|_| Error::Manifest)?;
    let manifest = statement.predicate;
    manifest.validate()?;
    if statement.statement_type != STATEMENT_TYPE
        || statement.predicate_type != PREDICATE_TYPE
        || statement.subject[0] != manifest.subject()?
    {
        return Err(Error::Manifest);
    }
    if manifest.publisher != expected_publisher || manifest.origin != expected_origin {
        return Err(Error::Scope);
    }
    let [subject] = statement.subject;
    Ok(VerifiedManifest {
        manifest,
        manifest_digest: subject.digest.sha256,
    })
}

/// Sign a typed manifest locally. The registry's own trust policy still controls admission.
#[cfg(not(target_arch = "wasm32"))]
pub fn sign(secret: &str, manifest: Manifest) -> Result<Vec<u8>, Error> {
    use super::{Zeroizing, seal_payload};
    manifest.validate()?;
    let signer = crate::signing_key(secret).map_err(|_| Error::Signing)?;
    if signer.verifying_key().to_bytes() != key(&manifest.publisher)?.to_bytes() {
        return Err(Error::Signing);
    }
    let statement = Statement {
        statement_type: STATEMENT_TYPE.into(),
        subject: [manifest.subject()?],
        predicate_type: PREDICATE_TYPE.into(),
        predicate: manifest,
    };
    let payload = serde_json::to_vec(&statement).map_err(|_| Error::Manifest)?;
    let mut auxiliary = Zeroizing::new([0; 32]);
    getrandom::fill(auxiliary.as_mut()).map_err(|_| Error::Signing)?;
    seal_payload(&payload, &signer, None, &auxiliary).map_err(|_| Error::Signing)
}
