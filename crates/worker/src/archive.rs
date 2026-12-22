use tixology_domain::{
    ticket_archive_compaction::{CompactionCandidate, UploadFailure},
    ticket_archive_document::ColdTicketDocument,
};
use tixology_ticket_archive::{
    ArchiveError, ArchiveKeyRing, ArchiveKeys, ArchiveRecord, ObjectReference, r2::ArchiveBucket,
};
use worker::{Bucket, Env};

/// Passed to SQL only after the adapter authenticated the object in R2.
pub(super) struct VerifiedCandidate(ColdTicketDocument);

impl VerifiedCandidate {
    pub(super) fn into_pointer(self) -> ColdTicketDocument {
        self.0
    }
}

pub(super) struct CompactionStorage {
    bucket: Bucket,
    keys: ArchiveKeyRing,
    pub(super) version: u32,
    #[cfg(feature = "storage-probe")]
    fixture_faults: Option<String>,
}

fn compaction_version(enabled: Option<&str>, version: Option<&str>) -> Option<u32> {
    let version = version?;
    let number: u32 = version.parse().ok()?;
    (enabled == Some("1") && number > 0 && number.to_string() == version).then_some(number)
}

impl CompactionStorage {
    pub(super) fn configured(env: &Env) -> Option<Self> {
        let enabled = env.var("TIXOLOGY_ARCHIVE_COMPACTION").ok()?.to_string();
        let version = env
            .var("TIXOLOGY_ARCHIVE_ACTIVE_KEY_VERSION")
            .ok()?
            .to_string();
        let version = compaction_version(Some(&enabled), Some(&version))?;
        let keys = ArchiveKeys::new(
            version,
            key(env, "ENCRYPTION", version)?,
            key(env, "NAMING", version)?,
        )
        .ok()?;
        Some(Self {
            bucket: env.bucket(BUCKET).ok()?,
            keys: ArchiveKeyRing::new(Some(version), [keys]).ok()?,
            version,
            #[cfg(feature = "storage-probe")]
            fixture_faults: env
                .var("TIXOLOGY_ARCHIVE_COMPACTION_FIXTURE_FAULTS")
                .ok()
                .map(|value| value.to_string()),
        })
    }

    pub(super) async fn upload(
        &self,
        project: &str,
        candidate: CompactionCandidate,
    ) -> Result<VerifiedCandidate, UploadFailure> {
        let mut digest = [0u8; 32];
        hex::decode_to_slice(&candidate.original_digest, &mut digest)
            .map_err(|_| UploadFailure::Local)?;
        let record = ArchiveRecord::from_digest(
            project,
            &candidate.task_id,
            u64::try_from(candidate.node_version).map_err(|_| UploadFailure::Local)?,
            digest,
        )
        .map_err(upload_error)?;
        let adapter = ArchiveBucket::with_key_ring(&self.bucket, &self.keys);
        use futures_util::future::{Either, select};
        let verified = {
            let write = std::pin::pin!(async {
                #[cfg(feature = "storage-probe")]
                if let Some(fixture) = &self.fixture_faults {
                    match (fixture.as_str(), candidate.task_id.as_str()) {
                        ("mixed", "archive-0") => {
                            worker::Delay::from(std::time::Duration::from_secs(2)).await
                        }
                        ("mixed", "archive-2") | ("all-corrupt", _) => {
                            // A pre-existing corrupt object must survive conditional put and fail readback.
                            let (reference, mut envelope) =
                                self.keys.seal(&record, candidate.original.as_bytes())?;
                            envelope[10] ^= 1;
                            self.bucket
                                .put(&reference.key, envelope)
                                .execute()
                                .await
                                .map_err(|_| ArchiveError::Storage)?;
                        }
                        ("mixed", "archive-3") => std::future::pending::<()>().await,
                        _ => (),
                    }
                }
                adapter
                    .put_verified(&record, candidate.original.as_bytes())
                    .await
            });
            let timeout = worker::Delay::from(std::time::Duration::from_secs(10));
            match select(write, timeout).await {
                Either::Left((result, _)) => result.map_err(upload_error)?,
                Either::Right(_) => return Err(UploadFailure::Timeout),
            }
        };
        Ok(VerifiedCandidate(ColdTicketDocument {
            task_id: candidate.task_id,
            node_version: candidate.node_version,
            completed_at: candidate.completed_at,
            object_key: verified.reference().key.clone(),
            key_version: verified.reference().key_version,
            original_digest: candidate.original_digest,
        }))
    }
}

fn upload_error(error: ArchiveError) -> UploadFailure {
    match error {
        ArchiveError::Integrity => UploadFailure::Integrity,
        ArchiveError::Missing => UploadFailure::Missing,
        ArchiveError::Storage => UploadFailure::Storage,
        ArchiveError::Entropy | ArchiveError::Invalid | ArchiveError::MissingKey => {
            UploadFailure::Local
        }
    }
}

pub(super) const BUCKET: &str = "TIXOLOGY_TICKET_ARCHIVE";

// Key material is used only after the authorized pointer lookup. Keep the
// provider errors out of HTTP replies and logs.
fn key(env: &Env, name: &str, version: u32) -> Option<[u8; 32]> {
    let secret = env
        .secret(&format!("TIXOLOGY_ARCHIVE_{name}_KEY_{version}"))
        .ok()?;
    let mut bytes = [0u8; 32];
    let value = secret.to_string();
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

pub(super) async fn read(env: &Env, project: &str, pointer: &ColdTicketDocument) -> Option<String> {
    let bucket = env.bucket(BUCKET).ok()?;
    let version = pointer.key_version;
    let encryption = key(env, "ENCRYPTION", version)?;
    let naming = key(env, "NAMING", version)?;
    let keys =
        ArchiveKeyRing::new(None, [ArchiveKeys::new(version, encryption, naming).ok()?]).ok()?;
    let mut digest = [0u8; 32];
    hex::decode_to_slice(&pointer.original_digest, &mut digest).ok()?;
    let record = ArchiveRecord::from_digest(
        project,
        &pointer.task_id,
        u64::try_from(pointer.node_version).ok()?,
        digest,
    )
    .ok()?;
    let reference = ObjectReference {
        key: pointer.object_key.clone(),
        key_version: version,
    };
    let archive = ArchiveBucket::with_key_ring(&bucket, &keys);
    use futures_util::future::{Either, select};
    let read = std::pin::pin!(archive.read(&record, &reference));
    let timeout = worker::Delay::from(std::time::Duration::from_secs(10));
    let bytes = match select(read, timeout).await {
        Either::Left((result, _)) => result.ok()?,
        Either::Right(_) => return None,
    };
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use super::{ArchiveError, UploadFailure, compaction_version, upload_error};

    #[test]
    fn rejected_uploads_map_to_durable_outcomes() {
        for (error, failure) in [
            (ArchiveError::Integrity, UploadFailure::Integrity),
            (ArchiveError::Missing, UploadFailure::Missing),
            (ArchiveError::Storage, UploadFailure::Storage),
            (ArchiveError::Entropy, UploadFailure::Local),
            (ArchiveError::Invalid, UploadFailure::Local),
            (ArchiveError::MissingKey, UploadFailure::Local),
        ] {
            assert_eq!(upload_error(error), failure);
        }
    }

    #[test]
    fn compaction_requires_exact_opt_in_and_a_version() {
        assert_eq!(compaction_version(Some("1"), Some("7")), Some(7));
        for switch in [None, Some("0"), Some("true"), Some(" 1")] {
            assert_eq!(compaction_version(switch, Some("7")), None);
        }
        for version in [None, Some("0"), Some("+7"), Some("07"), Some("4294967296")] {
            assert_eq!(compaction_version(Some("1"), version), None);
        }
    }
}
