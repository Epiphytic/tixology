use worker::{Bucket, Conditional};

use super::{
    ArchiveError, ArchiveKeyRing, ArchiveKeys, ArchiveRecord, MAX_PAYLOAD, OVERHEAD,
    ObjectReference,
};

/// A reference confirmed by an authenticated read from this bucket.
pub struct VerifiedObject(ObjectReference);

impl VerifiedObject {
    pub fn reference(&self) -> &ObjectReference {
        &self.0
    }
}

pub struct ArchiveBucket<'a> {
    bucket: &'a Bucket,
    keys: BucketKeys<'a>,
}

enum BucketKeys<'a> {
    Single(&'a ArchiveKeys),
    Ring(&'a ArchiveKeyRing),
}

impl<'a> ArchiveBucket<'a> {
    pub fn new(bucket: &'a Bucket, keys: &'a ArchiveKeys) -> Self {
        Self {
            bucket,
            keys: BucketKeys::Single(keys),
        }
    }

    pub fn with_key_ring(bucket: &'a Bucket, keys: &'a ArchiveKeyRing) -> Self {
        Self {
            bucket,
            keys: BucketKeys::Ring(keys),
        }
    }

    pub async fn put_verified(
        &self,
        record: &ArchiveRecord,
        bytes: &[u8],
    ) -> Result<VerifiedObject, ArchiveError> {
        let (reference, envelope) = match self.keys {
            BucketKeys::Single(keys) => keys.seal(record, bytes)?,
            BucketKeys::Ring(keys) => keys.seal(record, bytes)?,
        };
        self.bucket
            .put(&reference.key, envelope)
            .only_if(Conditional {
                etag_does_not_match: Some("*".into()),
                ..Default::default()
            })
            .execute()
            .await
            .map_err(|_| ArchiveError::Storage)?;
        if self.read(record, &reference).await? != bytes {
            return Err(ArchiveError::Integrity);
        }
        Ok(VerifiedObject(reference))
    }

    pub async fn read(
        &self,
        record: &ArchiveRecord,
        reference: &ObjectReference,
    ) -> Result<Vec<u8>, ArchiveError> {
        let keys = match self.keys {
            BucketKeys::Single(keys) => keys,
            BucketKeys::Ring(keys) => keys.read_key(reference)?,
        };
        let binding = record.binding(keys.version)?;
        if keys.object_reference(&binding) != *reference {
            return Err(ArchiveError::Integrity);
        }
        let object = self
            .bucket
            .get(&reference.key)
            .execute()
            .await
            .map_err(|_| ArchiveError::Storage)?
            .ok_or(ArchiveError::Missing)?;
        if !(OVERHEAD as u64..=(MAX_PAYLOAD + OVERHEAD) as u64).contains(&object.size()) {
            return Err(ArchiveError::Integrity);
        }
        let envelope = object
            .body()
            .ok_or(ArchiveError::Missing)?
            .bytes()
            .await
            .map_err(|_| ArchiveError::Storage)?;
        keys.open(record, reference, &envelope)
    }
}
