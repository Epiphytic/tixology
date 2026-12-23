use worker::{Bucket, Conditional};

use crate::ci_log::{LogError, LogStore, RunScope};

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
        put_envelope(self.bucket, &reference.key, envelope).await?;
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
        let envelope = read_envelope(self.bucket, &reference.key, MAX_PAYLOAD + OVERHEAD).await?;
        keys.open(record, reference, &envelope)
    }
}

/// A dedicated prefix makes abandoned objects discoverable after a process
/// crash. Policy and run ownership come from the trusted run record.
pub struct RunLogBucket<'a> {
    bucket: &'a Bucket,
    scope: RunScope,
    prefix: String,
}

impl<'a> RunLogBucket<'a> {
    pub fn new(bucket: &'a Bucket, scope: RunScope) -> Result<Self, ArchiveError> {
        let digest = scope.storage_partition()?;
        Ok(Self {
            bucket,
            scope,
            prefix: format!("ci-logs/v1/{digest}/"),
        })
    }

    fn key(&self, key: &str) -> Result<String, ArchiveError> {
        let valid = key.strip_prefix("v1/").is_some_and(|digest| {
            digest.len() == 64
                && digest
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        });
        if !valid {
            return Err(ArchiveError::Invalid);
        }
        Ok(format!("{}{key}", self.prefix))
    }

    /// Call while holding exclusive ownership of an abandoned scope after
    /// checking that its run has no retained manifest. Each page starts at
    /// the beginning because an earlier page has already been deleted.
    pub async fn cleanup_abandoned(
        &self,
        authorized: impl FnOnce(&RunScope) -> bool,
    ) -> Result<(), LogError> {
        if !authorized(&self.scope) {
            return Err(LogError::Denied);
        }
        loop {
            let page = self
                .bucket
                .list()
                .prefix(&self.prefix)
                .limit(100)
                .execute()
                .await
                .map_err(|_| ArchiveError::Storage)?;
            let objects = page.objects();
            if objects.is_empty() && page.truncated() {
                return Err(ArchiveError::Storage.into());
            }
            for object in objects {
                let full_key = object.key();
                let key = full_key
                    .strip_prefix(&self.prefix)
                    .ok_or(ArchiveError::Integrity)?;
                self.delete(key).await?;
            }
            if !page.truncated() {
                return Ok(());
            }
        }
    }
}

impl LogStore for RunLogBucket<'_> {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError> {
        put_envelope(self.bucket, &self.key(key)?, envelope).await
    }

    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
        read_envelope(self.bucket, &self.key(key)?, limit).await
    }

    async fn delete(&self, key: &str) -> Result<(), ArchiveError> {
        self.bucket
            .delete(self.key(key)?)
            .await
            .map_err(|_| ArchiveError::Storage)
    }
}

async fn put_envelope(bucket: &Bucket, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError> {
    bucket
        .put(key, envelope)
        .only_if(Conditional {
            etag_does_not_match: Some("*".into()),
            ..Default::default()
        })
        .execute()
        .await
        .map_err(|_| ArchiveError::Storage)?;
    Ok(())
}

async fn read_envelope(bucket: &Bucket, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
    let object = bucket
        .get(key)
        .execute()
        .await
        .map_err(|_| ArchiveError::Storage)?
        .ok_or(ArchiveError::Missing)?;
    if !(OVERHEAD as u64..=limit as u64).contains(&object.size()) {
        return Err(ArchiveError::Integrity);
    }
    object
        .body()
        .ok_or(ArchiveError::Missing)?
        .bytes()
        .await
        .map_err(|_| ArchiveError::Storage)
}

/// Project upload chunks use an isolated namespace and opaque authenticated keys.
pub struct UploadBucket<'a>(pub &'a Bucket);

impl UploadBucket<'_> {
    /// Atomically replace a retired object with an empty marker. Conditional
    /// puts can no longer place payload at this key even after a client timeout.
    pub async fn fence(&self, key: &str) -> Result<(), ArchiveError> {
        let key = Self::key(key)?;
        self.0
            .put(&key, Vec::<u8>::new())
            .execute()
            .await
            .map_err(|_| ArchiveError::Storage)?;
        let marker = self.0.head(&key).await.map_err(|_| ArchiveError::Storage)?;
        if !marker.is_some_and(|object| object.size() == 0) {
            return Err(ArchiveError::Integrity);
        }
        Ok(())
    }

    fn key(key: &str) -> Result<String, ArchiveError> {
        let Some(digest) = key.strip_prefix("v1/") else {
            return Err(ArchiveError::Invalid);
        };
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ArchiveError::Invalid);
        }
        Ok(format!("artifact-uploads/{key}"))
    }
}

impl crate::objects::ObjectStore for UploadBucket<'_> {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError> {
        put_envelope(self.0, &Self::key(key)?, envelope).await
    }

    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
        read_envelope(self.0, &Self::key(key)?, limit).await
    }

    async fn delete(&self, key: &str) -> Result<(), ArchiveError> {
        self.0
            .delete(Self::key(key)?)
            .await
            .map_err(|_| ArchiveError::Storage)
    }
}
