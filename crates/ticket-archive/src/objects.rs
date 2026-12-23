//! Authenticated reads and conditional, read-verified writes for envelope stores.
use crate::{ArchiveError, ArchiveKeyRing, ArchiveRecord, MAX_PAYLOAD, OVERHEAD, ObjectReference};

/// Storage must provide atomic insert-if-absent and durable reads. Values are
/// encrypted archive envelopes. Implementations must bound reads to the
/// supplied limit before collecting response bytes.
#[allow(async_fn_in_trait)]
pub trait ObjectStore {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError>;
    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError>;
    async fn delete(&self, key: &str) -> Result<(), ArchiveError>;
}

pub async fn put_verified(
    store: &impl ObjectStore,
    keys: &ArchiveKeyRing,
    record: &ArchiveRecord,
    bytes: &[u8],
) -> Result<ObjectReference, ArchiveError> {
    let (reference, envelope) = keys.seal(record, bytes)?;
    store.put_if_absent(&reference.key, envelope).await?;
    if read_object(store, keys, record, &reference, bytes.len()).await? != bytes {
        return Err(ArchiveError::Integrity);
    }
    Ok(reference)
}

pub async fn read_object(
    store: &impl ObjectStore,
    keys: &ArchiveKeyRing,
    record: &ArchiveRecord,
    reference: &ObjectReference,
    limit: usize,
) -> Result<Vec<u8>, ArchiveError> {
    if limit > MAX_PAYLOAD {
        return Err(ArchiveError::Invalid);
    }
    let key = keys.read_key(reference)?;
    if key.object_reference(&record.binding(key.version)?) != *reference {
        return Err(ArchiveError::Integrity);
    }
    let envelope = store.get(&reference.key, limit + OVERHEAD).await?;
    if envelope.len() > limit + OVERHEAD {
        return Err(ArchiveError::Integrity);
    }
    key.open(record, reference, &envelope)
}
