use tixology_domain::ticket_archive_document::ColdTicketDocument;
use tixology_ticket_archive::{
    ArchiveKeyRing, ArchiveKeys, ArchiveRecord, ObjectReference, r2::ArchiveBucket,
};
use worker::Env;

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
