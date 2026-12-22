use tixology_ticket_archive::{
    ArchiveError, ArchiveKeys, ArchiveRecord, MAX_PAYLOAD, r2::ArchiveBucket,
};
use worker::*;

#[event(fetch)]
async fn fetch(_: Request, env: Env, _: Context) -> Result<Response> {
    // Disposable workerd fixture only.
    let keys = ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap();
    let record = ArchiveRecord::new("fixture", "test-ticket", 1, b"private payload").unwrap();
    let bucket = env.bucket("ARCHIVE")?;
    let archive = ArchiveBucket::new(&bucket, &keys);
    let first = archive
        .put_verified(&record, b"private payload")
        .await
        .unwrap();
    let path = &first.reference().key;
    let object = bucket.head(path).await?.unwrap();
    let retry = archive
        .put_verified(&record, b"private payload")
        .await
        .unwrap();
    assert_eq!(first.reference(), retry.reference());
    assert_eq!(object.etag(), bucket.head(path).await?.unwrap().etag());
    assert_eq!(
        archive.read(&record, first.reference()).await.unwrap(),
        b"private payload"
    );
    let raw = bucket
        .get(path)
        .execute()
        .await?
        .unwrap()
        .body()
        .unwrap()
        .bytes()
        .await?;
    assert!(!raw.windows(15).any(|window| window == b"private payload"));
    assert_eq!(
        keys.open(&record, first.reference(), &raw).unwrap(),
        b"private payload"
    );
    bucket.put(path, vec![0; raw.len()]).execute().await?;
    assert!(matches!(
        archive.put_verified(&record, b"private payload").await,
        Err(ArchiveError::Integrity)
    ));
    let mut wrong = first.reference().clone();
    wrong.key_version += 1;
    assert_eq!(
        archive.read(&record, &wrong).await,
        Err(ArchiveError::Integrity)
    );
    bucket
        .put(path, vec![0; MAX_PAYLOAD + 42])
        .execute()
        .await?;
    assert_eq!(
        archive.read(&record, first.reference()).await,
        Err(ArchiveError::Integrity)
    );
    bucket.delete(path).await?;
    assert_eq!(
        archive.read(&record, first.reference()).await,
        Err(ArchiveError::Missing)
    );
    Response::ok("verified")
}
