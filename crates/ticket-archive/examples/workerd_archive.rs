use tixology_ticket_archive::{ArchiveKeys, ArchiveRecord, r2::ArchiveBucket};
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
    assert!(
        archive
            .put_verified(&record, b"private payload")
            .await
            .is_err()
    );
    Response::ok("verified")
}
