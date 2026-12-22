use tixology_ticket_archive::{
    ArchiveError, ArchiveKeyRing, ArchiveKeys, ArchiveRecord, MAX_PAYLOAD, r2::ArchiveBucket,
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
    // Copy both keys to separate fixture providers before losing the writer.
    let old_backup = || ArchiveKeys::from_readers(1, &[1; 32][..], &[2; 32][..]).unwrap();
    let new_backup = || ArchiveKeys::from_readers(2, &[3; 32][..], &[4; 32][..]).unwrap();
    let rotated = ArchiveKeyRing::new(Some(2), [old_backup(), new_backup()]).unwrap();
    let writer = ArchiveBucket::with_key_ring(&bucket, &rotated);
    let new_object = writer
        .put_verified(&record, b"private payload")
        .await
        .unwrap();
    assert_eq!(new_object.reference().key_version, 2);
    drop(rotated);
    let lost_active = ArchiveKeyRing::new(None, [old_backup()]).unwrap();
    let partial = ArchiveBucket::with_key_ring(&bucket, &lost_active);
    assert_eq!(
        partial.read(&record, new_object.reference()).await,
        Err(ArchiveError::MissingKey)
    );
    let restored = ArchiveKeyRing::new(None, [old_backup(), new_backup()]).unwrap();
    let recovery = ArchiveBucket::with_key_ring(&bucket, &restored);
    assert_eq!(
        recovery.read(&record, first.reference()).await.unwrap(),
        b"private payload"
    );
    assert_eq!(
        recovery
            .read(&record, new_object.reference())
            .await
            .unwrap(),
        b"private payload"
    );
    assert!(matches!(
        recovery.put_verified(&record, b"private payload").await,
        Err(ArchiveError::MissingKey)
    ));
    let wrong =
        ArchiveKeyRing::new(None, [ArchiveKeys::new(2, [7; 32], [4; 32]).unwrap()]).unwrap();
    let wrong = ArchiveBucket::with_key_ring(&bucket, &wrong);
    assert_eq!(
        wrong.read(&record, new_object.reference()).await,
        Err(ArchiveError::Integrity)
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
        restored
            .recover(&record, first.reference(), &raw[..])
            .unwrap(),
        b"private payload"
    );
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
    check_run_logs(&bucket).await?;
    Response::ok("verified")
}

async fn check_run_logs(bucket: &Bucket) -> Result<()> {
    use tixology_ticket_archive::{
        ci_log::{LogError, LogWriter, RunScope, Stream, read_log, verify_complete},
        r2::RunLogBucket,
    };

    let keys =
        ArchiveKeyRing::new(Some(1), [ArchiveKeys::new(1, [1; 32], [2; 32]).unwrap()]).unwrap();
    let scope = RunScope {
        project: "fixture".into(),
        ticket: "archived-ticket".into(),
        revision: 1,
        run_id: "fixture-run".into(),
        attempt: 1,
        policy: "fixture-policy-v1".into(),
        retain_until: 200,
    };
    let archive = RunLogBucket::new(bucket, scope.clone()).unwrap();
    let mut writer =
        LogWriter::new(&archive, &keys, scope.clone(), vec![b"SECRET".to_vec()], 10).unwrap();
    writer.push(Stream::Stdout, b"error SEC").await.unwrap();
    writer.push(Stream::Tool, &[0x82; 64 * 1024]).await.unwrap();
    writer.push(Stream::Stdout, b"RET\n").await.unwrap();
    let (reference, summary) = writer.finish(true).await.unwrap();
    assert_eq!(summary.lines, ["error ******"]);
    assert_eq!(
        verify_complete(&archive, &keys, &scope, &reference, 100, |_| false).await,
        Err(LogError::Denied)
    );
    let mut order = Vec::new();
    read_log(
        &archive,
        &keys,
        &scope,
        &reference,
        100,
        |_| true,
        |stream, bytes| {
            order.push((stream, bytes.to_vec()));
            Ok(())
        },
    )
    .await
    .unwrap();
    assert_eq!(
        order,
        [
            (Stream::Stdout, b"error ***".to_vec()),
            (Stream::Tool, vec![0x82; 64 * 1024]),
            (Stream::Stdout, b"***\n".to_vec()),
        ]
    );

    let mut abandoned = scope.clone();
    abandoned.run_id = "fixture-aborted-run".into();
    let abandoned_archive = RunLogBucket::new(bucket, abandoned.clone()).unwrap();
    let mut writer = LogWriter::new(&abandoned_archive, &keys, abandoned, vec![], 10).unwrap();
    writer.push(Stream::Stdout, b"abandoned").await.unwrap();
    drop(writer);
    abandoned_archive.cleanup_abandoned(|_| true).await.unwrap();
    assert_eq!(
        bucket
            .list()
            .prefix("ci-logs/")
            .execute()
            .await?
            .objects()
            .len(),
        4
    );
    verify_complete(&archive, &keys, &scope, &reference, 100, |_| true)
        .await
        .unwrap();
    Ok(())
}
