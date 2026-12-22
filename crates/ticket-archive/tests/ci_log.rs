use tixology_ticket_archive::ci_log::{LogSummary, Stream, SummaryCollector};

#[test]
fn summary_keeps_last_errors_per_stream() {
    let mut summary = SummaryCollector::new(1).unwrap();
    summary.push(Stream::Stdout, b"ordinary\nERROR first\n");
    summary.push(Stream::Stderr, b"error second\n");
    summary.push(Stream::Stdout, b"Failed third");
    assert_eq!(
        summary.finish(),
        LogSummary {
            lines: vec!["error second".into(), "Failed third".into()],
            truncated: true,
        }
    );
}

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    future::Future,
    task::{Context, Poll, Waker},
};
use tixology_ticket_archive::{
    ArchiveError, ArchiveKeyRing, ArchiveKeys,
    ci_log::{LogError, LogStore, LogWriter, MAX_CHUNK_BYTES, RunScope, read_log, verify_complete},
};

#[derive(Default)]
struct Store {
    objects: RefCell<BTreeMap<String, Vec<u8>>>,
    lose_put_response: Cell<bool>,
    outage: Cell<bool>,
    reads: Cell<usize>,
}

impl LogStore for Store {
    async fn put_if_absent(&self, key: &str, envelope: Vec<u8>) -> Result<(), ArchiveError> {
        if self.outage.get() {
            return Err(ArchiveError::Storage);
        }
        self.objects
            .borrow_mut()
            .entry(key.into())
            .or_insert(envelope);
        if self.lose_put_response.get() {
            return Err(ArchiveError::Storage);
        }
        Ok(())
    }

    async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
        self.reads.set(self.reads.get() + 1);
        if self.outage.get() {
            return Err(ArchiveError::Storage);
        }
        let objects = self.objects.borrow();
        let object = objects.get(key).ok_or(ArchiveError::Missing)?;
        if object.len() > limit {
            return Err(ArchiveError::Integrity);
        }
        Ok(object.clone())
    }

    async fn delete(&self, key: &str) -> Result<(), ArchiveError> {
        if self.outage.get() {
            return Err(ArchiveError::Storage);
        }
        self.objects.borrow_mut().remove(key);
        Ok(())
    }
}

fn ready<T>(future: impl Future<Output = T>) -> T {
    match std::pin::pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => panic!("in-memory archive unexpectedly yielded"),
    }
}

fn keys() -> ArchiveKeyRing {
    ArchiveKeyRing::new(Some(1), [ArchiveKeys::new(1, [17; 32], [29; 32]).unwrap()]).unwrap()
}

fn scope() -> RunScope {
    RunScope {
        project: "fixture".into(),
        ticket: "ticket".into(),
        revision: 7,
        run_id: "run-1".into(),
        attempt: 1,
        policy: "fixture-v1".into(),
        retain_until: 300,
    }
}

#[test]
fn every_split_redacts_overlapping_and_multiline_literals_in_order() {
    ready(async {
        let keys = keys();
        let secret = b"fixture\nPRIVATE";
        for split in 1..secret.len() {
            let store = Store::default();
            let mut writer = LogWriter::new(
                &store,
                &keys,
                scope(),
                vec![secret.to_vec(), b"bcb".to_vec(), b"cbc".to_vec()],
                10,
            )
            .unwrap();
            writer.push(Stream::Stdout, &secret[..split]).await.unwrap();
            writer
                .push(Stream::Stderr, b"error fixture stderr\n")
                .await
                .unwrap();
            writer.push(Stream::Stdout, &secret[split..]).await.unwrap();
            writer.push(Stream::Tool, b"zbcbcz").await.unwrap();
            let (reference, summary) = writer.finish(true).await.unwrap();
            assert_eq!(summary.lines, ["error fixture stderr"]);
            let mut observed = Vec::new();
            read_log(
                &store,
                &keys,
                &scope(),
                &reference,
                100,
                |_| true,
                |stream, bytes| {
                    observed.push((stream, bytes.to_vec()));
                    Ok(())
                },
            )
            .await
            .unwrap();
            assert_eq!(
                observed,
                [
                    (Stream::Stdout, vec![b'*'; split]),
                    (Stream::Stderr, b"error fixture stderr\n".to_vec()),
                    (Stream::Stdout, vec![b'*'; secret.len() - split]),
                    (Stream::Tool, b"z****z".to_vec()),
                ]
            );
        }
    })
}

#[test]
fn large_binary_log_bypasses_hot_ticket_and_remains_readable() {
    ready(async {
        let started = std::time::Instant::now();
        let keys = keys();
        let store = Store::default();
        let mut writer = LogWriter::new(&store, &keys, scope(), vec![b"xyz".to_vec()], 10).unwrap();
        writer.push(Stream::Stdout, b"x").await.unwrap();
        let chunk: Vec<u8> = (0..MAX_CHUNK_BYTES)
            .map(|i| (i % 131 + 125) as u8)
            .collect();
        for _ in 0..129 {
            writer.push(Stream::Tool, &chunk).await.unwrap();
        }
        assert_eq!(store.objects.borrow().len(), 129);
        writer.push(Stream::Stdout, b"yz").await.unwrap();
        let (reference, summary) = writer.finish(true).await.unwrap();
        assert!(summary.lines.is_empty());
        assert!(!summary.truncated);
        let mut count = 0;
        read_log(
            &store,
            &keys,
            &scope(),
            &reference,
            100,
            |run| run.ticket == "ticket",
            |stream, bytes| {
                if stream == Stream::Tool {
                    assert_eq!(bytes, chunk);
                    count += bytes.len();
                }
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(count, 129 * MAX_CHUNK_BYTES);
        println!(
            "{count} binary log bytes archived and verified in {:?}",
            started.elapsed()
        );
    })
}

#[test]
fn lost_response_is_idempotent_and_cleanup_retries_after_storage_failure() {
    ready(async {
        let keys = keys();
        let store = Store::default();
        store.lose_put_response.set(true);
        let mut interrupted = LogWriter::new(&store, &keys, scope(), vec![], 10).unwrap();
        assert_eq!(
            interrupted.push(Stream::Diagnostic, b"output").await,
            Err(ArchiveError::Storage)
        );
        assert!(interrupted.finish(true).await.is_err());
        let staged = interrupted.orphan_candidates().to_vec();
        let original = store.objects.borrow()[&staged[0]].clone();
        store.lose_put_response.set(false);
        let mut retry = LogWriter::new(&store, &keys, scope(), vec![], 10).unwrap();
        retry.push(Stream::Diagnostic, b"output").await.unwrap();
        let (reference, _) = retry.finish(true).await.unwrap();
        assert_eq!(store.objects.borrow()[&staged[0]], original);
        assert_eq!(
            interrupted.cleanup_abandoned(|_, _| false).await,
            Err(LogError::Denied)
        );
        assert!(
            verify_complete(&store, &keys, &scope(), &reference, 100, |_| true)
                .await
                .is_ok()
        );

        let mut abandoned_scope = scope();
        abandoned_scope.attempt = 2;
        let mut abandoned = LogWriter::new(&store, &keys, abandoned_scope, vec![], 10).unwrap();
        abandoned.push(Stream::Diagnostic, b"output").await.unwrap();
        store.outage.set(true);
        assert!(abandoned.finish(true).await.is_err());
        assert_eq!(
            abandoned.cleanup_abandoned(|_, _| true).await,
            Err(ArchiveError::Storage.into())
        );
        assert_eq!(abandoned.orphan_candidates().len(), 1);
        store.outage.set(false);
        abandoned.cleanup_abandoned(|_, _| true).await.unwrap();
        assert_eq!(store.objects.borrow().len(), 2);
    })
}

#[test]
fn denied_expired_wrong_scope_corrupt_and_partial_never_verify_as_complete() {
    ready(async {
        let keys = keys();
        let store = Store::default();
        let mut writer =
            LogWriter::new(&store, &keys, scope(), vec![b"SECRET".to_vec()], 10).unwrap();
        writer.push(Stream::Stdout, b"error SEC").await.unwrap();
        let (partial, summary) = writer.finish(false).await.unwrap();
        assert_eq!(summary.lines, ["error ***"]);
        assert_eq!(
            verify_complete(&store, &keys, &scope(), &partial, 100, |_| true).await,
            Err(ArchiveError::Invalid.into())
        );
        let mut writer = LogWriter::new(&store, &keys, scope(), vec![], 10).unwrap();
        writer.push(Stream::Tool, b"output").await.unwrap();
        let chunk_key = writer.orphan_candidates()[0].clone();
        let (full, _) = writer.finish(true).await.unwrap();
        let reads = store.reads.get();
        assert_eq!(
            verify_complete(&store, &keys, &scope(), &full, 100, |_| false).await,
            Err(LogError::Denied)
        );
        assert_eq!(
            verify_complete(&store, &keys, &scope(), &full, 300, |_| true).await,
            Err(LogError::Denied)
        );
        let mut wrong_scope = scope();
        wrong_scope.revision += 1;
        assert_eq!(
            verify_complete(&store, &keys, &wrong_scope, &full, 100, |_| true).await,
            Err(ArchiveError::Integrity.into())
        );
        assert_eq!(store.reads.get(), reads);
        store.objects.borrow_mut().get_mut(&chunk_key).unwrap()[4] ^= 1;
        assert_eq!(
            verify_complete(&store, &keys, &scope(), &full, 100, |_| true).await,
            Err(ArchiveError::Integrity.into())
        );
    })
}

#[test]
fn configured_summary_bounds_lines_bytes_and_no_error() {
    assert!(SummaryCollector::new(21).is_err());
    let mut disabled = SummaryCollector::new(0).unwrap();
    disabled.push(Stream::Stdout, b"error");
    assert_eq!(
        disabled.finish(),
        LogSummary {
            lines: vec![],
            truncated: true
        }
    );
    let mut bounded = SummaryCollector::new(20).unwrap();
    for _ in 0..25 {
        let mut line = b"error ".to_vec();
        line.extend([b'"'; 8192]);
        line.push(b'\n');
        bounded.push(Stream::Stderr, &line);
    }
    let summary = bounded.finish();
    assert!(summary.truncated);
    assert!(!summary.lines.is_empty());
    assert!(summary.lines.iter().all(|line| line.len() <= 256));
    let receipt = summary.receipt_tail(20, 8192).unwrap();
    assert!(receipt.truncated);
    let escaped = receipt
        .lines
        .iter()
        .map(|line| line.len() + 3 + line.matches('"').count())
        .sum::<usize>();
    assert!(escaped + 2 <= 8192);
}

#[test]
fn configured_chunk_limit_blocks_complete_receipt() {
    use tixology_ticket_archive::ci_log::MAX_CHUNKS;

    ready(async {
        let store = Store::default();
        let keys = keys();
        let mut writer = LogWriter::new(&store, &keys, scope(), vec![], None).unwrap();
        let started = std::time::Instant::now();
        for _ in 0..MAX_CHUNKS {
            writer.push(Stream::Tool, b"x").await.unwrap();
        }
        assert_eq!(store.objects.borrow().len(), MAX_CHUNKS);
        assert_eq!(
            writer.push(Stream::Tool, b"x").await,
            Err(ArchiveError::Invalid)
        );
        assert!(writer.finish(true).await.is_err());
        println!(
            "{MAX_CHUNKS} one-byte archive chunks and overflow in {:?}",
            started.elapsed()
        );
    })
}

#[test]
fn combined_archive_order_redacts_secret_across_stream_ids() {
    ready(async {
        let keys = keys();
        let store = Store::default();
        let mut writer =
            LogWriter::new(&store, &keys, scope(), vec![b"SECRET".to_vec()], None).unwrap();
        writer.push(Stream::Stdout, b"SEC").await.unwrap();
        writer.push(Stream::Stderr, b"RET").await.unwrap();
        let (reference, _) = writer.finish(true).await.unwrap();
        let mut bytes = Vec::new();
        read_log(
            &store,
            &keys,
            &scope(),
            &reference,
            100,
            |_| true,
            |_, chunk| {
                bytes.extend_from_slice(chunk);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(bytes, b"******");
    })
}

#[test]
fn receipt_tail_caps_the_combined_run_and_accounts_for_json_escapes() {
    let mut collector = SummaryCollector::new(2).unwrap();
    collector.push(Stream::Stdout, b"error stdout one\nerror stdout two\n");
    collector.push(Stream::Stderr, b"error stderr one\nerror \"\\\"\n");
    let summary = collector.finish();
    assert_eq!(summary.lines.len(), 4);
    let receipt = summary.receipt_tail(2, 8192).unwrap();
    assert_eq!(receipt.lines, ["error stderr one", "error \"\\\""]);
    assert!(receipt.truncated);

    let last_json_array_bytes = 2 + 2 + 9 + 3;
    let receipt = summary.receipt_tail(2, last_json_array_bytes).unwrap();
    assert_eq!(receipt.lines, ["error \"\\\""]);
    assert!(receipt.truncated);
    let receipt = summary.receipt_tail(2, last_json_array_bytes - 1).unwrap();
    assert!(receipt.lines.is_empty());
    assert!(receipt.truncated);
    assert!(summary.receipt_tail(2, 1).is_err());
    assert!(summary.receipt_tail(21, 8192).is_err());
}

#[test]
fn late_error_matches_remain_visible_in_bounded_lines() {
    let mut collector = SummaryCollector::new(10).unwrap();
    let mut line = vec![b'\r'; 256];
    line.extend_from_slice(b"error\n");
    collector.push(Stream::Stderr, &line);
    let mut line = vec![b'.'; 300];
    line.extend_from_slice(b"error: real\n");
    collector.push(Stream::Stderr, &line);
    let summary = collector.finish();
    assert!(summary.truncated);
    assert_eq!(summary.lines.len(), 2);
    assert!(summary.lines[0].contains("error"));
    assert!(summary.lines[1].contains("error: real"));
    assert!(summary.lines.iter().all(|line| line.len() <= 256));
}

#[test]
fn authenticated_log_recomputes_summary_for_bound_partial_manifest() {
    use tixology_ticket_archive::ci_log::verify_log;

    ready(async {
        let keys = keys();
        let store = Store::default();
        let scope = scope();
        let mut writer = LogWriter::new(&store, &keys, scope.clone(), vec![], 10).unwrap();
        writer
            .push(Stream::Stdout, b"error first\nerror second\n")
            .await
            .unwrap();
        let (reference, _) = writer.finish(false).await.unwrap();
        let verified = verify_log(&store, &keys, &scope, &reference, 100, 1, |_| true)
            .await
            .unwrap();
        assert_eq!(verified.scope(), &scope);
        assert_eq!(verified.reference(), &reference);
        assert_eq!(verified.summary_limit(), 1);
        assert_eq!(verified.summary().lines, ["error second"]);
        assert!(verified.summary().truncated);
        let mut forged = reference.clone();
        forged.complete = true;
        assert!(
            verify_log(&store, &keys, &scope, &forged, 100, 1, |_| true)
                .await
                .is_err()
        );
    });
}

#[test]
fn maximum_manifest_reads_concurrently_and_visits_in_archive_order() {
    use std::future::poll_fn;
    use tixology_ticket_archive::ci_log::MAX_CHUNKS;

    struct Delayed<'a> {
        store: &'a Store,
        in_flight: Cell<usize>,
        peak: Cell<usize>,
        next: Cell<usize>,
    }

    impl LogStore for Delayed<'_> {
        async fn get(&self, key: &str, limit: usize) -> Result<Vec<u8>, ArchiveError> {
            let index = self.next.get();
            self.next.set(index + 1);
            self.in_flight.set(self.in_flight.get() + 1);
            self.peak.set(self.peak.get().max(self.in_flight.get()));
            // Earlier reads sometimes finish after later reads.
            let mut delay = 1 + (3 - index % 4);
            poll_fn(|cx| {
                delay -= 1;
                if delay == 0 {
                    Poll::Ready(())
                } else {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            let result = self.store.get(key, limit).await;
            self.in_flight.set(self.in_flight.get() - 1);
            result
        }

        async fn put_if_absent(&self, _: &str, _: Vec<u8>) -> Result<(), ArchiveError> {
            unreachable!("verification is read-only")
        }

        async fn delete(&self, _: &str) -> Result<(), ArchiveError> {
            unreachable!("verification is read-only")
        }
    }

    let store = Store::default();
    let keys = keys();
    let scope = scope();
    let reference = ready(async {
        let mut writer = LogWriter::new(&store, &keys, scope.clone(), vec![], 0).unwrap();
        for position in 0..MAX_CHUNKS {
            writer
                .push(Stream::Stdout, &position.to_be_bytes())
                .await
                .unwrap();
        }
        writer.finish(true).await.unwrap().0
    });
    let delayed = Delayed {
        store: &store,
        in_flight: Cell::new(0),
        peak: Cell::new(0),
        next: Cell::new(0),
    };
    let mut position = 0;
    let mut read = std::pin::pin!(read_log(
        &delayed,
        &keys,
        &scope,
        &reference,
        100,
        |_| true,
        |_, bytes| {
            assert_eq!(bytes, (position as usize).to_be_bytes());
            position += 1;
            Ok(())
        },
    ));
    let started = std::time::Instant::now();
    let mut polls = 0;
    loop {
        polls += 1;
        match read.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            Poll::Pending => {}
            Poll::Ready(result) => {
                result.unwrap();
                break;
            }
        }
    }
    assert_eq!(delayed.next.get(), MAX_CHUNKS + 1);
    assert!(
        (2..=16).contains(&delayed.peak.get()),
        "unexpected peak {}",
        delayed.peak.get()
    );
    assert!(polls < MAX_CHUNKS, "too many rounds of I/O: {polls}");
    eprintln!(
        "{MAX_CHUNKS} chunks, {} concurrent reads, {polls} polls in {:?}",
        delayed.peak.get(),
        started.elapsed()
    );
}
