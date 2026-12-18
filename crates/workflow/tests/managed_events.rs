use std::time::Instant;

use tixology_workflow::managed_events::{
    CommandLifecycle, CommandResult, Cursor, DeliveryState, Envelope, EnvelopeKind, LifecycleError,
    Reconciliation, RecordOutcome, ReplayError, ReplayWindow, Stream, digest,
};

const PAYLOAD: &[u8] = b"fixture payload";
const NOW: u64 = 100;

fn stream() -> Stream {
    Stream {
        subject: "urn:tixology:managed:resource/fleet/service/build-cache".into(),
        scope: "fleet".into(),
        generation: 9,
    }
}

fn record(kind: EnvelopeKind, sequence: u64, key: &str) -> Envelope {
    let stream = stream();
    Envelope {
        version: 1,
        kind,
        actor: "supervisor-1".into(),
        correlation: "request-1".into(),
        operation_key: key.into(),
        payload_digest: digest(PAYLOAD),
        expires_at: 200,
        cursor: Cursor {
            stream: stream.clone(),
            sequence,
        },
        stream,
        sequence,
    }
}

#[test]
fn stream_accepts_only_contiguous_bound_records_and_exact_duplicates() {
    let mut window = ReplayWindow::new(stream(), 3).unwrap();
    let event = record(EnvelopeKind::Event, 1, "event");
    let command = record(EnvelopeKind::Command, 2, "execute");
    let receipt = record(EnvelopeKind::Receipt, 3, "execute");
    assert_eq!(window.record(&command, PAYLOAD, NOW), Err(ReplayError::Gap));
    assert_eq!(
        window.record(&event, PAYLOAD, NOW),
        Ok(RecordOutcome::Recorded)
    );
    assert_eq!(
        window.record(&event, PAYLOAD, 200),
        Ok(RecordOutcome::Duplicate)
    );
    let mut altered = event.clone();
    altered.actor = "other-actor".into();
    assert_eq!(
        window.record(&altered, PAYLOAD, NOW),
        Err(ReplayError::Conflict)
    );
    assert_eq!(
        window.record(&command, PAYLOAD, 200),
        Err(ReplayError::Expired)
    );
    assert_eq!(
        window.record(&command, b"bad payload", NOW),
        Err(ReplayError::Digest)
    );
    assert_eq!(
        window.record(&command, PAYLOAD, NOW),
        Ok(RecordOutcome::Recorded)
    );
    let mut resequenced = command.clone();
    resequenced.sequence = 3;
    resequenced.cursor.sequence = 3;
    assert_eq!(
        window.record(&resequenced, PAYLOAD, NOW),
        Err(ReplayError::Conflict)
    );
    assert_eq!(
        window.record(&receipt, PAYLOAD, NOW),
        Ok(RecordOutcome::Recorded)
    );
    assert_eq!(
        window.record(&record(EnvelopeKind::Event, 4, "fourth"), PAYLOAD, NOW),
        Err(ReplayError::Capacity)
    );
    assert_eq!(
        window.record(&resequenced, PAYLOAD, NOW),
        Err(ReplayError::Conflict)
    );

    let start = Cursor {
        stream: stream(),
        sequence: 0,
    };
    assert_eq!(
        window.replay(&start, 2).unwrap(),
        &[event.clone(), command.clone()]
    );
    assert_eq!(
        window.replay(&command.cursor, 2).unwrap(),
        std::slice::from_ref(&receipt)
    );
    assert!(window.replay(&receipt.cursor, 1).unwrap().is_empty());
    assert_eq!(window.replay(&start, 0), Err(ReplayError::Limit));
    let mut foreign = start;
    foreign.stream.generation += 1;
    assert_eq!(window.replay(&foreign, 1), Err(ReplayError::Stream));
}

#[test]
fn rejects_versions_bounds_and_inconsistent_cursors_before_recording() {
    let mut window = ReplayWindow::new(stream(), 1).unwrap();
    let valid = record(EnvelopeKind::Command, 1, "key");
    let mut bad = valid.clone();
    bad.version = 2;
    assert_eq!(window.record(&bad, PAYLOAD, NOW), Err(ReplayError::Version));
    bad = valid.clone();
    bad.cursor.sequence = 0;
    assert_eq!(window.record(&bad, PAYLOAD, NOW), Err(ReplayError::Cursor));
    bad = valid.clone();
    bad.cursor.stream.generation += 1;
    assert_eq!(window.record(&bad, PAYLOAD, NOW), Err(ReplayError::Cursor));
    bad = valid.clone();
    bad.stream.generation += 1;
    bad.cursor.stream = bad.stream.clone();
    assert_eq!(window.record(&bad, PAYLOAD, NOW), Err(ReplayError::Stream));
    bad = valid.clone();
    bad.operation_key.clear();
    assert_eq!(window.record(&bad, PAYLOAD, NOW), Err(ReplayError::Field));
    assert_eq!(
        window.record(&valid, PAYLOAD, NOW),
        Ok(RecordOutcome::Recorded)
    );
}

#[test]
fn command_distinguishes_delivery_result_and_authoritative_reconciliation() {
    let command = record(EnvelopeKind::Command, 1, "execute");
    let mut lifecycle = CommandLifecycle::new(command.clone(), PAYLOAD, NOW).unwrap();
    assert_eq!(lifecycle.delivery(), DeliveryState::Pending);
    assert_eq!(lifecycle.result(), None);
    assert_eq!(lifecycle.send(200), Err(LifecycleError::Expired));
    lifecycle.send(NOW).unwrap();
    assert_eq!(lifecycle.delivery(), DeliveryState::Sent);
    assert_eq!(lifecycle.result(), None);
    lifecycle.mark_uncertain(1).unwrap();
    assert_eq!(
        lifecycle.send(NOW),
        Err(LifecycleError::NeedsReconciliation)
    );
    lifecycle
        .reconcile(Reconciliation::EffectAbsent { attempt: 1 })
        .unwrap();
    lifecycle.send(NOW).unwrap();
    lifecycle.mark_uncertain(2).unwrap();

    let mut receipt = record(EnvelopeKind::Receipt, 2, "different");
    receipt.payload_digest = digest(CommandResult::Succeeded.as_bytes());
    assert_eq!(
        lifecycle.confirm(&receipt, CommandResult::Succeeded, NOW),
        Err(LifecycleError::Receipt)
    );
    receipt.operation_key = command.operation_key;
    assert_eq!(
        lifecycle.confirm(&receipt, CommandResult::Failed, NOW),
        Err(LifecycleError::Receipt)
    );
    lifecycle
        .confirm(&receipt, CommandResult::Succeeded, NOW)
        .unwrap();
    assert_eq!(lifecycle.delivery(), DeliveryState::Acknowledged);
    assert_eq!(lifecycle.result(), Some(CommandResult::Succeeded));
    lifecycle
        .confirm(&receipt, CommandResult::Succeeded, NOW)
        .unwrap();
    assert_eq!(lifecycle.send(NOW), Err(LifecycleError::State));
}

#[test]
fn wire_round_trip_is_closed_and_rebuilds_committed_replay() {
    let envelope = record(EnvelopeKind::Command, 1, "execute");
    let wire = serde_json::to_vec(&envelope).unwrap();
    let decoded: Envelope = serde_json::from_slice(&wire).unwrap();
    assert_eq!(decoded, envelope);
    let mut json = serde_json::to_value(&envelope).unwrap();
    json["cursor"]["unexpected"] = true.into();
    assert!(serde_json::from_value::<Envelope>(json).is_err());
    let mut json = serde_json::to_value(&envelope).unwrap();
    json["unexpected"] = true.into();
    assert!(serde_json::from_value::<Envelope>(json).is_err());
    let mut json = serde_json::to_value(&envelope).unwrap();
    json.as_object_mut().unwrap().remove("expires_at");
    assert!(serde_json::from_value::<Envelope>(json).is_err());

    let mut rebuilt = ReplayWindow::new(stream(), 1).unwrap();
    rebuilt.record(&decoded, PAYLOAD, NOW).unwrap();
    assert_eq!(
        rebuilt.record(&envelope, PAYLOAD, 201),
        Ok(RecordOutcome::Duplicate)
    );
}

#[test]
fn recovery_fences_stale_reconciliation_and_acknowledgement_has_no_result() {
    let command = record(EnvelopeKind::Command, 1, "execute");
    let mut lifecycle = CommandLifecycle::restore_sent(command, PAYLOAD, 2).unwrap();
    assert_eq!(lifecycle.delivery(), DeliveryState::Uncertain);
    assert_eq!(
        lifecycle.reconcile(Reconciliation::EffectAbsent { attempt: 1 }),
        Err(LifecycleError::StaleAttempt)
    );
    assert_eq!(
        lifecycle.send(NOW),
        Err(LifecycleError::NeedsReconciliation)
    );
    lifecycle
        .reconcile(Reconciliation::EffectAbsent { attempt: 2 })
        .unwrap();
    assert_eq!(lifecycle.send(NOW), Ok(3));
    lifecycle.acknowledge_delivery(3).unwrap();
    assert_eq!(lifecycle.delivery(), DeliveryState::Acknowledged);
    assert_eq!(lifecycle.result(), None);
    lifecycle.mark_uncertain(3).unwrap();
    assert_eq!(
        lifecycle.reconcile(Reconciliation::EffectAbsent { attempt: 2 }),
        Err(LifecycleError::StaleAttempt)
    );
}

#[test]
fn subject_and_capacity_checks_are_exact() {
    let encoded = Stream {
        subject: "urn:tixology:managed:resource/fleet%2Fwest/service/cache%25".into(),
        scope: "fleet/west".into(),
        generation: 1,
    };
    assert!(ReplayWindow::new(encoded.clone(), 1).is_ok());
    assert!(matches!(
        ReplayWindow::new(encoded.clone(), 4097),
        Err(ReplayError::Limit)
    ));
    for subject in [
        "urn:tixology:managed:resource/fleet/service/cache",
        "urn:tixology:managed:resource/fleet%2fwest/service/cache",
        "urn:tixology:managed:resource/fleet%2Fwest/unknown/cache",
        "urn:tixology:managed:resource/fleet%2Fwest/service/c%61che",
        "urn:tixology:managed:resource/fleet%2Fwest/service/invalid%FF",
        "urn:tixology:managed:resource/fleet%2Fwest/service/a/b",
    ] {
        let invalid = Stream {
            subject: subject.into(),
            ..encoded.clone()
        };
        assert!(matches!(
            ReplayWindow::new(invalid, 1),
            Err(ReplayError::Field)
        ));
    }
}

#[test]
#[ignore = "run release mode explicitly to profile capacities"]
fn profile_replay() {
    for (size, payload_bytes) in [(128, 512), (4096, 64 * 1024)] {
        let payload = vec![42; payload_bytes];
        let payload_digest = digest(&payload);
        let sample: Vec<_> = (1..=size)
            .map(|n| Envelope {
                payload_digest,
                ..record(EnvelopeKind::Event, n, &format!("event-{n}"))
            })
            .collect();
        let mut window = ReplayWindow::new(stream(), size as usize).unwrap();
        let start = Instant::now();
        for item in &sample {
            assert_eq!(
                window.record(item, &payload, NOW),
                Ok(RecordOutcome::Recorded)
            );
        }
        let insert_time = start.elapsed();
        let start = Instant::now();
        let mut cursor = Cursor {
            stream: stream(),
            sequence: 0,
        };
        let mut returned = 0;
        while let Some(last) = {
            let page = window.replay(&cursor, 256).unwrap();
            returned += page.len();
            page.last()
        } {
            cursor = last.cursor.clone();
        }
        assert_eq!(returned, size as usize);
        eprintln!(
            "{size} records of {payload_bytes} bytes, insert {insert_time:?}, replay {:?}",
            start.elapsed()
        );
    }
}
