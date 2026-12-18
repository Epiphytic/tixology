use super::*;

use tixology_identity::{
    managed_stream::{
        Checkpoint, EventKind, EventRecord, EventReference, SignedEvent, sign_checkpoint,
        sign_event,
    },
    public_key,
};

const ROUTE: &str = "/tasks/stream-task/managed-events";
const CHECKPOINT: &str = "/tasks/stream-task/managed-events/checkpoint";

fn key(secret: u8) -> String {
    format!("{secret:064x}")
}

fn publisher(secret: u8) -> String {
    public_key(&key(secret)).unwrap()
}

fn event(secret: u8, generation: u64, sequence: u64) -> SignedEvent {
    sign_event(
        &key(secret),
        EventRecord {
            version: 1,
            project: "alpha".into(),
            task: "stream-task".into(),
            publisher: publisher(secret),
            generation,
            sequence,
            operation_key: format!("op-{sequence}"),
            expires_at: 19_999,
            reference: EventReference {
                kind: EventKind::Review,
                id: format!("review-{sequence}"),
            },
            payload_digest: [0; 32],
        },
    )
    .unwrap()
}

fn checkpoint(host: &mut Host, event: &SignedEvent, digest: [u8; 32], expect: u16) -> Value {
    let record = &event.record;
    let checkpoint = sign_checkpoint(
        &key(3),
        Checkpoint {
            version: 1,
            project: "alpha".into(),
            task: record.task.clone(),
            publisher: record.publisher.clone(),
            generation: record.generation,
            sequence: record.sequence,
            head_digest: digest,
            references: vec![record.reference.clone()],
        },
    )
    .unwrap();
    host.invoke(
        &record.publisher,
        "POST",
        CHECKPOINT,
        json!(checkpoint),
        expect,
    )
}

fn setup() -> Host {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({
            "id":"stream-task","path":"/task/stream-task/","title":"Managed stream fixture",
        }),
        201,
    );
    for (secret, id, actions) in [
        (3, "producer", &["read", "write"][..]),
        (4, "reader", &["read"][..]),
    ] {
        host.invoke(
            ROOT,
            "POST",
            "/grants",
            grant(
                id,
                "root-task",
                &publisher(secret),
                "/task/stream-task/",
                actions,
            ),
            201,
        );
    }
    host
}

fn replay(
    host: &mut Host,
    actor: &str,
    generation: u64,
    after: Option<&str>,
    expect: u16,
) -> Value {
    let mut route = format!(
        "{ROUTE}?publisher={}&generation={generation}&limit=1",
        publisher(3)
    );
    if let Some(after) = after {
        route.push_str("&after=");
        route.push_str(after);
    }
    host.invoke(actor, "GET", &route, Value::Null, expect)
}

#[test]
fn managed_publication_has_a_closed_body_before_any_write() {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(ROOT, "POST", ROUTE, json!({"body": "untyped"}), 400);
}

#[test]
fn managed_stream_replays_only_checked_signed_events_and_fences_cursor_scope() {
    let mut host = setup();
    let producer = publisher(3);
    let reader = publisher(4);
    let second = event(3, 1, 2);
    host.invoke(&producer, "POST", ROUTE, json!(second), 409);
    let first = event(3, 1, 1);
    let mut altered = first.clone();
    altered.signature.replace_range(0..2, "FF");
    host.invoke(&producer, "POST", ROUTE, json!(altered), 401);
    let mut altered = first.record.clone();
    altered.project = "other".into();
    host.invoke(
        &producer,
        "POST",
        ROUTE,
        json!(sign_event(&key(3), altered).unwrap()),
        404,
    );
    host.invoke(&reader, "POST", ROUTE, json!(first), 404);
    let unreadable = event(4, 1, 1);
    host.invoke(&reader, "POST", ROUTE, json!(unreadable), 404);

    let accepted = host.invoke(&producer, "POST", ROUTE, json!(first), 200);
    assert_eq!(accepted["duplicate"], false);
    let duplicate = host.invoke(&producer, "POST", ROUTE, json!(first), 200);
    assert_eq!(duplicate["duplicate"], true);
    assert_eq!(duplicate["digest"], accepted["digest"]);
    let mut reused = second.record.clone();
    reused.operation_key = first.record.operation_key.clone();
    host.invoke(
        &producer,
        "POST",
        ROUTE,
        json!(sign_event(&key(3), reused).unwrap()),
        409,
    );
    let mut conflict = first.record.clone();
    conflict.reference.id = "other-review".into();
    conflict.payload_digest = [0; 32];
    host.invoke(
        &producer,
        "POST",
        ROUTE,
        json!(sign_event(&key(3), conflict).unwrap()),
        409,
    );
    host.invoke(&producer, "POST", ROUTE, json!(second), 200);

    let page = replay(&mut host, &reader, 1, None, 200);
    assert_eq!(page["type"], "replay");
    assert_eq!(page["events"], json!([first]));
    assert_eq!(page["more"], true);
    let cursor = page["cursor"].as_str().unwrap();
    assert_eq!(
        replay(&mut host, &reader, 1, Some(cursor), 200)["events"],
        json!([second])
    );
    replay(&mut host, &producer, 1, Some(cursor), 400);
    replay(&mut host, CHILD, 1, None, 404);
    replay(&mut host, &reader, 2, None, 404);

    // Even a saved exact write receipt cannot bypass live producer authority.
    host.invoke(ROOT, "POST", "/grants/producer/revoke", Value::Null, 200);
    replay(&mut host, &reader, 1, Some(cursor), 404);
    host.invoke(&producer, "POST", ROUTE, json!(first), 404);
}

#[test]
fn managed_stream_prunes_only_a_signed_prefix_and_fences_rotation() {
    let mut host = setup();
    let producer = publisher(3);
    let reader = publisher(4);
    let first = event(3, 1, 1);
    let second = event(3, 1, 2);
    host.invoke(&producer, "POST", ROUTE, json!(first), 200);
    host.invoke(&producer, "POST", ROUTE, json!(second), 200);
    let next = event(3, 2, 1);
    host.invoke(&producer, "POST", ROUTE, json!(next), 409);
    checkpoint(&mut host, &first, second.verify().unwrap(), 409);
    let accepted = checkpoint(&mut host, &first, first.verify().unwrap(), 200);
    assert_eq!(accepted["duplicate"], false);
    assert_eq!(
        checkpoint(&mut host, &first, first.verify().unwrap(), 200)["duplicate"],
        true
    );
    let persisted: (u32, u32) = host
        .conn
        .query_row(
            "SELECT count(*), count(event) FROM managed_task_stream_events",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(persisted, (2, 1));
    assert_eq!(
        host.invoke(&producer, "POST", ROUTE, json!(first), 200)["duplicate"],
        true
    );

    let page = replay(&mut host, &reader, 1, None, 200);
    assert_eq!(page["type"], "resync_required");
    assert_eq!(page["checkpoint"]["checkpoint"]["sequence"], 1);
    assert_eq!(page["more"], true);
    let cursor = page["cursor"].as_str().unwrap();
    assert_eq!(
        replay(&mut host, &reader, 1, Some(cursor), 200)["events"],
        json!([second])
    );
    assert_eq!(
        replay(&mut host, &reader, 1, Some(cursor), 200)["type"],
        "replay"
    );
    host.invoke(&producer, "POST", ROUTE, json!(next), 409);
    checkpoint(&mut host, &second, second.verify().unwrap(), 200);
    host.invoke(&producer, "POST", ROUTE, json!(next), 200);
    replay(&mut host, &reader, 1, None, 404);
    replay(&mut host, &reader, 2, Some(cursor), 400);
    assert_eq!(
        replay(&mut host, &reader, 2, None, 200)["events"],
        json!([next])
    );
    host.invoke(&producer, "POST", ROUTE, json!(second), 409);
}

#[test]
#[ignore = "opt-in release profile for the retained body ceiling"]
fn managed_stream_profile_full_uncheckpointed_window() {
    use std::time::Instant;

    let mut host = setup();
    let producer = publisher(3);
    let started = Instant::now();
    for sequence in 1..=256 {
        host.invoke(&producer, "POST", ROUTE, json!(event(3, 1, sequence)), 200);
    }
    let writes = started.elapsed();
    let limit = Instant::now();
    host.invoke(&producer, "POST", ROUTE, json!(event(3, 1, 257)), 429);
    let bound = limit.elapsed();
    let started = Instant::now();
    let route = format!("{ROUTE}?publisher={producer}&generation=1&limit=64");
    let page = host.invoke(&producer, "GET", &route, Value::Null, 200);
    assert_eq!(page["events"].as_array().unwrap().len(), 64);
    assert_eq!(page["more"], true);
    let read = started.elapsed();
    let latest = event(3, 1, 256);
    checkpoint(&mut host, &latest, latest.verify().unwrap(), 200);
    host.invoke(&producer, "POST", ROUTE, json!(event(3, 1, 257)), 200);
    eprintln!(
        "256 signed writes {writes:?}; rejected 257th uncheckpointed write {bound:?}; 64-record replay {read:?}"
    );
}
