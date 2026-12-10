use rusqlite::Connection;

use crate::authority::rdf_validation_tests::Sqlite;
use crate::imports::rdf_mirror::MAX_RETAINED_BYTES;

use super::*;

const SCOPE: &str = "/spec/mirror/";
const DOCUMENT: &str = "<urn:s> <urn:p> <urn:o> .\n";

fn setup() -> Sqlite {
    let db = Sqlite(Connection::open_in_memory().unwrap());
    db.0.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    for sql in crate::MIGRATIONS {
        db.0.execute_batch(sql).unwrap();
    }
    db.0.execute_batch(include_str!(
        "../../../../../../migrations/provisional/rdf_mirror_delivery_fixture.sql"
    ))
    .unwrap();
    db.0.execute_batch(include_str!(
        "../../../../../../migrations/provisional/rdf_mirror_retry_fixture.sql"
    ))
    .unwrap();
    db.0.execute_batch(
        "INSERT INTO grants(id,issuer,recipient,tree,branch,actions,delegable,depth)
            VALUES ('root','actor','actor','spec','/spec/',3,1,1);
         INSERT INTO rdf_mirror_bindings(scope,repository,branch,publishing_actor,baseline_sequence)
            VALUES ('/spec/mirror/','owner/repo','mirror','actor',0);",
    )
    .unwrap();
    db
}

fn request(route: &str) -> Request {
    Request {
        principal: "actor".into(),
        operator: "actor".into(),
        method: "POST".into(),
        route: route.into(),
        body: json!({"scope": SCOPE}).to_string().into_bytes(),
        event_id: "event".into(),
        valid_until: 20,
        now: 10,
    }
}

fn append(db: &Sqlite, seq: i64, kind: &str, sources: &[&str]) {
    let req = request("/test");
    let op = Operation::new(db, &req, "project", 10);
    let binding = op.mirror_binding(SCOPE).unwrap();
    let snapshots = sources
        .iter()
        .map(|source| {
            let withdrawn = u8::from(kind == "withdraw");
            let inline_turtle = (kind != "delete" && withdrawn == 0).then(|| DOCUMENT.to_owned());
            Snapshot {
                destination: SCOPE.into(),
                source: (*source).into(),
                version: seq + 1,
                bytes: inline_turtle.as_ref().map_or(0, |text| text.len() as i64),
                inline_turtle,
                staged_version: None,
                withdrawn,
            }
        })
        .collect::<Vec<_>>();
    if seq == 0 {
        op.insert_mirror_event(&binding, 0, "baseline").unwrap();
        for snapshot in &snapshots {
            op.insert_mirror_snapshot(SCOPE, 0, snapshot).unwrap();
        }
        op.update_mirror_progress(
            SCOPE,
            0,
            EVENT_CHARGE + snapshots.iter().map(Snapshot::charge).sum::<i64>(),
            false,
        )
        .unwrap();
    } else {
        op.append_mirror_event(&binding, kind, &snapshots).unwrap();
    }
}

fn head(sha: &str) -> Head {
    Head {
        sha: sha.into(),
        parent: None,
        message: String::new(),
        namespace_present: false,
    }
}

#[test]
fn prepare_and_confirm_release_bytes_and_keep_presence_markers() {
    let db = setup();
    let req = request("/imports/rdf-mirror/pending");
    let op = Operation::new(&db, &req, "project", 10);
    let marker = EVENT_CHARGE + SCOPE.len() as i64 + 1;
    let mut remote = head("base");
    for (index, (kind, sources, retained)) in [
        ("baseline", &["a", "b"][..], 2 * marker),
        ("upsert", &["a"][..], 2 * marker),
        ("delete", &["a"][..], marker),
        ("withdraw", &["b"][..], 0),
    ]
    .into_iter()
    .enumerate()
    {
        let sequence = index as i64;
        append(&db, sequence, kind, sources);
        let target = due(&db, 10).unwrap().pop().unwrap();
        let Step::Send {
            sequence: sent,
            request,
        } = prepare(&db, "project", &target, &remote, "base", 10).unwrap()
        else {
            panic!("expected pending event {sequence}");
        };
        assert_eq!(sent, sequence);
        if matches!(kind, "delete" | "withdraw") {
            assert_eq!(
                request["variables"]["input"]["fileChanges"]["deletions"]
                    .as_array()
                    .unwrap()
                    .len(),
                1
            );
        }
        remote.sha = format!("commit-{index}");
        confirm(&db, &target, sequence, &remote.sha).unwrap();
        confirm(&db, &target, sequence, &remote.sha).unwrap();
        assert_eq!(op.mirror_binding(SCOPE).unwrap().used_bytes, retained);
        assert_eq!(op.pending_rdf_mirror().unwrap()["events"], json!([]));
        assert_eq!(
            op.mirror_withdrawal(&op.mirror_binding(SCOPE).unwrap(), SCOPE, "b")
                .unwrap()
                .is_some(),
            index < 3
        );
    }
    let oversized = Snapshot {
        destination: SCOPE.into(),
        source: "a".into(),
        version: 5,
        inline_turtle: None,
        staged_version: None,
        bytes: MAX_RETAINED_BYTES,
        withdrawn: 0,
    };
    op.append_mirror_event(&op.mirror_binding(SCOPE).unwrap(), "upsert", &[oversized])
        .unwrap();
    assert_eq!(op.mirror_binding(SCOPE).unwrap().used_bytes, 0);
    assert!(due(&db, 10).unwrap().is_empty());
    op.unbind_rdf_mirror().unwrap();
    for table in [
        "rdf_mirror_bindings",
        "rdf_mirror_events",
        "rdf_mirror_snapshots",
        "rdf_mirror_delivery",
        "rdf_mirror_retry",
    ] {
        assert!(
            query(&db, &format!("SELECT 1 FROM {table}"), &[])
                .unwrap()
                .is_empty()
        );
    }
}

#[test]
fn retry_backoff_uses_due_time_and_ignores_stale_attempts() {
    let db = setup();
    append(&db, 0, "baseline", &[]);
    let first = due(&db, 10).unwrap().pop().unwrap();
    record_failure(&db, &first, "rate_limited", 10).unwrap();
    record_failure(&db, &first, "remote_unavailable", 11).unwrap();
    assert!(due(&db, 11).unwrap().is_empty());
    let second = due(&db, 12).unwrap().pop().unwrap();
    record_failure(&db, &second, "credentials_denied", 12).unwrap();
    assert!(due(&db, 15).unwrap().is_empty());
    let third = due(&db, 16).unwrap().pop().unwrap();
    clear_retry(&db, SCOPE).unwrap();
    record_failure(&db, &third, "remote_unavailable", 16).unwrap();
    assert!(matches!(
        prepare(&db, "project", &third, &head("stale"), "base", 16).unwrap(),
        Step::Skip
    ));
    assert_eq!(due(&db, 16).unwrap().len(), 1);
}

#[test]
fn one_stale_head_does_not_pause_the_binding() {
    let db = setup();
    append(&db, 0, "baseline", &[]);
    let target = due(&db, 10).unwrap().pop().unwrap();
    let prepare_head = |sha| prepare(&db, "project", &target, &head(sha), "base", 10).unwrap();
    assert!(matches!(
        prepare_head("stale"),
        Step::Stalled("unconfirmed branch divergence")
    ));
    assert!(matches!(prepare_head("base"), Step::Send { .. }));
    assert!(matches!(
        prepare_head("stale"),
        Step::Stalled("unconfirmed branch divergence")
    ));
    assert!(matches!(
        prepare_head("stale"),
        Step::Stalled("confirmed branch divergence")
    ));
    assert!(due(&db, 10).unwrap().is_empty());
}
