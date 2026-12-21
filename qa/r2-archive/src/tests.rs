use crate::fixture::*;

#[test]
fn dry_run_is_scoped_and_reports_only_authorized_fixture_counts() {
    let fixture = Fixture::new().unwrap();
    assert!(matches!(
        fixture.dry_run(Role::Reader, Tariff::default()),
        Err(Error::Forbidden)
    ));
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .eligible(),
        0
    );
}

use std::fs;

use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use rusqlite::params;

const PRIVATE: &[u8] = b"synthetic private ticket body";
const HISTORY: &[u8] = b"synthetic encrypted historical revision";

fn header(kind: Kind) -> Header {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let evidence = signer.sign(b"fixture approval evidence");
    Header {
        kind,
        revision: 3,
        closed_at_ms: Some(1),
        receipt_valid_until_ms: None,
        title: "Searchable fixture summary".into(),
        dependencies: vec!["ticket".into()],
        readers: vec!["reader".into()],
        signed_evidence: serde_json::to_string(evidence.as_ref()).unwrap(),
        pinned_references: vec!["workflow-digest-v1".into()],
        exclusions: Some(Exclusions::default()),
    }
}

fn assert_evidence(summary: &Summary) {
    let signer = Ed25519KeyPair::from_seed_unchecked(&[42; 32]).unwrap();
    let signature: Vec<u8> = serde_json::from_str(&summary.signed_evidence).unwrap();
    UnparsedPublicKey::new(&ED25519, signer.public_key().as_ref())
        .verify(b"fixture approval evidence", &signature)
        .unwrap();
}

fn seed_eligible(fixture: &Fixture) {
    fixture
        .seed("ticket", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();
    fixture
        .seed("historical", &header(Kind::OldRevision), HISTORY)
        .unwrap();
}

fn hot_payloads(fixture: &Fixture) -> u32 {
    fixture
        .db
        .query_row(
            "SELECT count(*) FROM items WHERE body IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

#[test]
fn dry_run_counts_exclusions_and_bounds_operations_without_writing() {
    let fixture = Fixture::new().unwrap();
    seed_eligible(&fixture);
    for (id, flags) in [
        (
            "active",
            Exclusions {
                active_claim: true,
                ..Exclusions::default()
            },
        ),
        (
            "held",
            Exclusions {
                hold: true,
                ..Exclusions::default()
            },
        ),
        (
            "review",
            Exclusions {
                unresolved_review: true,
                ..Exclusions::default()
            },
        ),
        (
            "replay",
            Exclusions {
                needed_for_replay: true,
                ..Exclusions::default()
            },
        ),
        (
            "pinned",
            Exclusions {
                pinned_payload: true,
                ..Exclusions::default()
            },
        ),
    ] {
        let mut entry = header(Kind::CompletedTicket);
        entry.exclusions = Some(flags);
        fixture.seed(id, &entry, PRIVATE).unwrap();
    }
    let mut unknown = header(Kind::OldRevision);
    unknown.exclusions = None;
    fixture.seed("unknown", &unknown, HISTORY).unwrap();
    fixture
        .seed("open", &header(Kind::OpenTicket), PRIVATE)
        .unwrap();
    fixture
        .seed("current", &header(Kind::CurrentRevision), HISTORY)
        .unwrap();

    fixture
        .seed(
            "recent",
            &Header {
                closed_at_ms: Some(NOW_MS - 1),
                ..header(Kind::CompletedTicket)
            },
            PRIVATE,
        )
        .unwrap();
    fixture
        .seed(
            "live-receipt",
            &Header {
                receipt_valid_until_ms: Some(NOW_MS + 1),
                ..header(Kind::OldRevision)
            },
            HISTORY,
        )
        .unwrap();
    let plan = fixture
        .dry_run(
            Role::Operator,
            Tariff {
                put_micros_per_million: 1_000_000,
                get_micros_per_million: 2_000_000,
                hot_write_micros_per_million: 3_000_000,
                storage_micros_per_gb_month: 1_000_000_000,
            },
        )
        .unwrap();
    let bytes = (PRIVATE.len() + HISTORY.len() + 2 * crate::object_store::OVERHEAD) as u64;
    assert_eq!(plan.scanned, 12);
    assert_eq!(plan.eligible(), 2);
    assert_eq!(plan.exclusions.len(), 8);
    assert_eq!(plan.exclusions.values().sum::<usize>(), 10);
    assert_eq!(plan.exclusions[&Reason::OpenOrCurrent], 2);
    assert_eq!(
        plan.estimate,
        Estimate {
            puts: 2,
            verification_gets: 4,
            hot_updates: 2,
            encrypted_bytes: bytes,
            hot_payload_bytes_removed: (PRIVATE.len() + HISTORY.len()) as u64,
            restore_gets: 2,
            restore_hot_updates: 2,
            priced: true,
            restore_operation_micros: 10,
            operations_micros: 16,
            monthly_storage_micros: bytes.into(),
        }
    );
    assert_eq!(fixture.bucket.count(), 0);
    assert_eq!(hot_payloads(&fixture), 12);
}

#[test]
fn resume_verified_compaction_and_restoration_survive_fixture_reopen() {
    let mut fixture = Fixture::new().unwrap();
    seed_eligible(&fixture);
    let original = fixture.summary(Role::Reader, "ticket").unwrap();
    let graph = fixture.summary(Role::Reader, "historical").unwrap();
    assert_evidence(&original);
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    assert!(matches!(
        fixture.approve(Role::Operator, &plan),
        Err(Error::Forbidden)
    ));
    let approval = fixture.approve(Role::Approver, &plan).unwrap();
    let unused_approval = fixture.approve(Role::Approver, &plan).unwrap();
    assert_eq!(fixture.stage(Role::Operator, &plan, 1), Ok(1));
    let first_path = fixture.cold_path(&plan, "historical").unwrap();
    let first_ciphertext = fs::read(&first_path).unwrap();
    assert!(
        !first_ciphertext
            .windows(HISTORY.len())
            .any(|span| span == HISTORY)
    );

    // A missing second object cannot leave the first stub committed.
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Storage)
    );
    assert_eq!(hot_payloads(&fixture), 2);
    fixture.reopen().unwrap();
    let replanned = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    assert_eq!(fixture.stage(Role::Operator, &replanned, 2), Ok(2));
    assert_eq!(
        fixture.compact(Role::Operator, &replanned, &approval),
        Ok(2)
    );
    assert_eq!(fixture.bucket.count(), 2);
    assert_eq!(fs::read(first_path).unwrap(), first_ciphertext);
    assert_eq!(fixture.compact(Role::Operator, &plan, &approval), Ok(0));
    fixture.reopen().unwrap();
    assert_eq!(hot_payloads(&fixture), 0);
    assert_eq!(
        fixture.search_summaries(Role::Reader, "Searchable fixture"),
        Ok(vec!["historical".into(), "ticket".into()])
    );
    assert_eq!(
        fixture.search_summaries(Role::OtherReader, "Searchable fixture"),
        Ok(vec![])
    );
    assert_eq!(
        fixture.read(Role::OtherReader, "does-not-exist"),
        Err(Error::Forbidden)
    );

    assert_eq!(
        fixture.summary(Role::Reader, "ticket"),
        Ok(original.clone())
    );
    assert_eq!(
        fixture.summary(Role::Reader, "historical"),
        Ok(graph.clone())
    );
    for dependency in graph.dependencies {
        assert_eq!(
            fixture.summary(Role::Reader, &dependency),
            Ok(original.clone())
        );
    }
    assert_evidence(&fixture.summary(Role::Reader, "ticket").unwrap());
    assert_eq!(
        fixture.read(Role::OtherReader, "ticket"),
        Err(Error::Forbidden)
    );
    assert_eq!(fixture.read(Role::Reader, "ticket"), Ok(PRIVATE.to_vec()));
    assert_eq!(
        fixture.read(Role::Reader, "historical"),
        Ok(HISTORY.to_vec())
    );
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .exclusions[&Reason::AlreadyArchived],
        2
    );
    assert_eq!(fixture.restore(Role::Operator, &plan), Ok(2));
    assert_eq!(fixture.restore(Role::Operator, &plan), Ok(0));
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Forbidden)
    );
    fixture.reopen().unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &unused_approval),
        Err(Error::Forbidden)
    );
    assert_eq!(hot_payloads(&fixture), 2);
    assert_eq!(fixture.read(Role::Reader, "ticket"), Ok(PRIVATE.to_vec()));
    assert_eq!(
        fixture.read(Role::Reader, "historical"),
        Ok(HISTORY.to_vec())
    );
    assert_eq!(fixture.bucket.count(), 2);
}

#[test]
fn stale_approval_tampering_wrong_key_and_recovery_fail_closed() {
    let mut fixture = Fixture::new().unwrap();
    seed_eligible(&fixture);
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    let approval = fixture.approve(Role::Approver, &plan).unwrap();
    let changed_plan = fixture
        .dry_run(
            Role::Operator,
            Tariff {
                put_micros_per_million: 1,
                ..Tariff::default()
            },
        )
        .unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &changed_plan, &approval),
        Err(Error::Forbidden)
    );
    assert_eq!(fixture.stage(Role::Reader, &plan, 2), Err(Error::Forbidden));
    assert_eq!(fixture.stage(Role::Operator, &plan, 2), Ok(2));
    let mut held = header(Kind::CompletedTicket);
    held.exclusions.as_mut().unwrap().hold = true;
    fixture
        .db
        .execute(
            "UPDATE items SET header = ?1 WHERE id = 'ticket'",
            [serde_json::to_vec(&held).unwrap()],
        )
        .unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Changed)
    );
    assert_eq!(hot_payloads(&fixture), 2);
    held.exclusions.as_mut().unwrap().hold = false;
    fixture
        .db
        .execute(
            "UPDATE items SET header = ?1 WHERE id = 'ticket'",
            [serde_json::to_vec(&held).unwrap()],
        )
        .unwrap();
    let path = fixture.cold_path(&plan, "ticket").unwrap();
    let clean = fs::read(&path).unwrap();
    let another = Fixture::new().unwrap();
    assert!(matches!(
        another.approve(Role::Approver, &plan),
        Err(Error::Changed)
    ));
    fs::copy(&path, another.cold_path(&plan, "ticket").unwrap()).unwrap();
    assert_eq!(
        another.bucket.read(plan.object("ticket")),
        Err(Error::Integrity)
    );
    assert_eq!(fixture.compact(Role::Operator, &plan, &approval), Ok(2));

    // A valid ciphertext for another row is also invalid for this row's ACL.
    fixture
        .db
        .execute(
            "UPDATE items SET object = ?1 WHERE id = 'ticket'",
            [plan.object("historical")],
        )
        .unwrap();
    assert_eq!(fixture.read(Role::Reader, "ticket"), Err(Error::Integrity));
    fixture
        .db
        .execute(
            "UPDATE items SET object = ?1 WHERE id = 'ticket'",
            [plan.object("ticket")],
        )
        .unwrap();
    let mut tampered = clean.clone();
    tampered[crate::object_store::OVERHEAD - 16] ^= 1;
    fs::write(&path, tampered).unwrap();
    assert_eq!(fixture.read(Role::Reader, "ticket"), Err(Error::Integrity));
    assert_eq!(
        fixture.restore(Role::Operator, &plan),
        Err(Error::Integrity)
    );
    assert_eq!(hot_payloads(&fixture), 0);
    fs::write(&path, clean).unwrap();

    // Simulate failure of the second hot write, after the first restore update.
    fixture
        .db
        .execute_batch(
            "CREATE TRIGGER fail_restore BEFORE UPDATE ON items
         WHEN OLD.id = 'ticket' AND NEW.body IS NOT NULL
         BEGIN SELECT RAISE(ABORT, 'fixture restore interruption'); END;",
        )
        .unwrap();
    assert_eq!(fixture.restore(Role::Operator, &plan), Err(Error::Storage));
    assert_eq!(hot_payloads(&fixture), 0);
    fixture
        .db
        .execute_batch("DROP TRIGGER fail_restore;")
        .unwrap();
    assert_eq!(hot_payloads(&fixture), 0);
    fixture
        .db
        .execute(
            "UPDATE items SET header = ?1 WHERE id = 'ticket'",
            params![
                serde_json::to_vec(&Header {
                    readers: vec![],
                    ..held
                })
                .unwrap()
            ],
        )
        .unwrap();
    assert_eq!(fixture.read(Role::Reader, "ticket"), Err(Error::Forbidden));
    assert_eq!(fixture.read(Role::Operator, "ticket"), Ok(PRIVATE.to_vec()));
    assert_eq!(fixture.restore(Role::Operator, &plan), Ok(2));
    assert_eq!(fixture.read(Role::Reader, "ticket"), Err(Error::Forbidden));
    assert_eq!(fixture.read(Role::Operator, "ticket"), Ok(PRIVATE.to_vec()));
}

#[test]
#[ignore = "measure local fixture operations, not R2 or D1 throughput"]
fn profile_256_archive_round_trips() {
    use std::time::Instant;
    let mut fixture = Fixture::new().unwrap();
    let body = vec![42; 4096];
    for index in 0..256 {
        let kind = if index % 2 == 0 {
            Kind::CompletedTicket
        } else {
            Kind::OldRevision
        };
        fixture
            .seed(&format!("item-{index}"), &header(kind), &body)
            .unwrap();
    }
    let start = Instant::now();
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    let dry_run = start.elapsed();
    let approval = fixture.approve(Role::Approver, &plan).unwrap();
    let start = Instant::now();
    assert_eq!(fixture.stage(Role::Operator, &plan, 256), Ok(256));
    let stage = start.elapsed();
    let start = Instant::now();
    assert_eq!(fixture.compact(Role::Operator, &plan, &approval), Ok(256));
    let compact = start.elapsed();
    let start = Instant::now();
    assert_eq!(fixture.restore(Role::Operator, &plan), Ok(256));
    let restore = start.elapsed();
    assert_eq!(hot_payloads(&fixture), 256);
    assert_eq!(fixture.bucket.count(), 256);
    eprintln!(
        "fixtures=256 plaintext_bytes={} encrypted_bytes={} dry_run={dry_run:?} stage={stage:?} compact={compact:?} restore={restore:?}",
        256 * body.len(),
        plan.estimate.encrypted_bytes
    );
}

#[test]
fn persisted_manifest_and_external_fixture_keys_restore_after_state_loss() {
    let keys = crate::object_store::Keys::fixture().unwrap();
    let (root, plan_id) = {
        let mut fixture = Fixture::create(&keys).unwrap();
        seed_eligible(&fixture);
        let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
        assert!(!plan.estimate.priced);
        let approval = fixture.approve(Role::Approver, &plan).unwrap();
        fixture.stage(Role::Operator, &plan, 2).unwrap();
        fixture.compact(Role::Operator, &plan, &approval).unwrap();
        (fixture.root(), plan.id())
    };
    let wrong_keys = crate::object_store::Keys::fixture().unwrap();
    let wrong = Fixture::open(root.clone(), &wrong_keys).unwrap();
    assert!(matches!(
        wrong.load_plan(Role::Operator, plan_id),
        Err(Error::Integrity)
    ));
    drop(wrong);
    let mut reopened = Fixture::open(root, &keys).unwrap();
    assert!(matches!(
        reopened.load_plan(Role::Reader, plan_id),
        Err(Error::Forbidden)
    ));
    let plan = reopened.load_plan(Role::Operator, plan_id).unwrap();
    assert_eq!(hot_payloads(&reopened), 0);
    assert_eq!(reopened.restore(Role::Operator, &plan), Ok(2));
    assert_eq!(reopened.read(Role::Reader, "ticket"), Ok(PRIVATE.to_vec()));

    reopened
        .db
        .execute("UPDATE manifests SET tag = zeroblob(32)", [])
        .unwrap();
    assert!(matches!(
        reopened.load_plan(Role::Operator, plan_id),
        Err(Error::Integrity)
    ));
    let artifact = |database: &rusqlite::Connection| {
        database
            .query_row("SELECT body, tag FROM manifests", [], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .unwrap()
    };
    let before = artifact(&reopened.db);
    assert_eq!(
        reopened.stage(Role::Operator, &plan, 2),
        Err(Error::Integrity)
    );
    assert!(matches!(
        reopened.approve(Role::Approver, &plan),
        Err(Error::Integrity)
    ));
    assert_eq!(artifact(&reopened.db), before);
}

#[test]
fn expiry_and_grace_use_exact_boundaries_and_reject_stale_approval() {
    let mut fixture = Fixture::new().unwrap();
    let exact = Header {
        closed_at_ms: Some(NOW_MS - MIN_AGE_MS),
        receipt_valid_until_ms: Some(NOW_MS),
        ..header(Kind::CompletedTicket)
    };
    fixture.seed("boundary", &exact, PRIVATE).unwrap();
    fixture
        .seed(
            "newer",
            &Header {
                closed_at_ms: Some(NOW_MS - MIN_AGE_MS + 1),
                ..exact.clone()
            },
            PRIVATE,
        )
        .unwrap();
    fixture
        .seed(
            "receipted",
            &Header {
                receipt_valid_until_ms: Some(NOW_MS + 1),
                ..exact
            },
            PRIVATE,
        )
        .unwrap();
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    assert_eq!(plan.eligible(), 1);
    assert_eq!(plan.exclusions[&Reason::WithinGrace], 1);
    assert_eq!(plan.exclusions[&Reason::Replay], 1);
    let approval = fixture.approve(Role::Approver, &plan).unwrap();
    fixture.stage(Role::Operator, &plan, 1).unwrap();
    fixture.advance_to(NOW_MS + 1).unwrap();
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .eligible(),
        3
    );
    fixture.advance_to(NOW_MS + APPROVAL_TTL_MS).unwrap();
    fixture.reopen().unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Forbidden)
    );
    assert_eq!(hot_payloads(&fixture), 3);
}

#[test]
fn bucket_refuses_a_symlink_even_to_authentic_ciphertext() {
    use std::os::unix::fs::symlink;
    let fixture = Fixture::new().unwrap();
    seed_eligible(&fixture);
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    fixture.stage(Role::Operator, &plan, 2).unwrap();
    let path = fixture.cold_path(&plan, "ticket").unwrap();
    let original = path.with_extension("authentic");
    fs::rename(&path, &original).unwrap();
    symlink(&original, &path).unwrap();
    assert_eq!(
        fixture.bucket.read(plan.object("ticket")),
        Err(Error::Integrity)
    );
}

#[test]
fn reader_summary_omits_access_policy_and_eligibility_state() {
    let fixture = Fixture::new().unwrap();
    let mut restricted = header(Kind::CompletedTicket);
    restricted.readers.push("other".into());
    restricted.exclusions.as_mut().unwrap().unresolved_review = true;
    fixture
        .seed("private-policy", &restricted, PRIVATE)
        .unwrap();
    for role in [Role::Reader, Role::OtherReader] {
        let summary = fixture.summary(role, "private-policy").unwrap();
        let serialized = serde_json::to_value(summary).unwrap();
        assert_eq!(serialized["title"], restricted.title);
        let fields = serialized.as_object().unwrap();
        assert!(!fields.contains_key("readers"));
        assert!(!fields.contains_key("exclusions"));
    }
}

#[test]
fn approver_cannot_search_read_or_inspect_summaries() {
    let fixture = Fixture::new().unwrap();
    seed_eligible(&fixture);
    assert_eq!(
        fixture.search_summaries(Role::Approver, "Searchable"),
        Err(Error::Forbidden)
    );
    assert_eq!(
        fixture.summary(Role::Approver, "ticket"),
        Err(Error::Forbidden)
    );
    assert_eq!(
        fixture.read(Role::Approver, "ticket"),
        Err(Error::Forbidden)
    );
}

#[test]
fn restore_reserves_sqlite_writer_before_reading() {
    use std::time::Duration;
    let fixture = Fixture::new().unwrap();
    let peer = rusqlite::Connection::open(fixture.root().path().join("hot.db")).unwrap();
    peer.busy_timeout(Duration::ZERO).unwrap();
    let reserved = fixture.begin_restore().unwrap();
    let error = peer.execute_batch("BEGIN IMMEDIATE").unwrap_err();
    assert_eq!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy)
    );
    reserved.rollback().unwrap();
    peer.execute_batch("BEGIN IMMEDIATE; ROLLBACK;").unwrap();
}
