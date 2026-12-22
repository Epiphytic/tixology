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
    fixture
        .seed("already-eligible", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    assert_eq!(plan.eligible(), 1);
    assert_eq!(plan.exclusions[&Reason::WithinGrace], 2);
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
    assert_eq!(hot_payloads(&fixture), 4);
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

#[test]
fn inactivity_boundary_and_foreground_access() {
    let fixture = Fixture::new().unwrap();
    fixture
        .seed(
            "boundary",
            &Header {
                closed_at_ms: Some(NOW_MS - 8 * 60 * 60 * 1000),
                ..header(Kind::CompletedTicket)
            },
            PRIVATE,
        )
        .unwrap();
    fixture
        .seed("never-read", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();
    fixture
        .seed("read", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();

    assert_eq!(fixture.read(Role::Reader, "read"), Ok(PRIVATE.to_vec()));
    assert_eq!(
        fixture
            .summary(Role::Reader, "never-read")
            .unwrap()
            .revision,
        3
    );
    assert_eq!(
        fixture.read(Role::OtherReader, "never-read"),
        Err(Error::Forbidden)
    );
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    assert_eq!(plan.eligible(), 1);
    assert_eq!(plan.exclusions.get(&Reason::WithinGrace), Some(&2));

    fixture.advance_to(NOW_MS + 1).unwrap();
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .eligible(),
        2
    );
}

#[test]
fn fresh_access_blocks_swap_even_after_staging() {
    let mut fixture = Fixture::new().unwrap();
    fixture
        .seed("read", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    let approval = fixture.approve(Role::Approver, &plan).unwrap();
    assert_eq!(fixture.stage(Role::Operator, &plan, 1), Ok(1));
    assert_eq!(fixture.read(Role::Reader, "read"), Ok(PRIVATE.to_vec()));
    fixture.reopen().unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Changed)
    );
    assert_eq!(hot_payloads(&fixture), 1);
}

#[test]
fn access_coverage_is_coalesced_and_uncertainty_survives_restart() {
    let mut fixture = Fixture::new().unwrap();
    fixture
        .seed("read", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();
    fixture
        .seed("unknown", &header(Kind::CompletedTicket), PRIVATE)
        .unwrap();
    fixture
        .db
        .execute(
            "UPDATE items SET access_until = NULL WHERE id = 'unknown'",
            [],
        )
        .unwrap();
    let before = fixture.db.total_changes();
    for _ in 0..100 {
        assert_eq!(fixture.read(Role::Reader, "read"), Ok(PRIVATE.to_vec()));
    }
    assert_eq!(fixture.db.total_changes() - before, 1);
    fixture.reopen().unwrap();
    fixture.advance_to(NOW_MS + ACCESS_WINDOW_MS).unwrap();
    let before = fixture.db.total_changes();
    assert_eq!(fixture.read(Role::Reader, "read"), Ok(PRIVATE.to_vec()));
    assert_eq!(fixture.db.total_changes(), before);
    fixture
        .advance_to(NOW_MS + ACCESS_WINDOW_MS + MIN_AGE_MS)
        .unwrap();
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    assert_eq!(plan.eligible(), 0);
    assert_eq!(plan.exclusions[&Reason::Unknown], 1);
    fixture
        .advance_to(NOW_MS + ACCESS_WINDOW_MS + MIN_AGE_MS + 1)
        .unwrap();
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .eligible(),
        1
    );
}

#[test]
fn scheduled_batches_require_current_bounded_approval() {
    let mut fixture = Fixture::new().unwrap();
    for id in ["scope/a", "scope/b", "other/a"] {
        fixture
            .seed(id, &header(Kind::CompletedTicket), PRIVATE)
            .unwrap();
    }
    fixture
        .seed("scope/history", &header(Kind::OldRevision), HISTORY)
        .unwrap();
    let policy = Policy {
        scope: "scope/".into(),
        batch_size: 1,
        interval_ms: 1000,
        ..Policy::default()
    };
    assert_eq!(
        fixture.configure(Role::Reader, &policy),
        Err(Error::Forbidden)
    );
    let generation = fixture.configure(Role::Operator, &policy).unwrap();
    assert_eq!(fixture.tick().unwrap(), None);
    assert_eq!(
        fixture.set_paused(Role::Operator, false),
        Err(Error::Forbidden)
    );
    assert_eq!(
        fixture.approve_policy(Role::Operator, generation, NOW_MS + 10_000),
        Err(Error::Forbidden)
    );
    fixture
        .approve_policy(Role::Approver, generation, NOW_MS + 10_000)
        .unwrap();
    assert_eq!(fixture.tick().unwrap(), None);
    assert_eq!(
        fixture.preview_policy(Role::Operator).unwrap().eligible(),
        1
    );
    assert_eq!(fixture.bucket.count(), 0);
    fixture.set_paused(Role::Operator, false).unwrap();
    let first = fixture.tick().unwrap().unwrap();
    assert_eq!((first.scanned, first.archived, first.failed), (1, 1, 0));
    fixture.reopen().unwrap();
    assert_eq!(fixture.tick().unwrap(), None);
    fixture.advance_to(NOW_MS + 1000).unwrap();
    assert_eq!(fixture.tick().unwrap().unwrap().archived, 1);
    fixture.advance_to(NOW_MS + 2000).unwrap();
    assert_eq!(
        fixture.tick().unwrap().unwrap().exclusions[&Reason::OpenOrCurrent],
        1
    );
    assert_eq!(fixture.bucket.count(), 2);
    fixture.revoke_policy(Role::Approver).unwrap();
    fixture.advance_to(NOW_MS + 3000).unwrap();
    assert_eq!(fixture.tick().unwrap(), None);
    assert_eq!(
        fixture.set_paused(Role::Operator, false),
        Err(Error::Forbidden)
    );
    assert_eq!(
        fixture.configure(Role::Operator, &policy).unwrap(),
        generation + 2
    );
    assert_eq!(
        fixture.approve_policy(Role::Approver, generation, NOW_MS + 10_000),
        Err(Error::Changed)
    );
}

#[test]
fn partial_batch_manifest_restores_only_swapped_payloads() {
    let mut fixture = Fixture::new().unwrap();
    for id in ["scope/a", "scope/b"] {
        fixture
            .seed(id, &header(Kind::CompletedTicket), PRIVATE)
            .unwrap();
    }
    let generation = fixture
        .configure(
            Role::Operator,
            &Policy {
                scope: "scope/".into(),
                ..Policy::default()
            },
        )
        .unwrap();
    fixture
        .approve_policy(Role::Approver, generation, NOW_MS + 1000)
        .unwrap();
    fixture.set_paused(Role::Operator, false).unwrap();
    let preview = fixture.preview_policy(Role::Operator).unwrap();
    // An invalid existing object for A must never replace A's hot payload.
    fs::write(fixture.cold_path(&preview, "scope/a").unwrap(), b"bad").unwrap();
    let report = fixture.tick().unwrap().unwrap();
    assert_eq!((report.archived, report.failed), (1, 1));
    let manifest = fixture
        .load_plan(Role::Operator, report.manifest.unwrap())
        .unwrap();
    assert_eq!(manifest.eligible(), 1);
    // A later revision of A must not block recovery of B.
    let mut reopened = header(Kind::OpenTicket);
    reopened.revision += 1;
    fixture
        .db
        .execute(
            "UPDATE items SET header = ?1 WHERE id = 'scope/a'",
            [serde_json::to_vec(&reopened).unwrap()],
        )
        .unwrap();
    assert_eq!(fixture.restore(Role::Operator, &manifest), Ok(1));
    assert_eq!(hot_payloads(&fixture), 2);
}

#[test]
fn reopening_and_recompletion_break_the_staged_snapshot() {
    let mut fixture = Fixture::new().unwrap();
    let mut entry = header(Kind::CompletedTicket);
    fixture.seed("ticket", &entry, PRIVATE).unwrap();
    let plan = fixture.dry_run(Role::Operator, Tariff::default()).unwrap();
    let approval = fixture.approve(Role::Approver, &plan).unwrap();
    fixture.stage(Role::Operator, &plan, 1).unwrap();
    entry.kind = Kind::OpenTicket;
    entry.revision += 1;
    fixture
        .db
        .execute(
            "UPDATE items SET header = ?1 WHERE id = 'ticket'",
            [serde_json::to_vec(&entry).unwrap()],
        )
        .unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Changed)
    );

    entry.kind = Kind::CompletedTicket;
    entry.closed_at_ms = Some(NOW_MS);
    fixture
        .db
        .execute(
            "UPDATE items SET header = ?1 WHERE id = 'ticket'",
            [serde_json::to_vec(&entry).unwrap()],
        )
        .unwrap();
    assert_eq!(
        fixture.compact(Role::Operator, &plan, &approval),
        Err(Error::Changed)
    );
    fixture.advance_to(NOW_MS + MIN_AGE_MS).unwrap();
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .eligible(),
        0
    );
    fixture.advance_to(NOW_MS + MIN_AGE_MS + 1).unwrap();
    assert_eq!(
        fixture
            .dry_run(Role::Operator, Tariff::default())
            .unwrap()
            .eligible(),
        1
    );
}

#[test]
#[ignore = "requires an explicitly selected local Miniflare installation"]
fn scheduled_archive_recovers_from_isolated_r2() {
    let keys = crate::object_store::Keys::fixture().unwrap();
    let manifest;
    let root;
    {
        let fixture = Fixture::create_r2(&keys).unwrap();
        fixture
            .seed("scope/a", &header(Kind::CompletedTicket), PRIVATE)
            .unwrap();
        let generation = fixture
            .configure(
                Role::Operator,
                &Policy {
                    scope: "scope/".into(),
                    ..Policy::default()
                },
            )
            .unwrap();
        fixture
            .approve_policy(Role::Approver, generation, NOW_MS + 1000)
            .unwrap();
        fixture.set_paused(Role::Operator, false).unwrap();
        let result = fixture.tick().unwrap().unwrap();
        assert_eq!((result.archived, result.failed), (1, 0));
        manifest = result.manifest.unwrap();
        let plan = fixture.load_plan(Role::Operator, manifest).unwrap();
        let object = plan.object("scope/a");
        let envelope = fixture.bucket.raw_r2(object).unwrap();
        assert_eq!(
            envelope.len(),
            PRIVATE.len() + crate::object_store::OVERHEAD
        );
        assert!(
            !envelope
                .windows(PRIVATE.len())
                .any(|window| window == PRIVATE)
        );
        fixture.bucket.put_exact(object, PRIVATE).unwrap();
        assert_eq!(fixture.bucket.raw_r2(object).unwrap(), envelope);
        assert_eq!(
            fixture.bucket.put_exact(object, b"wrong bytes"),
            Err(Error::Integrity)
        );
        assert_eq!(fixture.bucket.raw_r2(object).unwrap(), envelope);
        root = fixture.root();
    }

    let wrong =
        Fixture::open_r2(root.clone(), &crate::object_store::Keys::fixture().unwrap()).unwrap();
    assert_eq!(wrong.read(Role::Reader, "scope/a"), Err(Error::Integrity));
    assert_eq!(hot_payloads(&wrong), 0);
    assert!(matches!(
        wrong.load_plan(Role::Operator, manifest),
        Err(Error::Integrity)
    ));
    drop(wrong);

    let mut recovered = Fixture::open_r2(root, &keys).unwrap();
    assert_eq!(
        recovered.read(Role::OtherReader, "scope/a"),
        Err(Error::Forbidden)
    );
    assert_eq!(
        recovered.read(Role::Reader, "scope/a"),
        Ok(PRIVATE.to_vec())
    );
    let plan = recovered.load_plan(Role::Operator, manifest).unwrap();
    recovered
        .db
        .execute_batch(
            "CREATE TRIGGER reject_restore BEFORE UPDATE OF body ON items
        WHEN NEW.body IS NOT NULL BEGIN SELECT RAISE(ABORT, 'fixture restore interruption'); END;",
        )
        .unwrap();
    assert_eq!(
        recovered.restore(Role::Operator, &plan),
        Err(Error::Storage)
    );
    assert_eq!(hot_payloads(&recovered), 0);
    recovered
        .db
        .execute_batch("DROP TRIGGER reject_restore;")
        .unwrap();
    assert_eq!(recovered.restore(Role::Operator, &plan), Ok(1));
    assert_eq!(
        recovered.set_paused(Role::Operator, false),
        Err(Error::Forbidden)
    );
    assert_eq!(recovered.restore(Role::Operator, &plan), Ok(0));
    assert_eq!(
        recovered.read(Role::Reader, "scope/a"),
        Ok(PRIVATE.to_vec())
    );
    assert_eq!(hot_payloads(&recovered), 1);
}

#[test]
#[ignore = "requires an explicitly selected local Miniflare installation"]
fn profile_max_scheduled_batch_on_both_backends() {
    use std::time::Instant;

    const BATCH: usize = 64;
    let keys = crate::object_store::Keys::fixture().unwrap();
    let body = vec![42; 4096];
    for (backend, fixture) in [
        ("directory", Fixture::create(&keys)),
        ("workerd", Fixture::create_r2(&keys)),
    ] {
        let fixture = fixture.unwrap();
        for index in 0..=BATCH {
            fixture
                .seed(
                    &format!("scope/{index:03}"),
                    &header(Kind::CompletedTicket),
                    &body,
                )
                .unwrap();
        }
        let generation = fixture
            .configure(
                Role::Operator,
                &Policy {
                    scope: "scope/".into(),
                    batch_size: BATCH as u32,
                    interval_ms: 1_000,
                    ..Policy::default()
                },
            )
            .unwrap();
        fixture
            .approve_policy(Role::Approver, generation, NOW_MS + 10_000)
            .unwrap();
        fixture.set_paused(Role::Operator, false).unwrap();

        let pragmas = |name: &str| -> i64 {
            fixture
                .db
                .pragma_query_value(None, name, |row| row.get(0))
                .unwrap()
        };
        let storage = || {
            (
                pragmas("page_size") * pragmas("page_count"),
                pragmas("page_size") * pragmas("freelist_count"),
            )
        };
        let schema_count = |kind: &str| -> i64 {
            fixture
                .db
                .query_row(
                    "SELECT count(*) FROM sqlite_schema WHERE type = ?1",
                    [kind],
                    |row| row.get(0),
                )
                .unwrap()
        };
        let seeded = storage();
        let before = fixture.db.total_changes();
        let start = Instant::now();
        for _ in 0..100 {
            assert_eq!(fixture.read(Role::Reader, "scope/000"), Ok(body.clone()));
        }
        let access = start.elapsed();
        let access_writes = fixture.db.total_changes() - before;
        assert_eq!(access_writes, 1);
        let after_access = storage();
        let before = fixture.db.total_changes();
        let plan = fixture.preview_policy(Role::Operator).unwrap();
        assert_eq!(fixture.db.total_changes(), before);
        assert_eq!(plan.eligible(), BATCH - 1);
        assert_eq!(plan.exclusions[&Reason::WithinGrace], 1);
        let start = Instant::now();
        let report = fixture.tick().unwrap().unwrap();
        let batch = start.elapsed();
        let archive_writes = fixture.db.total_changes() - before;
        assert_eq!(
            (
                report.scanned,
                report.archived,
                report.failed,
                report.changed
            ),
            (BATCH, BATCH - 1, 0, 0)
        );
        assert_eq!(archive_writes, (BATCH + 1) as u64);
        let after_batch = storage();
        assert!(fixture.tick().unwrap().is_none());
        fixture.advance_to(NOW_MS + 1_000).unwrap();
        let resumed = fixture.tick().unwrap().unwrap();
        assert_eq!(
            (resumed.scanned, resumed.archived, resumed.failed),
            (1, 1, 0)
        );
        eprintln!(
            "backend={backend} reads=100 access_row_changes={access_writes} access={access:?} scanned={} archived={} changed={} failures={} exclusions={:?} batch_row_changes={archive_writes} batch={batch:?} ciphertext_bytes={} sqlite_allocated_free_bytes_seeded={seeded:?} after_access={after_access:?} after_batch={after_batch:?} indexes={} triggers={}",
            report.scanned,
            report.archived,
            report.changed,
            report.failed,
            report.exclusions,
            plan.estimate.encrypted_bytes,
            schema_count("index"),
            schema_count("trigger")
        );
    }
}

#[test]
fn interrupted_scheduled_swap_retries_with_existing_verified_objects() {
    let mut fixture = Fixture::new().unwrap();
    for id in ["scope/a", "scope/b"] {
        fixture
            .seed(id, &header(Kind::CompletedTicket), PRIVATE)
            .unwrap();
    }
    let generation = fixture
        .configure(
            Role::Operator,
            &Policy {
                scope: "scope/".into(),
                ..Policy::default()
            },
        )
        .unwrap();
    fixture
        .approve_policy(Role::Approver, generation, NOW_MS + 10_000)
        .unwrap();
    fixture.set_paused(Role::Operator, false).unwrap();
    fixture
        .db
        .execute_batch(
            "CREATE TRIGGER interrupt_batch BEFORE INSERT ON manifests
        BEGIN SELECT RAISE(ABORT, 'interrupted batch'); END;",
        )
        .unwrap();
    assert_eq!(fixture.tick(), Err(Error::Storage));
    assert_eq!(hot_payloads(&fixture), 2);
    assert_eq!(fixture.bucket.count(), 2);
    fixture.reopen().unwrap();
    fixture
        .db
        .execute_batch("DROP TRIGGER interrupt_batch;")
        .unwrap();
    let retry = fixture.tick().unwrap().unwrap();
    assert_eq!((retry.archived, retry.failed), (2, 0));
    assert_eq!(hot_payloads(&fixture), 0);
    assert_eq!(fixture.bucket.count(), 2);
    assert_eq!(fixture.tick().unwrap(), None);
}

#[test]
fn failed_swap_does_not_starve_later_rows_and_restore_revokes_approval() {
    let mut fixture = Fixture::new().unwrap();
    for id in ["scope/a", "scope/b"] {
        fixture
            .seed(id, &header(Kind::CompletedTicket), PRIVATE)
            .unwrap();
    }
    let generation = fixture
        .configure(
            Role::Operator,
            &Policy {
                scope: "scope/".into(),
                batch_size: 1,
                interval_ms: 1000,
                ..Policy::default()
            },
        )
        .unwrap();
    fixture
        .approve_policy(Role::Approver, generation, NOW_MS + 10_000)
        .unwrap();
    fixture.set_paused(Role::Operator, false).unwrap();
    fixture
        .db
        .execute_batch(
            "CREATE TRIGGER reject_first AFTER UPDATE OF body ON items
         WHEN OLD.id = 'scope/a' AND NEW.body IS NULL
         BEGIN SELECT RAISE(FAIL, 'rejected row'); END;",
        )
        .unwrap();
    let failed = fixture.tick().unwrap().unwrap();
    assert_eq!(
        (failed.archived, failed.failed, failed.manifest),
        (0, 1, None)
    );
    assert_eq!(hot_payloads(&fixture), 2);
    fixture.advance_to(NOW_MS + 1000).unwrap();
    let next = fixture.tick().unwrap().unwrap();
    assert_eq!((next.archived, next.failed), (1, 0));
    let manifest = fixture
        .load_plan(Role::Operator, next.manifest.unwrap())
        .unwrap();

    assert_eq!(fixture.restore(Role::Operator, &manifest), Ok(1));
    assert_eq!(
        fixture.set_paused(Role::Operator, false),
        Err(Error::Forbidden)
    );
    assert_eq!(
        fixture.approve_policy(Role::Approver, generation, NOW_MS + 10_000),
        Err(Error::Changed)
    );
    fixture
        .approve_policy(Role::Approver, generation + 1, NOW_MS + 10_000)
        .unwrap();
    assert_eq!(fixture.set_paused(Role::Operator, false), Ok(()));
}
