mod ops_support;

use std::{fs, os::unix::fs::symlink};

use ops_support::*;
use tixology_agent_journal::{JournalError, inspect_journal};
use tixology_workflow::managed_events::CommandResult;

#[test]
fn inspection_counts_work_without_returning_private_identifiers_or_payload() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.db");
    let mut journal = create(&path);

    for sequence in [1, 3] {
        let command = Fixture::new(sequence, &format!("private-terminal-operation-{sequence}"));
        journal.admit(policy(), command.admission(), NOW).unwrap();
        let fence = journal
            .claim_effect(policy(), command.admission(), NOW)
            .unwrap();
        let result = CommandResult::Succeeded;
        let message = journal
            .confirm_effect(
                &fence,
                &command.receipt(sequence + 1, result),
                result,
                PROOF,
                NOW,
                |_, _, _, _| true,
            )
            .unwrap();
        if sequence == 3 {
            journal.claim_delivery(message).unwrap();
        }
    }
    let held = Fixture::new(5, "private-held-operation");
    journal.admit(policy(), held.admission(), NOW).unwrap();
    journal
        .claim_effect(policy(), held.admission(), NOW)
        .unwrap();
    let pending = Fixture::with_payload(6, "private-pending-operation", b"canary-payload".to_vec());
    journal.admit(policy(), pending.admission(), NOW).unwrap();
    let watermark = journal.watermark().unwrap();
    drop(journal);

    let report = inspect_journal(&path, INSTANCE, GENERATION, watermark).unwrap();
    assert_eq!(
        serde_json::to_value(&report).unwrap(),
        serde_json::json!({
            "schema_version": 1,
            "generation": GENERATION,
            "watermark": watermark,
            "pending_effects": 1,
            "held_effects": 1,
            "pending_deliveries": 1,
            "held_deliveries": 1
        })
    );
    assert!(matches!(
        inspect_journal(&path, INSTANCE, GENERATION + 1, watermark),
        Err(JournalError::Rollback)
    ));

    let raw = rusqlite::Connection::open(&path).unwrap();
    raw.execute("DELETE FROM ops_outbox", []).unwrap();
    drop(raw);
    assert!(matches!(
        inspect_journal(&path, INSTANCE, GENERATION, watermark),
        Err(JournalError::InvalidDatabase)
    ));
}

#[test]
fn inspection_rejects_symlink_database_and_sidecars_without_following_them() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.db");
    drop(create(&path));
    let alias = directory.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert!(matches!(
        inspect_journal(&alias, INSTANCE, GENERATION, 0),
        Err(JournalError::InvalidPath)
    ));

    for name in ["journal.db-wal", "journal.db-shm", "journal.db-journal"] {
        let sidecar = directory.path().join(name);
        symlink(&path, &sidecar).unwrap();
        assert!(matches!(
            inspect_journal(&path, INSTANCE, GENERATION, 0),
            Err(JournalError::InvalidPath)
        ));
        fs::remove_file(sidecar).unwrap();
    }
}

#[test]
fn inspection_rejects_oversized_offline_inputs() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.db");
    drop(create(&path));

    let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
    file.set_len(128 * 1024 * 1024 + 1).unwrap();
    assert!(matches!(
        inspect_journal(&path, INSTANCE, GENERATION, 0),
        Err(JournalError::Limit)
    ));
}
