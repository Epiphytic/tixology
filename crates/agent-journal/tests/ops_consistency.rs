mod ops_support;

use ops_support::*;
use tixology_agent_journal::{Journal, JournalError, ops::OpsError};
use tixology_workflow::managed_events::CommandResult;

#[test]
fn duplicate_terminal_confirmation_classifies_missing_receipt_or_outbox_as_corrupt() {
    for sql in ["DELETE FROM ops_outbox", "DELETE FROM ops_receipts"] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal.db");
        let mut journal = create(&path);
        let fixture = Fixture::new(1, "terminal");
        journal.admit(policy(), fixture.admission(), NOW).unwrap();
        let effect = journal
            .claim_effect(policy(), fixture.admission(), NOW)
            .unwrap();
        let result = CommandResult::Succeeded;
        let receipt = fixture.receipt(2, result);
        journal
            .confirm_effect(&effect, &receipt, result, PROOF, NOW, |_, _, _, _| true)
            .unwrap();
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.pragma_update(None, "foreign_keys", false).unwrap();
        raw.execute(sql, []).unwrap();
        assert!(
            matches!(
                journal.confirm_effect(&effect, &receipt, result, PROOF, NOW, |_, _, _, _| true),
                Err(OpsError::Corrupt)
            ),
            "{sql}"
        );
    }
}

#[test]
fn reopen_refuses_structurally_valid_but_inconsistent_effect_and_delivery_rows() {
    for sql in [
        "DELETE FROM ops_outbox",
        "DELETE FROM ops_effect_evidence",
        "UPDATE ops_commands SET state='held', attempt=0",
        "UPDATE ops_commands SET state='pending'",
        "UPDATE ops_outbox SET state='held', attempt=0",
        "UPDATE ops_outbox SET state='acknowledged', attempt=1",
        "UPDATE ops_outbox SET state='pending', attempt=1",
        "UPDATE ops_receipts SET result='failed'",
        "UPDATE ops_outbox SET id=zeroblob(32)",
    ] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("journal.db");
        let mut journal = create(&path);
        let fixture = Fixture::new(1, "terminal");
        journal.admit(policy(), fixture.admission(), NOW).unwrap();
        let effect = journal
            .claim_effect(policy(), fixture.admission(), NOW)
            .unwrap();
        let result = CommandResult::Succeeded;
        journal
            .confirm_effect(
                &effect,
                &fixture.receipt(2, result),
                result,
                PROOF,
                NOW,
                |_, _, _, _| true,
            )
            .unwrap();
        drop(journal);
        let raw = rusqlite::Connection::open(&path).unwrap();
        raw.execute(sql, []).unwrap();
        drop(raw);
        assert!(
            matches!(
                Journal::open(&path, INSTANCE, GENERATION, 0),
                Err(JournalError::InvalidDatabase)
            ),
            "{sql}"
        );
    }
}
