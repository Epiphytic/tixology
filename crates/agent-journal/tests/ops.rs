mod ops_support;

use std::sync::{Arc, Barrier};

use ops_support::*;
use tixology_agent_journal::{
    Journal, JournalError,
    ops::{DeliveryVerdict, EffectStatus, OpsError},
};
use tixology_workflow::managed_events::{CommandResult, RecordOutcome};

#[test]
fn claims_hold_unknown_effects_and_require_exact_attempt_reconciliation() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.db");
    let mut journal = create(&path);
    let fixture = Fixture::new(1, "operation-1");
    assert_eq!(
        journal.admit(policy(), fixture.admission(), NOW).unwrap(),
        RecordOutcome::Recorded
    );
    assert_eq!(
        journal.admit(policy(), fixture.admission(), NOW).unwrap(),
        RecordOutcome::Duplicate
    );
    assert!(matches!(
        journal.admit(policy(), fixture.admission(), END),
        Err(OpsError::Expired)
    ));
    assert_eq!(journal.effect_status(1).unwrap(), EffectStatus::Pending);
    let first = journal
        .claim_effect(policy(), fixture.admission(), NOW)
        .unwrap();
    drop(journal);

    let mut journal = open(&path);
    assert!(matches!(
        journal.claim_effect(policy(), fixture.admission(), NOW),
        Err(OpsError::Held)
    ));
    assert!(matches!(
        journal.reconcile_effect(&first, PROOF, |_, _| false),
        Err(OpsError::Evidence)
    ));
    journal
        .reconcile_effect(&first, PROOF, |fence, evidence| {
            fence.attempt() == 1 && evidence == PROOF
        })
        .unwrap();
    let second = journal
        .claim_effect(policy(), fixture.admission(), NOW)
        .unwrap();
    assert_eq!(second.attempt(), 2);
    assert!(matches!(
        journal.reconcile_effect(&first, PROOF, |_, _| true),
        Err(OpsError::StaleAttempt)
    ));

    let result = CommandResult::Succeeded;
    let receipt = fixture.receipt(2, result);
    let message = journal
        .confirm_effect(&second, &receipt, result, PROOF, NOW, |_, _, _, _| true)
        .unwrap();
    assert_eq!(
        journal
            .confirm_effect(&second, &receipt, result, PROOF, NOW, |_, _, _, _| true)
            .unwrap(),
        message
    );
    assert_eq!(journal.effect_status(1).unwrap(), EffectStatus::Terminal);
    drop(journal);

    let mut journal = open(&path);
    let delivery = journal.claim_delivery(message).unwrap();
    assert_eq!(delivery.message_id(), message);
    assert!(matches!(
        journal.claim_delivery(message),
        Err(OpsError::Held)
    ));
    journal
        .reconcile_delivery(&delivery, DeliveryVerdict::Absent, PROOF, |_, _, _| true)
        .unwrap();
    let retry = journal.claim_delivery(message).unwrap();
    assert_eq!(retry.message_id(), delivery.message_id());
    assert!(matches!(
        journal.reconcile_delivery(
            &delivery,
            DeliveryVerdict::Acknowledged,
            PROOF,
            |_, _, _| true
        ),
        Err(OpsError::StaleAttempt)
    ));
    journal
        .reconcile_delivery(&retry, DeliveryVerdict::Acknowledged, PROOF, |_, _, _| true)
        .unwrap();
    assert!(matches!(
        journal.claim_delivery(message),
        Err(OpsError::Terminal)
    ));
}

#[test]
fn live_revocation_denies_duplicates_and_fresh_claims_after_restart() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.db");
    let mut journal = create(&path);
    let fixture = Fixture::new(1, "operation-1");
    journal.admit(policy(), fixture.admission(), NOW).unwrap();
    journal
        .revoke_grant(policy(), fixture.grants[0].grant.digest().unwrap())
        .unwrap();
    drop(journal);
    let mut journal = open(&path);
    assert!(matches!(
        journal.admit(policy(), fixture.admission(), NOW),
        Err(OpsError::Authority(_))
    ));
    assert!(matches!(
        journal.claim_effect(policy(), fixture.admission(), NOW),
        Err(OpsError::Authority(_))
    ));
    assert_eq!(journal.effect_status(1).unwrap(), EffectStatus::Pending);
}

#[test]
fn two_connections_race_and_only_one_may_launch() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.db");
    let mut journal = create(&path);
    let fixture = Fixture::new(1, "operation-1");
    journal.admit(policy(), fixture.admission(), NOW).unwrap();
    drop(journal);
    let barrier = Arc::new(Barrier::new(2));
    let answers = std::thread::scope(|scope| {
        let racers: Vec<_> = (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let fixture = &fixture;
                let path = &path;
                scope.spawn(move || {
                    barrier.wait();
                    for _ in 0..200 {
                        match Journal::open(path, INSTANCE, GENERATION, 0) {
                            Ok(mut journal) => {
                                match journal.claim_effect(policy(), fixture.admission(), NOW) {
                                    Err(OpsError::Store(JournalError::Busy)) => {}
                                    completed => return completed,
                                }
                            }
                            Err(JournalError::Busy) => {}
                            Err(error) => return Err(OpsError::Store(error)),
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(OpsError::Store(JournalError::Busy))
                })
            })
            .collect();
        racers
            .into_iter()
            .map(|racer| racer.join().unwrap())
            .collect::<Vec<_>>()
    });
    assert_eq!(answers.iter().filter(|answer| answer.is_ok()).count(), 1);
    assert_eq!(
        answers
            .iter()
            .filter(|answer| matches!(answer, Err(OpsError::Held)))
            .count(),
        1
    );
}
