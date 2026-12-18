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

#[test]
fn restarted_host_pages_pending_and_held_intents_without_volatile_fences() {
    use tixology_agent_journal::ops::MAX_RECOVERY_PAGE;

    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("journal.db");
    let mut journal = create(&path);
    let first = Fixture::new(1, "operation-1");
    let second = Fixture::new(2, "operation-2");
    let third = Fixture::new(3, "operation-3");
    for fixture in [&first, &second, &third] {
        journal.admit(policy(), fixture.admission(), NOW).unwrap();
    }
    journal
        .claim_effect(policy(), first.admission(), NOW)
        .unwrap();
    let done = journal
        .claim_effect(policy(), third.admission(), NOW)
        .unwrap();
    let result = CommandResult::Succeeded;
    journal
        .confirm_effect(
            &done,
            &third.receipt(4, result),
            result,
            PROOF,
            NOW,
            |_, _, _, _| true,
        )
        .unwrap();
    drop(journal);

    let mut journal = open(&path);
    let first_page = journal.unfinished_effects(0, 1).unwrap();
    assert_eq!(first_page.len(), 1);
    assert_eq!(first_page[0].envelope, first.command);
    assert_eq!(first_page[0].status, EffectStatus::Held);
    assert_eq!(first_page[0].attempt, 1);
    let rest = journal
        .unfinished_effects(first_page[0].envelope.sequence, MAX_RECOVERY_PAGE)
        .unwrap();
    assert_eq!(rest.len(), 1);
    assert_eq!(rest[0].envelope, second.command);
    assert_eq!(rest[0].status, EffectStatus::Pending);
    assert_eq!(rest[0].attempt, 0);
    assert!(journal.unfinished_effects(2, 1).unwrap().is_empty());
    assert!(matches!(
        journal.unfinished_effects(0, MAX_RECOVERY_PAGE + 1),
        Err(OpsError::Limit)
    ));
}

#[test]
#[ignore = "opt-in release p99 profile with durable local SQLite WAL"]
fn profile_lifecycle_p99() {
    use std::time::Instant;
    use tixology_agent_journal::ops::MAX_RECORDS;

    for (commands, bytes) in [(16, 512), (MAX_RECORDS / 2, 65_536)] {
        let directory = tempfile::tempdir().unwrap();
        let mut journal = create(&directory.path().join("journal.db"));
        let mut samples = Vec::with_capacity(commands);
        for index in 0..commands {
            let sequence = (index * 2 + 1) as u64;
            let fixture =
                Fixture::with_payload(sequence, &format!("profile-{index}"), vec![31; bytes]);
            let result = CommandResult::Succeeded;
            let receipt = fixture.receipt(sequence + 1, result);
            let timer = Instant::now();
            journal.admit(policy(), fixture.admission(), NOW).unwrap();
            let effect = journal
                .claim_effect(policy(), fixture.admission(), NOW)
                .unwrap();
            let message = journal
                .confirm_effect(&effect, &receipt, result, PROOF, NOW, |_, _, _, _| true)
                .unwrap();
            let delivery = journal.claim_delivery(message).unwrap();
            journal
                .reconcile_delivery(
                    &delivery,
                    DeliveryVerdict::Acknowledged,
                    PROOF,
                    |_, _, _| true,
                )
                .unwrap();
            samples.push(timer.elapsed());
        }
        let over = Fixture::new((commands * 2 + 1) as u64, "capacity-check");
        if commands == MAX_RECORDS / 2 {
            assert!(journal.admit(policy(), over.admission(), NOW).is_err());
        }
        samples.sort_unstable();
        let p99 = samples[(samples.len() * 99).div_ceil(100) - 1];
        let p50 = samples[samples.len() / 2];
        eprintln!(
            "{commands} lifecycle operations, {bytes} byte command payload, p50={p50:?}, p99={p99:?}"
        );
    }
}

#[test]
fn exhausted_delivery_is_visible_but_cannot_be_claimed_after_restart() {
    use tixology_agent_journal::ops::{MAX_ATTEMPTS, MAX_RECOVERY_PAGE};
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("journal.db");
    let mut journal = create(&path);
    let fixture = Fixture::new(1, "exhausted-delivery");
    journal.admit(policy(), fixture.admission(), NOW).unwrap();
    let effect = journal
        .claim_effect(policy(), fixture.admission(), NOW)
        .unwrap();
    let result = CommandResult::Succeeded;
    let receipt = fixture.receipt(2, result);
    let id = journal
        .confirm_effect(&effect, &receipt, result, PROOF, NOW, |_, _, _, _| true)
        .unwrap();
    for attempt in 1..=MAX_ATTEMPTS {
        let delivery = journal.claim_delivery(id).unwrap();
        assert_eq!(delivery.attempt(), attempt);
        journal
            .reconcile_delivery(&delivery, DeliveryVerdict::Absent, PROOF, |_, _, _| true)
            .unwrap();
    }
    drop(journal);

    let mut journal = open(&path);
    assert_eq!(journal.next_pending_delivery().unwrap(), None);
    assert_eq!(journal.next_held_delivery().unwrap(), None);
    let exhausted = journal.exhausted_deliveries(0, 1).unwrap();
    assert_eq!(exhausted.len(), 1);
    assert_eq!(exhausted[0].id, id);
    assert_eq!(exhausted[0].receipt, receipt);
    assert!(journal.exhausted_deliveries(2, 1).unwrap().is_empty());
    assert!(matches!(
        journal.exhausted_deliveries(0, MAX_RECOVERY_PAGE + 1),
        Err(OpsError::Limit)
    ));
    assert!(matches!(journal.claim_delivery(id), Err(OpsError::Limit)));
}
