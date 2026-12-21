use super::*;
use human_work::Estimate;
use serde_json::json;

fn accepted(work: Value) -> bool {
    let patch = json!({"human_work":work});
    validate_patch(&Value::Null, patch.as_object().unwrap()).is_ok()
}
fn base() -> Value {
    json!({"version":1,"provenance":"estimated"})
}

#[test]
fn human_work_supports_explicit_unknowns_and_zero_independently() {
    let mut work = base();
    work["relative_reward"] = json!(0);
    work["emotional_cost"] = Value::Null;
    assert!(accepted(work.clone()));
    let document = json!({"ticket_schema_version":1,"human_work":work});
    let Some(Field::HumanWork(work)) = read(&document, "human_work") else {
        panic!("typed task estimate missing")
    };
    assert_eq!(work.relative_reward, Estimate::Known(0));
    assert_eq!(work.emotional_cost, Estimate::Unknown);
    assert_eq!(work.social_effort, Estimate::Missing);
    assert!(matches!(
        read(&json!({}), "human_work"),
        Some(Field::Missing)
    ));
}

#[test]
fn human_work_ranges_and_provenance_are_strict() {
    for (key, min) in [
        ("difficulty", 1),
        ("cognitive_demand", 1),
        ("physical_effort", 0),
        ("social_effort", 0),
        ("activation_cost", 0),
        ("emotional_cost", 0),
        ("relative_reward", 0),
    ] {
        for n in [-1, 0, 1, 10, 11] {
            let mut work = base();
            work[key] = json!(n);
            assert_eq!(accepted(work), (min..=10).contains(&n));
        }
    }
    for input in [
        Value::Null,
        json!({"version":1}),
        json!({"version":2,"provenance":"estimated"}),
        json!({"version":1,"provenance":"estimated","personal_state":"private"}),
    ] {
        assert!(!accepted(input));
    }
}

#[test]
fn human_work_checks_time_and_money_without_treating_return_as_cost() {
    let mut work = base();
    let money = json!({"amount_minor":0,"currency":"CAD","timing":"2027-01-01T00:00:00Z","confidence_percent":0});
    work["monetary_cost"] = money.clone();
    work["expected_return"] = money;
    work["expected_return"]["amount_minor"] = json!(5000);
    work["earliest_start"] = json!("2027-01-01T11:00:00+02:00");
    work["hard_deadline"] = json!("2027-01-01T10:00:00Z");
    work["duration_minutes"] = json!(30);
    work["minimum_session_minutes"] = json!(30);
    work["recurrence"] = json!({"unit":"week","interval":2});
    assert!(accepted(work.clone()));
    for (path, bad) in [
        ("/monetary_cost/currency", json!("usd")),
        ("/expected_return/amount_minor", json!(0.1)),
        ("/expected_return/confidence_percent", json!(101)),
        ("/monetary_cost/timing", json!("2027-01-01")),
        ("/hard_deadline", json!("2027-01-01T08:59:00Z")),
        ("/earliest_start", json!("2027-01-01T09:00:00")),
        ("/minimum_session_minutes", json!(31)),
        ("/recurrence/interval", json!(0)),
    ] {
        let mut invalid = work.clone();
        *invalid.pointer_mut(path).unwrap() = bad;
        assert!(!accepted(invalid), "{path}");
    }
}

#[test]
fn human_work_preserves_legacy_and_checks_tags_and_setup() {
    let old = json!({"human_work":{"version":0}});
    assert!(human_work::validate(&old, Some(&old)).is_ok());
    assert!(human_work::validate(&old, None).is_err());
    assert!(matches!(
        read(&old, "human_work"),
        Some(Field::Malformed(_))
    ));
    let mut work = base();
    work["context"] = json!(["desk"]);
    work["required_skills"] = json!(["rust"]);
    work["delay_consequences"] = json!(["missed_cutoff"]);
    work["setup_minutes"] = json!(0);
    work["interruptibility"] = json!(false);
    assert!(accepted(work.clone()));
    for (field, value) in [
        ("context", json!(["my private state"])),
        ("required_skills", json!(vec!["tag"; 33])),
        ("delay_consequences", json!("free text")),
        ("setup_minutes", json!(525601)),
        ("interruptibility", json!(1)),
    ] {
        let mut bad = work.clone();
        bad[field] = value;
        assert!(!accepted(bad));
    }
}

#[test]
fn human_work_cannot_be_hidden_by_schema_changes() {
    let document = json!({"human_work":base()});
    let hidden = json!({"ticket_schema_version":2,"human_work":base()});
    assert!(human_work::validate(&hidden, None).is_err());
    assert!(human_work::validate(&hidden, Some(&document)).is_err());
    assert!(human_work::validate(&hidden, Some(&hidden)).is_ok());
    assert!(validate_patch(&document, hidden.as_object().unwrap()).is_err());
    assert!(validate_patch(&hidden, document.as_object().unwrap()).is_err());
}

#[test]
fn human_work_unknown_bounds_do_not_turn_into_zero() {
    let mut work = base();
    work["minimum_session_minutes"] = json!(20);
    work["duration_minutes"] = Value::Null;
    work["earliest_start"] = json!("2027-01-01T12:00:00Z");
    work["soft_deadline"] = Value::Null;
    work["hard_deadline"] = Value::Null;
    assert!(accepted(work.clone()));
    work["hard_deadline"] = json!("2027-01-01T11:00:00Z");
    assert!(!accepted(work));
}
