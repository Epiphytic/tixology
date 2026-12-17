use serde_json::{Value, json};
use tixology_domain::ticket_fields::{Field, Schema, TicketKind, read, schema};

#[test]
fn known_ticket_kinds_share_the_legacy_field_name() {
    for (kind, expected) in [
        ("bug", TicketKind::Bug),
        ("feature", TicketKind::Feature),
        ("task", TicketKind::Task),
        ("epic", TicketKind::Epic),
        ("chore", TicketKind::Chore),
        ("investigation", TicketKind::Investigation),
        ("decision", TicketKind::Decision),
    ] {
        let document = json!({"issue_type":kind, "acceptance_criteria":"Use existing prose"});
        assert_eq!(schema(&document), Schema::Legacy);
        assert_eq!(read(&document, "issue_type"), Some(Field::Kind(expected)));
        assert_eq!(
            read(&document, "acceptance_criteria"),
            Some(Field::Text("Use existing prose"))
        );
    }
}

#[test]
fn readers_distinguish_missing_values_malformed_values_and_unknown_versions() {
    let document = json!({
        "ticket_schema_version":1,
        "issue_type":"Bug",
        "files":["a",1],
        "required_skills":null,
        "actual_behavior":"",
        "due_date":"2026-02-30",
        "defer_until":1770000000,
        "extension":[{"value":7}]
    });
    assert_eq!(schema(&document), Schema::V1);
    for key in [
        "issue_type",
        "files",
        "required_skills",
        "due_date",
        "defer_until",
    ] {
        assert_eq!(read(&document, key), Some(Field::Malformed(&document[key])));
    }
    assert_eq!(read(&document, "actual_behavior"), Some(Field::Text("")));
    assert_eq!(read(&document, "expected_behavior"), Some(Field::Missing));
    assert_eq!(read(&document, "extension"), None);
    assert_eq!(schema(&json!(["value"])), Schema::NonObject);
    for version in [json!(2), json!("1"), Value::Null, json!(1.0)] {
        let future = json!({"ticket_schema_version":version,"issue_type":"task"});
        assert_eq!(schema(&future), Schema::Unsupported(&version));
        assert_eq!(read(&future, "issue_type"), None);
    }
}

#[test]
fn typed_values_keep_document_representation_and_reuse_external_references() {
    let document = json!({
        "ticket_schema_version":1,
        "acceptance_criteria":["Check the saved result"],
        "files":["src/lib.rs"],
        "defer_until":"2026-12-15T10:00:00-08:00",
        "due_date":"2026-12-16",
        "externalReferences":[{"relation":"references","target":"urn:example:source","label":"Source"}]
    });
    let before = document.clone();
    assert_eq!(
        read(&document, "acceptance_criteria"),
        Some(Field::Items(vec!["Check the saved result"]))
    );
    assert_eq!(
        read(&document, "files"),
        Some(Field::Items(vec!["src/lib.rs"]))
    );
    assert!(
        matches!(read(&document, "defer_until"), Some(Field::Timestamp(value)) if value.offset().local_minus_utc() == -28800)
    );
    assert!(
        matches!(read(&document, "due_date"), Some(Field::Date(value)) if value.to_string() == "2026-12-16")
    );
    assert!(
        matches!(read(&document, "externalReferences"), Some(Field::ExternalReferences(refs)) if refs.len() == 1)
    );
    let invalid = json!({"externalReferences":[{"relation":"references","target":"not-an-iri","label":"Source"}]});
    assert_eq!(
        read(&invalid, "externalReferences"),
        Some(Field::Malformed(&invalid["externalReferences"]))
    );
    assert_eq!(document, before);
}

#[test]
fn execution_requirements_are_optional_typed_ticket_fields() {
    for version in [json!({}), json!({"ticket_schema_version": 1})] {
        assert_eq!(
            read(&version, "execution_requirements"),
            Some(Field::Missing)
        );
        let mut document = version.clone();
        document["execution_requirements"] = json!({
            "llm": ["opus", "gpt-6"],
            "host.os": "macos",
            "project.renderer": "metal"
        });
        let value = &document["execution_requirements"];
        assert!(!matches!(
            read(&document, "execution_requirements"),
            None | Some(Field::Malformed(_))
        ));
        assert_eq!(document["execution_requirements"], *value);
        document["execution_requirements"] = json!({"llm": []});
        assert_eq!(
            read(&document, "execution_requirements"),
            Some(Field::Malformed(&document["execution_requirements"]))
        );
    }
}

#[test]
fn requirements_match_all_keys_with_any_explicit_value_and_report_mismatches() {
    use tixology::execution_capabilities::{
        ExecutionRequirements, MismatchReason, WorkerCapabilities,
    };

    let fields =
        json!({"llm":["opus","gpt-6"],"sandbox":"workspace-write","project.renderer":"metal"});
    let requirements: ExecutionRequirements = serde_json::from_value(fields.clone()).unwrap();
    assert_eq!(serde_json::to_value(&requirements).unwrap(), fields);
    let capabilities: WorkerCapabilities = serde_json::from_value(json!({
        "llm":"gpt-6","sandbox":["workspace-write","read-only"],"project.renderer":"metal","network":"restricted"
    })).unwrap();
    assert!(requirements.matches(&capabilities));
    assert!(ExecutionRequirements::default().matches(&WorkerCapabilities::default()));

    let partial: WorkerCapabilities = serde_json::from_value(json!({
        "llm":"gpt-6", "sandbox":"WORKSPACE-WRITE"
    }))
    .unwrap();
    assert!(!requirements.matches(&partial));
    assert_eq!(
        requirements
            .mismatches(&partial)
            .map(|item| (item.key, item.reason))
            .collect::<Vec<_>>(),
        [
            ("project.renderer", MismatchReason::Missing),
            ("sandbox", MismatchReason::NoMatchingValue)
        ]
    );

    for value in [
        json!(null),
        json!([]),
        json!({"": "value"}),
        json!({"test":[]}),
        json!({"test":null}),
        json!({"test":{"enabled":true}}),
        json!({"test":true}),
        json!({"test":" "}),
        json!({"test":"https://private.host/secret"}),
        json!({"test":"a".repeat(65)}),
        json!({"test":vec!["value";17]}),
        Value::Object(
            (0..33)
                .map(|item| (format!("key-{item}"), json!("value")))
                .collect(),
        ),
    ] {
        assert!(
            serde_json::from_value::<ExecutionRequirements>(value.clone()).is_err(),
            "{value}"
        );
        assert!(
            serde_json::from_value::<WorkerCapabilities>(value.clone()).is_err(),
            "{value}"
        );
    }
}

#[test]
#[ignore = "run explicitly to profile capability matching"]
fn profile_execution_capability_matching() {
    use std::{hint::black_box, time::Instant};
    use tixology::execution_capabilities::{
        ExecutionRequirements, MAX_ALTERNATIVES, MAX_KEYS, MAX_LABEL_BYTES, WorkerCapabilities,
    };

    const ITERATIONS: usize = 250_000;
    for (key_count, alternative_count, label_bytes) in
        [(5, 2, 16), (MAX_KEYS, MAX_ALTERNATIVES, MAX_LABEL_BYTES)]
    {
        let make_map = |offset| {
            Value::Object(
                (0..key_count)
                    .map(|key| {
                        let alternatives: Vec<_> = (offset..offset + alternative_count)
                            .map(|value| format!("{value:0label_bytes$}"))
                            .collect();
                        (format!("key-{key}"), json!(alternatives))
                    })
                    .collect(),
            )
        };
        let requirements: ExecutionRequirements = serde_json::from_value(make_map(0)).unwrap();
        let capabilities: WorkerCapabilities =
            serde_json::from_value(make_map(alternative_count - 1)).unwrap();
        let start = Instant::now();
        for _ in 0..ITERATIONS {
            assert!(black_box(&requirements).matches(black_box(&capabilities)));
        }
        eprintln!(
            "{ITERATIONS} matches, {key_count} keys, {alternative_count} values/key, {label_bytes} bytes/value: {:?}",
            start.elapsed()
        );
    }
}
