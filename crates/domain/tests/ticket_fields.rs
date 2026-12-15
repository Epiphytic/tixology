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
