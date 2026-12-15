//! Index applicable requirements without copying the authorized source content.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use crate::{
    knowledge_policy::{normalize_relative, valid_label},
    ticket_fields::{self, Field, Schema},
};

const DOCUMENT: &str = "/task/document";
const TICKET_FIELDS: &[&str] = &[
    "issue_type",
    "expected_behavior",
    "actual_behavior",
    "reproduction",
    "discovery",
    "design",
    "resolution",
    "defer_until",
    "due_date",
];

pub(super) fn project(
    task: &Value,
    revision: i64,
    reference_count: usize,
    policy: &Value,
) -> Value {
    let document = &task["document"];
    let schema = ticket_fields::schema(document);
    let fields = if matches!(schema, Schema::V1 | Schema::Legacy) {
        TICKET_FIELDS
            .iter()
            .filter(|name| match ticket_fields::read(document, name) {
                Some(Field::Text(text)) => !text.trim().is_empty(),
                Some(Field::Items(items)) => items.iter().any(|text| !text.trim().is_empty()),
                Some(Field::Kind(_) | Field::Date(_) | Field::Timestamp(_)) => true,
                _ => false,
            })
            .map(|name| (*name, format!("{DOCUMENT}/{name}")))
            .collect::<BTreeMap<_, _>>()
    } else {
        BTreeMap::new()
    };
    let understood = matches!(schema, Schema::V1 | Schema::Legacy);
    let (criteria, skills, files, external_references) = if understood {
        (
            criteria(document),
            skill_paths(document),
            file_paths(document, policy),
            external_references(document),
        )
    } else {
        Default::default()
    };
    let schema = match schema {
        Schema::V1 => "v1",
        Schema::Legacy => "legacy",
        Schema::Unsupported(_) => "unsupported",
        Schema::NonObject => "non_object",
    };
    json!({
        "format":"assignment-requirements-v1",
        "source":{"ticket":task["id"], "revision":revision, "schema":schema},
        "fields":fields, "criteria":criteria, "skills":skills, "files":files,
        "references":(0..reference_count).map(|index| format!("/references/{index}")).collect::<Vec<_>>(),
        "external_references":external_references,
        "file_policy":"/policy/requirements",
    })
}

fn criteria(document: &Value) -> Vec<String> {
    let items = match ticket_fields::read(document, "acceptance_criteria") {
        Some(Field::Text(text)) if !text.trim().is_empty() => {
            vec![format!("{DOCUMENT}/acceptance_criteria")]
        }
        Some(Field::Items(items)) => unique_text_paths("/acceptance_criteria", &items, |item| {
            let text = item.trim();
            (!text.is_empty()).then_some(text)
        }),
        _ => Vec::new(),
    };
    if !items.is_empty() {
        return items;
    }
    match &document["criteria"] {
        Value::String(text) if !text.trim().is_empty() => vec![format!("{DOCUMENT}/criteria")],
        Value::Array(items) => {
            let texts = items
                .iter()
                .map(|item| item.as_str().unwrap_or(""))
                .collect::<Vec<_>>();
            unique_text_paths("/criteria", &texts, |item| {
                let text = item.trim();
                (!text.is_empty()).then_some(text)
            })
        }
        _ => Vec::new(),
    }
}

fn skill_paths(document: &Value) -> Vec<String> {
    match ticket_fields::read(document, "required_skills") {
        Some(Field::Items(items)) => unique_text_paths("/required_skills", &items, |item| {
            valid_label(item).then_some(item)
        }),
        _ => Vec::new(),
    }
}

fn unique_text_paths<'a>(
    path: &str,
    items: &[&'a str],
    key: impl Fn(&'a str) -> Option<&'a str>,
) -> Vec<String> {
    let mut seen = BTreeSet::new();
    items
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            key(item)
                .filter(|text| seen.insert(*text))
                .map(|_| format!("{DOCUMENT}{path}/{index}"))
        })
        .collect()
}

fn file_paths(document: &Value, policy: &Value) -> Vec<String> {
    let allowed: BTreeSet<_> = policy["paths"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    let mut seen = BTreeSet::new();
    let direct = match ticket_fields::read(document, "files") {
        Some(Field::Items(items)) => items,
        _ => Vec::new(),
    };
    let mut paths = Vec::new();
    for (key, items) in [
        ("/files", direct),
        (
            "/affected/files",
            file_array(&document["affected"]["files"]),
        ),
        (
            "/affected/paths",
            file_array(&document["affected"]["paths"]),
        ),
    ] {
        for (index, item) in items.into_iter().enumerate() {
            let name = normalize_relative(item);
            if allowed.contains(name) && seen.insert(name) {
                paths.push(format!("{DOCUMENT}{key}/{index}"));
            }
        }
    }
    paths
}

fn file_array(field: &Value) -> Vec<&str> {
    field
        .as_array()
        .into_iter()
        .flatten()
        .map(|value| value.as_str().unwrap_or(""))
        .collect()
}

fn external_references(document: &Value) -> Vec<String> {
    if let Some(Field::ExternalReferences(items)) =
        ticket_fields::read(document, "externalReferences")
        && !items.is_empty()
    {
        let mut seen = BTreeSet::new();
        return items
            .iter()
            .enumerate()
            .filter_map(|(index, item)| {
                let mut canonical = item.clone();
                canonical.sort_all_objects();
                seen.insert(canonical.to_string())
                    .then(|| format!("{DOCUMENT}/externalReferences/{index}"))
            })
            .collect();
    }
    match ticket_fields::read(document, "external_ref") {
        Some(Field::Text(value)) if !value.trim().is_empty() => {
            vec![format!("{DOCUMENT}/external_ref")]
        }
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_ticket_schema_retains_only_verified_reference_and_policy_links() {
        let task = json!({"id":"example", "document":{
            "ticket_schema_version":2, "criteria":["Uninterpreted criterion"],
            "files":["Makefile"], "required_skills":["Uninterpreted skill"],
            "external_ref":"https://example.test/opaque",
        }});
        let view = project(&task, 3, 1, &json!({"paths":["Makefile"]}));
        assert_eq!(view["source"]["schema"], "unsupported");
        assert_eq!(view["fields"], json!({}));
        for field in ["criteria", "files", "skills", "external_references"] {
            assert_eq!(view[field], json!([]), "{field}");
        }
        assert_eq!(view["references"], json!(["/references/0"]));
        assert_eq!(view["file_policy"], "/policy/requirements");
    }

    #[test]
    fn legacy_fallbacks_and_the_declared_policy_footprint_remain_readable() {
        let task = json!({"id":"example", "document":{
            "acceptance_criteria":[],
            "criteria":["Keep the output", "Keep the output", "Test the encoder"],
            "required_skills":["fixture", "fixture", ""],
            "files":["./Makefile","/private/path","missing.rs"],
            "affected":{"files":["Makefile","src/out.rs"]},
            "externalReferences":[],
            "external_ref":"https://example.test/legacy",
        }});
        let view = project(&task, 3, 0, &json!({"paths":["Makefile","src/out.rs"]}));
        assert_eq!(view["source"]["schema"], "legacy");
        assert_eq!(
            view["criteria"],
            json!(["/task/document/criteria/0", "/task/document/criteria/2"])
        );
        assert_eq!(view["skills"], json!(["/task/document/required_skills/0"]));
        assert_eq!(
            view["files"],
            json!(["/task/document/files/0", "/task/document/affected/files/1"])
        );
        assert_eq!(
            view["external_references"],
            json!(["/task/document/external_ref"])
        );
    }
}
