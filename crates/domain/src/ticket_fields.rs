//! Typed interpretation of ticket documents without rewriting the stored JSON.

use chrono::{DateTime, FixedOffset, NaiveDate};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};
use tixology::execution_capabilities::{ExecutionRequirements, REQUIREMENTS_FIELD};

use crate::{Failure, external_references::validate_references};

const VERSION_KEY: &str = "ticket_schema_version";
const EXTERNAL_REFERENCES: &str = "externalReferences";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Schema<'a> {
    NonObject,
    Legacy,
    V1,
    Unsupported(&'a Value),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TicketKind {
    Bug,
    Feature,
    Task,
    Epic,
    Chore,
    Investigation,
    Decision,
}

#[derive(Debug, PartialEq)]
pub enum Field<'a> {
    Missing,
    Malformed(&'a Value),
    Kind(TicketKind),
    Text(&'a str),
    Items(Vec<&'a str>),
    Date(NaiveDate),
    Timestamp(DateTime<FixedOffset>),
    ExternalReferences(&'a [Value]),
    ExecutionRequirements(ExecutionRequirements),
}

pub fn schema(document: &Value) -> Schema<'_> {
    let Some(fields) = document.as_object() else {
        return Schema::NonObject;
    };
    match fields.get(VERSION_KEY) {
        None => Schema::Legacy,
        Some(version) if version.as_u64() == Some(1) => Schema::V1,
        Some(version) => Schema::Unsupported(version),
    }
}

/// Read a known field of a legacy or version 1 document. Other field names and
/// document schemas have no interpretation. The original document is authoritative.
pub fn read<'a>(document: &'a Value, name: &str) -> Option<Field<'a>> {
    if !matches!(schema(document), Schema::Legacy | Schema::V1) {
        return None;
    }
    decode(name, document.get(name))
}

fn strings(value: &Value) -> Option<Vec<&str>> {
    value.as_array()?.iter().map(Value::as_str).collect()
}

fn date(value: &Value) -> Option<Field<'_>> {
    let text = value.as_str()?;
    if text.len() == 10 {
        let date = NaiveDate::parse_from_str(text, "%Y-%m-%d").ok()?;
        return (date.format("%Y-%m-%d").to_string() == text).then_some(Field::Date(date));
    }
    DateTime::parse_from_rfc3339(text)
        .ok()
        .map(Field::Timestamp)
}

fn decode<'a>(name: &str, value: Option<&'a Value>) -> Option<Field<'a>> {
    let parse: fn(&Value) -> Option<Field<'_>> = match name {
        "issue_type" => |value| TicketKind::deserialize(value).ok().map(Field::Kind),
        "acceptance_criteria" | "reproduction" | "discovery" => |value| {
            value
                .as_str()
                .map(Field::Text)
                .or_else(|| strings(value).map(Field::Items))
        },
        "expected_behavior" | "actual_behavior" | "design" | "external_ref" | "duplicate_of"
        | "supersedes" | "superseded_by" | "resolution" => |value| value.as_str().map(Field::Text),
        "required_skills" | "files" => |value| strings(value).map(Field::Items),
        "defer_until" | "due_date" => date,
        REQUIREMENTS_FIELD => |value| {
            ExecutionRequirements::deserialize(value)
                .ok()
                .map(Field::ExecutionRequirements)
        },
        EXTERNAL_REFERENCES => {
            return Some(match value {
                None => Field::Missing,
                Some(value @ Value::Array(references)) if validate_references(value).is_ok() => {
                    Field::ExternalReferences(references)
                }
                Some(value) => Field::Malformed(value),
            });
        }
        _ => return None,
    };
    Some(match value {
        None => Field::Missing,
        Some(value) => parse(value).unwrap_or(Field::Malformed(value)),
    })
}

pub(crate) fn deserialize_patch<'de, D>(
    deserializer: D,
) -> Result<Option<Map<String, Value>>, D::Error>
where
    D: Deserializer<'de>,
{
    Map::deserialize(deserializer).map(Some)
}

/// Validate only proposed keys. Legacy data outside the patch stays opaque.
pub(crate) fn validate_patch(document: &Value, patch: &Map<String, Value>) -> Result<(), Failure> {
    if matches!(schema(document), Schema::Unsupported(_)) {
        return Err(Failure::bad_request("unsupported ticket schema version"));
    }
    if patch.is_empty() {
        return Err(Failure::bad_request(
            "ticket_fields requires at least one field",
        ));
    }
    for (name, value) in patch {
        if name == crate::secret_authoring::FIELD {
            crate::secret_authoring::validate_patch(value)?;
            continue;
        }
        if name == VERSION_KEY {
            if value.as_u64() != Some(1) {
                return Err(Failure::bad_request("unsupported ticket schema version"));
            }
            continue;
        }
        match decode(name, Some(value)) {
            None => return Err(Failure::bad_request(format!("unknown ticket field {name}"))),
            Some(Field::Malformed(_)) => {
                return Err(Failure::bad_request(format!("invalid ticket field {name}")));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

pub(super) fn validate_execution_requirements(document: &Value) -> Result<(), Failure> {
    if let Some(value) = document.get(REQUIREMENTS_FIELD) {
        if !value.is_object() {
            return Err(Failure::bad_request(
                "execution_requirements must be an object",
            ));
        }
        ExecutionRequirements::deserialize(value).map_err(|error| {
            Failure::bad_request(format!("invalid execution_requirements: {error}"))
        })?;
    }
    Ok(())
}
