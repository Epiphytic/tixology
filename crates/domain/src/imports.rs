use std::cmp::Ordering;

use chrono::DateTime;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    Failure, Operation,
    authority::READ,
    forest::{not_found, tree},
};

mod beads;
mod rdf;
mod rdf_backfill;
mod rdf_checksum;
mod rdf_index;
mod rdf_mirror;
pub use rdf_mirror::delivery as mirror_delivery;

mod rdf_neighborhood;
pub(crate) use rdf_neighborhood::knowledge as knowledge_graph;
mod schema_registry;
pub mod schema_shapes;
mod stage;
pub(super) use rdf::{PreparedRdf, RdfEdit};
pub use stage::{RDF_STAGE_EXPIRY_SCHEMA_VERSION, next_rdf_stage_deadline, reap_rdf_stages};
#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Policy {
    ConflictOnChange,
    TrustImport,
    TrustTixology,
    LastUpdated,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Format {
    Beads,
    Turtle,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    destination: String,
    source: String,
    format: Format,
    content: String,
    policy: Option<Policy>,
    sync: Option<bool>,
    updated_at: Option<String>,
}

struct Import {
    destination: String,
    source: String,
    content: String,
    policy: Policy,
    updated_at: Option<i64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Created,
    Updated,
    Skipped,
}

#[derive(Default)]
struct Counts {
    created: usize,
    updated: usize,
    skipped: usize,
}

impl Counts {
    fn add(&mut self, outcome: Outcome) {
        match outcome {
            Outcome::Created => self.created += 1,
            Outcome::Updated => self.updated += 1,
            Outcome::Skipped => self.skipped += 1,
        }
    }

    fn response(&self) -> Value {
        json!({"created": self.created, "updated": self.updated, "skipped": self.skipped})
    }
}

fn decide(
    policy: Policy,
    same: bool,
    existing: bool,
    incoming: Option<i64>,
    current: Option<i64>,
) -> Result<Outcome, &'static str> {
    if !existing {
        return Ok(Outcome::Created);
    }
    if same {
        return Ok(Outcome::Skipped);
    }
    match policy {
        Policy::ConflictOnChange => Err("importable content differs"),
        Policy::TrustImport => Ok(Outcome::Updated),
        Policy::TrustTixology => Ok(Outcome::Skipped),
        Policy::LastUpdated => match incoming.zip(current) {
            Some((incoming, current)) => match incoming.cmp(&current) {
                Ordering::Greater => Ok(Outcome::Updated),
                Ordering::Less => Ok(Outcome::Skipped),
                Ordering::Equal => Err("different content has the same revision time"),
            },
            None => Err("missing revision time for different content"),
        },
    }
}

fn parse_time(input: &str) -> Result<i64, Failure> {
    const MAX_EXACT_INTEGER: i64 = 9_007_199_254_740_991;
    DateTime::parse_from_rfc3339(input)
        .map(|instant| instant.timestamp_micros())
        .ok()
        .filter(|micros| (-MAX_EXACT_INTEGER..=MAX_EXACT_INTEGER).contains(micros))
        .ok_or_else(|| Failure::bad_request("invalid RFC 3339 revision time"))
}

fn import_id(project: &str, destination: &str, source: &str, external_id: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"tixology:import:beads:v1\0");
    for part in [project, destination, source, external_id] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    format!("import-{:x}", hash.finalize())
}

fn conflict(id: &str, reason: &str) -> Failure {
    Failure {
        status: 409,
        body: json!({"error": "import conflict", "conflicts": [{"id": id, "reason": reason}]}),
    }
}

pub(super) fn validate_binding(destination: &str, source: &str) -> Result<(), Failure> {
    tixology::validate_path(destination)
        .map_err(|error| Failure::bad_request(error.to_string()))?;
    if source.len() > 1024 || source.trim().is_empty() || source.chars().any(char::is_control) {
        return Err(Failure::bad_request("invalid import source identifier"));
    }
    Ok(())
}

impl Operation<'_> {
    pub(super) fn import(&self) -> Result<Value, Failure> {
        let input: Input = self.parse()?;
        validate_binding(&input.destination, &input.source)?;
        let beads = matches!(input.format, Format::Beads);
        if beads && !input.destination.starts_with("/task/") {
            return Err(Failure::bad_request(
                "Beads destination must be in the task tree",
            ));
        }
        if (!beads && input.sync.is_some()) || (beads && input.updated_at.is_some()) {
            return Err(Failure::bad_request(
                "import options do not apply to this format",
            ));
        }
        let updated_at = input.updated_at.as_deref().map(parse_time).transpose()?;
        self.require_mutation(&input.destination)?;
        let import = Import {
            destination: input.destination,
            source: input.source,
            content: input.content,
            policy: input.policy.unwrap_or(if input.sync == Some(true) {
                Policy::LastUpdated
            } else {
                Policy::ConflictOnChange
            }),
            updated_at,
        };
        match input.format {
            Format::Beads => self.import_beads(import),
            Format::Turtle => self.import_rdf(import),
        }
    }

    pub(super) fn export_import(&self, destination: &str, source: &str) -> Result<Value, Failure> {
        if self.req.route.split('?').next() != Some("/exports/turtle") {
            return Err(Failure::bad_request("import graph export requires Turtle"));
        }
        validate_binding(destination, source)?;
        if !self.permitted(tree(destination), destination, READ)? {
            return Err(not_found());
        }
        self.export_rdf(destination, source)
    }
}
