use super::{path, stale};
use crate::{
    Failure, Operation,
    imports::rdf,
    schema_shapes::{Schema, compile},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    destination: String,
    content: String,
}

impl Operation<'_> {
    fn pinned_schema(&self, pin: &Value) -> Result<Schema, Failure> {
        let row = self.query(
            "SELECT turtle,digest FROM schema_versions WHERE scope=?1 AND name=?2 AND version=?3",
            &[pin["scope"].clone(),pin["name"].clone(),pin["version"].clone()]
        )?.pop().ok_or_else(stale)?;
        let schema = compile(row["turtle"].as_str().ok_or_else(Failure::internal)?)?;
        if schema.digest() != row["digest"] || row["digest"] != pin["digest"] {
            return Err(stale());
        }
        Ok(schema)
    }

    pub(crate) fn validate_candidate(&self) -> Result<Value, Failure> {
        let Candidate {
            destination,
            content,
        } = self.parse()?;
        path(&destination)?;
        self.schema_reader(&destination)?;
        let graph = rdf::candidate_graph(&content)?;
        let Some(pin) = self.nearest(&destination, false)? else {
            return Ok(unapplied());
        };
        if !self.visible(&pin)? {
            return Ok(unapplied());
        }
        let schema = self.pinned_schema(&pin)?;
        let mut subjects = BTreeMap::<String, Vec<_>>::new();
        for triple in graph {
            subjects
                .entry(triple.subject.to_string())
                .or_default()
                .push((triple.predicate.into_string(), triple.object.to_string()));
        }
        let findings = schema.check_subjects(
            subjects
                .iter()
                .map(|(s, terms)| (s.as_str(), terms.as_slice())),
        )?;
        let reject = pin["mode"] == "enforce" && !findings.is_empty();
        let result = json!({"pin":pin,"applied":true,"would_reject":reject,"findings": findings});
        if result.to_string().len() > rdf::MAX_GRAPH_BYTES {
            return Err(Failure::new(413, "schema report limit exceeded"));
        }
        Ok(result)
    }
}

fn unapplied() -> Value {
    json!({"pin":null,"applied":false,"findings":[]})
}
