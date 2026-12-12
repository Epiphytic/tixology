use super::{path, stale};
use crate::{
    Failure, Operation,
    imports::rdf,
    schema_shapes::{Schema, compile},
};
use oxrdf::Triple;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Candidate {
    destination: String,
    content: String,
}

impl Operation<'_> {
    pub(in crate::imports) fn pinned_schema(&self, pin: &Value) -> Result<Schema, Failure> {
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
        let findings = self.evaluate_candidate(&pin, graph)?;
        let reject = pin["mode"] == "enforce" && !findings.is_empty();
        let result = json!({"pin":pin,"applied":true,"would_reject":reject,"findings": findings});
        if result.to_string().len() > rdf::MAX_GRAPH_BYTES {
            return Err(Failure::new(413, "schema report limit exceeded"));
        }
        Ok(result)
    }

    pub(crate) fn check_rdf_write(
        &self,
        destination: &str,
        content: Option<&str>,
        report_warnings: bool,
    ) -> Result<Option<Value>, Failure> {
        let Some(pin) = self.nearest(destination, false)? else {
            return Ok(None);
        };
        if pin["writes"] != true {
            return Ok(None);
        }
        if pin["mode"] == "warn" {
            let Some(content) = content else {
                return Ok(None);
            };
            if !report_warnings || !self.visible(&pin)? {
                return Ok(None);
            }
            // Findings are transient. The bounded report never enters a receipt.
            let graph = rdf::candidate_graph(content)?;
            return match self.evaluate_candidate(&pin, graph) {
                Ok(findings) if findings.is_empty() => Ok(None),
                Ok(findings) => Ok(Some(json!({"complete":true,"count":findings.len()}))),
                Err(error) if matches!(error.status, 409 | 413) => {
                    Ok(Some(json!({"complete":false})))
                }
                Err(error) => Err(error),
            };
        }
        let denied = || Failure::new(422, "graph write rejected");
        let visible = self.visible(&pin)?;
        let Some(content) = content else {
            return Err(if visible {
                Failure::new(422, "staged writes unavailable under schema enforcement")
            } else {
                denied()
            });
        };
        let findings = self
            .evaluate_candidate(&pin, rdf::candidate_graph(content)?)
            .map_err(|error| {
                if error.status == 409 || !visible {
                    denied()
                } else {
                    error
                }
            })?;
        if !findings.is_empty() {
            if !visible {
                return Err(denied());
            }
            return Err(Failure::new(
                422,
                format!(
                    "{} schema findings. Check /imports/validate",
                    findings.len()
                ),
            ));
        }
        Ok(None)
    }

    fn evaluate_candidate(
        &self,
        pin: &Value,
        graph: HashSet<Triple>,
    ) -> Result<Vec<crate::schema_shapes::Finding>, Failure> {
        let schema = self.pinned_schema(pin)?;
        let mut subjects = BTreeMap::<String, Vec<_>>::new();
        for triple in graph {
            subjects
                .entry(triple.subject.to_string())
                .or_default()
                .push((triple.predicate.into_string(), triple.object.to_string()));
        }
        schema.check_subjects(
            subjects
                .iter()
                .map(|(s, terms)| (s.as_str(), terms.as_slice())),
        )
    }
}

fn unapplied() -> Value {
    json!({"pin":null,"applied":false,"findings":[]})
}
