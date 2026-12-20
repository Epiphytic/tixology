use std::{collections::BTreeMap, fmt::Write};

use serde::{
    Deserialize, Deserializer,
    de::{self, MapAccess, Visitor},
};
use serde_json::{Value, json};
use tixology::execution_capabilities::{
    ExecutionRequirements, REQUIREMENTS_FIELD, WorkerCapabilities,
    eligibility::{Field, Mode, Policy, VERSION},
};

use crate::{Failure, Operation, authority::is_nostr_principal};

const MAX_REVISION: u64 = 9_007_199_254_740_991;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Update {
    version: u8,
    expected_revision: u64,
    #[serde(deserialize_with = "unique_fields")]
    fields: BTreeMap<String, Field>,
}

fn unique_fields<'de, D: Deserializer<'de>>(de: D) -> Result<BTreeMap<String, Field>, D::Error> {
    struct Fields;

    impl<'de> Visitor<'de> for Fields {
        type Value = BTreeMap<String, Field>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object of unique eligibility fields")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut fields = BTreeMap::new();
            while let Some((key, field)) = map.next_entry()? {
                if fields.insert(key, field).is_some() {
                    return Err(de::Error::custom("duplicate eligibility field"));
                }
            }
            Ok(fields)
        }
    }

    de.deserialize_map(Fields)
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Validation {
    Requirements { labels: ExecutionRequirements },
    Capabilities { labels: WorkerCapabilities },
}

fn unavailable() -> Failure {
    Failure::new(503, "project eligibility policy unavailable")
}

impl Operation<'_> {
    pub(super) fn eligibility_policy(&self) -> Result<Policy, Failure> {
        let row = self
            .query(
                "SELECT revision, schema_version, fields FROM project_eligibility_policy_revisions
             ORDER BY revision DESC LIMIT 1",
                &[],
            )
            .map_err(|_| unavailable())?
            .pop();
        let Some(row) = row else {
            return Policy::new(0, BTreeMap::new()).map_err(|_| unavailable());
        };
        let revision = row["revision"].as_u64().ok_or_else(unavailable)?;
        let unavailable_revision = || {
            let mut failure = unavailable();
            failure.body["current_revision"] = json!(revision);
            failure
        };
        if row["schema_version"].as_u64() != Some(u64::from(VERSION)) {
            return Err(unavailable_revision());
        }
        let fields = serde_json::from_str(row["fields"].as_str().ok_or_else(unavailable_revision)?)
            .map_err(|_| unavailable_revision())?;
        let policy = Policy::from_stored(revision, fields).map_err(|_| unavailable_revision())?;
        Ok(policy)
    }

    pub(super) fn require_eligibility_discovery(&self) -> Result<(), Failure> {
        if self
            .read_branches()?
            .iter()
            .any(|branch| branch.starts_with("/task/"))
        {
            Ok(())
        } else {
            Err(Failure::forbidden())
        }
    }

    pub(super) fn read_eligibility_policy(&self, rdf: bool) -> Result<Value, Failure> {
        self.require_eligibility_discovery()?;
        let policy = self.eligibility_policy()?;
        if rdf {
            return Ok(json!({"version": VERSION, "revision": policy.revision,
                            "turtle": turtle(self.project, &policy)}));
        }
        Ok(json!(policy))
    }

    pub(super) fn validate_eligibility_labels(&self) -> Result<Value, Failure> {
        self.require_eligibility_discovery()?;
        let input: Validation = self
            .parse()
            .map_err(|_| Failure::bad_request("invalid eligibility validation request"))?;
        let policy = self.eligibility_policy()?;
        match input {
            Validation::Requirements { labels } => policy.validate_requirements(&labels),
            Validation::Capabilities { labels } => policy.validate_capabilities(&labels),
        }
        .map_err(Failure::bad_request)?;
        Ok(json!({"version": VERSION, "revision": policy.revision, "valid": true}))
    }

    pub(super) fn replace_eligibility_policy(&self) -> Result<Value, Failure> {
        if !is_nostr_principal(&self.req.principal) {
            return Err(Failure::forbidden());
        }
        self.require_project_administrator()?;
        let input: Update = self
            .parse()
            .map_err(|_| Failure::bad_request("invalid project eligibility policy"))?;
        if input.version != VERSION {
            return Err(Failure::bad_request(
                "unsupported eligibility policy version",
            ));
        }
        // Recover an unavailable catalog by replacing it at its exact revision.
        let current = self.query(
            "SELECT revision FROM project_eligibility_policy_revisions ORDER BY revision DESC LIMIT 1",
            &[],
        ).map_err(|_| unavailable())?.pop()
            .map_or(Some(0), |row| row["revision"].as_u64())
            .ok_or_else(unavailable)?;
        if input.expected_revision != current || current >= MAX_REVISION {
            let mut failure = Failure::new(409, "eligibility policy revision conflict");
            failure.body["current_revision"] = json!(current);
            return Err(failure);
        }
        let next = Policy::new(current + 1, input.fields).map_err(Failure::bad_request)?;
        let isolation = tixology::execution_capabilities::environment::ISOLATION_KEY;
        if !next.fields().contains_key(isolation)
            && !self.query(
                "SELECT 1 FROM nodes WHERE task_open = 1
                 AND json_type(document, '$.execution_requirements.\"environment.isolation\"') IS NOT NULL LIMIT 1",
                &[],
            )?.is_empty()
        {
            return Err(Failure::new(409, "open tasks require the environment isolation policy"));
        }
        if let Some(allowed) = next.fields().get(isolation).and_then(|field| field.allowed_values.as_ref())
            && !self.query(
                "SELECT 1 FROM nodes
                 CROSS JOIN json_each(nodes.document, '$.execution_requirements.\"environment.isolation\"') minimum
                 WHERE task_open = 1 AND minimum.type = 'text'
                 AND minimum.value IN ('process','worktree','container','vm')
                 AND minimum.value NOT IN (SELECT value FROM json_each(?1)) LIMIT 1",
                &[json!(json!(allowed).to_string())],
            )?.is_empty()
        {
            return Err(Failure::new(409, "isolation vocabulary excludes an open task minimum"));
        }
        let mandatory: Vec<_> = next
            .fields()
            .iter()
            .filter(|(_, field)| field.mode == Mode::Mandatory)
            .map(|(name, _)| name)
            .collect();
        let keys = json!(json!(mandatory).to_string());
        if !mandatory.is_empty() && !self.query(
            "WITH unsupported AS (
                 SELECT task_id FROM task_workflow_pins
                 UNION
                 SELECT task_id FROM task_detached_review WHERE state IN ('awaiting_review','reviewing','held','accepted')
                 UNION
                 SELECT task_id FROM task_claim_review_acquisitions WHERE expires_at > ?2
             ) SELECT 1 AS protected FROM unsupported JOIN nodes node ON node.id = unsupported.task_id
             CROSS JOIN json_each(node.document, '$.execution_requirements') requirement
             WHERE requirement.key IN (SELECT value FROM json_each(?1)) LIMIT 1",
            &[keys.clone(), json!(self.req.now)],
        )?.is_empty() {
            return Err(Failure::new(409, "workflow does not support protected claim eligibility"));
        }
        self.query(
            "DELETE FROM task_leases WHERE task_id IN (
                 SELECT task_id FROM claim_eligibility_protected_tasks
                 UNION
                 SELECT node.id FROM task_leases lease JOIN nodes node ON node.id = lease.task_id
                 WHERE EXISTS (
                     SELECT 1 FROM json_each(node.document, '$.execution_requirements') requirement
                     WHERE requirement.key IN (SELECT value FROM json_each(?1))
                 )
             )",
            &[keys],
        )?;
        self.query(
            "INSERT INTO project_eligibility_policy_revisions(revision,schema_version,fields,actor,event_id,recorded_at)
             VALUES (?1,?2,?3,?4,?5,?6)",
            &[json!(next.revision), json!(VERSION), json!(json!(next.fields()).to_string()), json!(self.req.principal),
              json!(self.req.event_id), json!(self.now_micros)],
        )?;
        Ok(json!(next))
    }

    pub(super) fn validate_task_eligibility(&self, document: &Value) -> Result<(), Failure> {
        let Some(value) = document.get(REQUIREMENTS_FIELD) else {
            return Ok(());
        };
        if !value.is_object() {
            return Err(Failure::bad_request(
                "execution_requirements must be an object",
            ));
        }
        let requirements = ExecutionRequirements::deserialize(value)
            .map_err(|_| Failure::bad_request("invalid execution_requirements"))?;
        self.eligibility_policy()?
            .validate_requirements(&requirements)
            .map_err(Failure::bad_request)
    }
}

fn turtle(project: &str, policy: &Policy) -> String {
    let subject = format!("<urn:tixology:project:{project}:eligibility>");
    let mut graph = format!(
        "@prefix tix: <urn:tixology:vocab:> .\n{subject} a tix:EligibilityPolicy ;\n    tix:eligibilityVersion {VERSION} ;\n    tix:eligibilityRevision {} .\n",
        policy.revision
    );
    for (key, field) in policy.fields() {
        let field_iri = format!("<urn:tixology:project:{project}:eligibility:field:{key}>");
        let mode = match field.mode {
            Mode::Preference => "preference",
            Mode::Mandatory => "mandatory",
        };
        let open = field.allowed_values.is_none();
        write!(graph, "{subject} tix:eligibilityField {field_iri} .\n{field_iri} a tix:EligibilityField ;\n    tix:eligibilityKey \"{key}\" ;\n    tix:eligibilityMode \"{mode}\" ;\n    tix:eligibilityValueType \"label\" ;\n    tix:eligibilityMatching \"any\" ;\n    tix:eligibilityOpen {open}").expect("writing to a string cannot fail");
        if let Some(values) = &field.allowed_values {
            graph.push_str(" ;\n    tix:eligibilityAllowedValue ");
            for (index, value) in values.iter().enumerate() {
                if index > 0 {
                    graph.push_str(", ");
                }
                write!(graph, "\"{value}\"").expect("writing to a string cannot fail");
            }
        }
        graph.push_str(" .\n");
    }
    graph
}

#[cfg(test)]
mod tests {
    use oxttl::TurtleParser;

    use super::*;

    #[test]
    fn authoring_does_not_treat_failed_policy_reads_as_unconfigured() {
        struct Unavailable;
        impl crate::Db for Unavailable {
            fn query(&self, _sql: &str, _args: &[Value]) -> Result<Vec<Value>, String> {
                Err("fixture unavailable".into())
            }
        }
        let request = crate::Request {
            method: "POST".into(),
            route: "/nodes".into(),
            body: Vec::new(),
            principal: "fixture".into(),
            event_id: String::new(),
            valid_until: 1,
            now: 1,
            operator: "fixture".into(),
        };
        let op = Operation::new(&Unavailable, &request, "fixture", 1);
        let result =
            op.validate_task_eligibility(&json!({REQUIREMENTS_FIELD:{"project.custom":"fixture"}}));
        assert_eq!(result.unwrap_err().status, 503);
    }

    #[test]
    fn policy_rejects_duplicate_fields_before_interpreting_the_mode() {
        let duplicate = r#"{"version":1,"expected_revision":0,"fields":{
            "host.os":{"type":"label","matching":"any","mode":"mandatory","allowed_values":["macos"]},
            "host.os":{"type":"label","matching":"any","mode":"preference","allowed_values":["macos"]}
        }}"#;
        assert!(serde_json::from_str::<Update>(duplicate).is_err());
    }

    #[test]
    fn migration_preserves_old_tasks_and_keeps_policy_revisions_immutable() {
        let db = rusqlite::Connection::open_in_memory().unwrap();
        let index = crate::MIGRATIONS
            .iter()
            .position(|sql| sql.contains("CREATE TABLE project_eligibility_policy_revisions"))
            .unwrap();
        let (previous, migrations) = crate::MIGRATIONS.split_at(index);
        let migration = migrations[0];
        for sql in previous {
            db.execute_batch(sql).unwrap();
        }
        let document = r#"{"execution_requirements":{"legacy.key":"legacy-value"}}"#;
        db.execute(
            "INSERT INTO nodes(id,path,title,document) VALUES ('old','/task/old/','Old task',?1)",
            [document],
        )
        .unwrap();
        db.execute_batch(migration).unwrap();
        assert_eq!(
            db.query_row("SELECT document FROM nodes WHERE id='old'", [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap(),
            document
        );
        assert_eq!(
            db.query_row(
                "SELECT count(*) FROM project_eligibility_policy_revisions",
                [],
                |row| row.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
        db.execute_batch("INSERT INTO project_eligibility_policy_revisions VALUES (1, 1, '{}', 'actor', 'event', 1)").unwrap();
        assert!(
            db.execute_batch("UPDATE project_eligibility_policy_revisions SET fields = '{}'")
                .is_err()
        );
        assert!(
            db.execute_batch("DELETE FROM project_eligibility_policy_revisions")
                .is_err()
        );
    }

    #[test]
    fn rdf_describes_the_same_fields_as_json() {
        let overrides = serde_json::from_value(json!({
            "project.renderer": {"type":"label","matching":"any","mode":"preference",
                                 "allowed_values":["metal","cpu"]}
        }))
        .unwrap();
        let policy = Policy::new(3, overrides).unwrap();
        let graph = turtle("fixture", &policy);
        let triples = TurtleParser::new()
            .for_slice(graph.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let catalog = json!(policy);
        let objects = |subject: &str, predicate: &str| {
            triples
                .iter()
                .filter(|triple| {
                    triple.subject.to_string() == format!("<{subject}>")
                        && triple.predicate.as_str() == format!("urn:tixology:vocab:{predicate}")
                })
                .map(|triple| triple.object.to_string())
                .collect::<Vec<_>>()
        };
        let root = "urn:tixology:project:fixture:eligibility";
        assert_eq!(
            objects(root, "eligibilityVersion"),
            [r#""1"^^<http://www.w3.org/2001/XMLSchema#integer>"#]
        );
        assert_eq!(
            objects(root, "eligibilityRevision"),
            ["\"3\"^^<http://www.w3.org/2001/XMLSchema#integer>"]
        );
        assert_eq!(
            objects(root, "eligibilityField").len(),
            policy.fields().len()
        );
        for (key, field) in catalog["fields"].as_object().unwrap() {
            let subject = format!("{root}:field:{key}");
            for (predicate, value) in [
                ("eligibilityKey", json!(key)),
                ("eligibilityMode", field["mode"].clone()),
                ("eligibilityValueType", field["type"].clone()),
                ("eligibilityMatching", field["matching"].clone()),
            ] {
                assert_eq!(objects(&subject, predicate), [value.to_string()]);
            }
            let allowed = field["allowed_values"]
                .as_array()
                .into_iter()
                .flatten()
                .map(Value::to_string)
                .collect::<Vec<_>>();
            assert_eq!(objects(&subject, "eligibilityAllowedValue"), allowed);
            let open = field["allowed_values"].is_null();
            assert_eq!(
                objects(&subject, "eligibilityOpen"),
                [format!(
                    r#""{open}"^^<http://www.w3.org/2001/XMLSchema#boolean>"#
                )]
            );
        }
    }
}
