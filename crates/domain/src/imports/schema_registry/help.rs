use crate::{Failure, Operation, schema_shapes::Schema};
use serde_json::{Value, json};

// Walk only ancestor paths of already selected local entries. Look up the
// nearest head before filtering, so an unreadable override never exposes
// an older policy. A cleared head has no pin and inherits as usual.
const PINS: &str = "
WITH RECURSIVE paths(origin, branch) AS (
    SELECT DISTINCT path, '/' FROM task_revision_context
    WHERE task_id=?1 AND revision=?2
    UNION ALL
    SELECT origin, substr(origin,1,length(branch)+instr(substr(origin,length(branch)+1),'/'))
    FROM paths WHERE instr(substr(origin,length(branch)+1),'/')>0
), candidates AS (
    SELECT origin, h.branch, a.pin,
           row_number() OVER (PARTITION BY origin ORDER BY length(h.branch) DESC) AS rank
    FROM paths p CROSS JOIN schema_heads h CROSS JOIN schema_activations a
    WHERE h.branch=p.branch AND a.branch=h.branch AND a.generation=h.generation
      AND a.pin IS NOT NULL
)
SELECT pin, min(origin) AS origin FROM candidates
WHERE rank=1 AND EXISTS (
    SELECT 1 FROM json_each(?3)
    WHERE substr(json_extract(pin,'$.scope'),1,length(value))=value
      AND substr(branch,1,length(value))=value AND substr(origin,1,length(value))=value
)
GROUP BY pin ORDER BY branch LIMIT 17";

impl Operation<'_> {
    pub(crate) fn pin_schema_help(
        &self,
        id: &str,
        revision: i64,
        branches: &str,
    ) -> Result<(), Failure> {
        let pins = self.query(PINS, &[json!(id), json!(revision), json!(branches)])?;
        let mut remaining = 256_usize * 1024;
        let mut rows = 0;
        for (index, row) in pins.into_iter().enumerate() {
            let pin: Value =
                serde_json::from_str(row["pin"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            // Scope is an ancestor of branch, itself an ancestor of origin.
            // Current READ on scope therefore covers all three on every
            // subsequent context page, including archived revisions.
            let field = |k: &str| pin[k].as_str().ok_or_else(Failure::internal);
            let origin = row["origin"].as_str().ok_or_else(Failure::internal)?;
            if !origin.starts_with(field("branch")?)
                || !field("branch")?.starts_with(field("scope")?)
            {
                return Err(Failure::internal());
            }
            let truncate = || {
                self.query(
                    "INSERT INTO task_revision_context(task_id,revision,kind,item_id,path,content)
                     VALUES(?1,?2,'schema','~',?3,?4)",
                    &[
                        json!(id),
                        json!(revision),
                        pin["scope"].clone(),
                        json!(json!({"truncated":true}).to_string()),
                    ],
                )?;
                Ok(())
            };
            if index == 16 {
                return truncate();
            }
            let schema = match self.pinned_schema(&pin) {
                Ok(schema) => schema,
                Err(e) if matches!(e.status, 400 | 409 | 413) => continue,
                Err(e) => return Err(e),
            };
            for (class, rules) in &schema.rules {
                let mut item = json!({"pin":pin, "class":class, "rules":rules, "origin":origin});
                if let Some(example) = example(&schema, class) {
                    item["example"] = json!(example);
                } else {
                    item["example"] = Value::Null;
                    item["reason"] = json!("no_validated_example");
                }
                let text = item.to_string();
                if !fits(rows, remaining, text.len()) {
                    return truncate();
                }
                rows += 1;
                remaining -= text.len();
                self.query(
                    "INSERT INTO task_revision_context (task_id,revision,kind,item_id,path,content)
                     VALUES (?1,?2,'schema',?3,?4,?5)",
                    &[
                        json!(id),
                        json!(revision),
                        json!(json!([pin["branch"], class]).to_string()),
                        pin["scope"].clone(),
                        json!(text),
                    ],
                )?;
            }
        }
        Ok(())
    }
}

// Construct a small witness. The shared evaluator checks all constraints,
// including interactions between rules on the same predicate.
fn example(schema: &Schema, class: &str) -> Option<String> {
    const SUBJECT: &str = "<urn:example:subject>";
    let mut terms = vec![(
        oxrdf::vocab::rdf::TYPE.as_str().to_owned(),
        format!("<{class}>"),
    )];
    for rule in schema.rules.get(class)? {
        if rule.min > 8 {
            return None;
        }
        for i in 0..rule.min {
            let object = if let Some(values) = &rule.values {
                values.iter().nth(i as usize)?.clone()
            } else if let Some(dt) = &rule.datatype {
                oxrdf::Literal::new_typed_literal(
                    i.to_string(),
                    oxrdf::NamedNode::new(dt.clone()).ok()?,
                )
                .to_string()
            } else {
                match rule.kind.as_deref() {
                    Some("BlankNode") => format!("_:b{i}"),
                    Some("IRI" | "BlankNodeOrIRI") => format!("<urn:example:value:{i}>"),
                    _ => format!("\"example {i}\""),
                }
            };
            terms.push((rule.path.clone(), object));
        }
    }
    if !schema.check_subject(SUBJECT, &terms).ok()?.is_empty() {
        return None;
    }
    Some(
        terms
            .into_iter()
            .map(|(p, o)| format!("{SUBJECT} <{p}> {o} .\n"))
            .collect(),
    )
}

fn fits(rows: usize, remaining: usize, size: usize) -> bool {
    rows < 32 && size <= remaining && size <= crate::MAX_BODY_BYTES
}

#[test]
fn schema_help_respects_all_entry_limits() {
    let page = crate::MAX_BODY_BYTES;
    assert!(fits(31, page, page));
    assert!(!fits(32, page, 1));
    assert!(!fits(1, 7, 8));
    assert!(!fits(1, page + 1, page + 1));
}
