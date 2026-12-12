use super::{Failure, Operation, path, pin, stale};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Rollback {
    branch: String,
    id: String,
    expected_generation: i64,
    source_generation: i64,
    preview: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Clear {
    branch: String,
    id: String,
    expected_generation: i64,
    preview: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct History {
    branch: String,
    before: Option<i64>,
}

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Failure> {
    value[field].as_str().ok_or_else(Failure::internal)
}

impl Operation<'_> {
    pub(crate) fn schema_history(&self) -> Result<Value, Failure> {
        let History { branch, before } = self.parse()?;
        path(&branch)?;
        self.schema_manager(&branch)?;
        if before.is_some_and(|n| !(1..1 << 53).contains(&n)) {
            return Err(Failure::bad_request("invalid generation"));
        }
        let rows = self.query(
            "SELECT generation,COALESCE(kind,'activate') AS kind,pin,source_generation
             FROM schema_activations WHERE branch=?1 AND generation<COALESCE(?2,
                 (SELECT generation+1 FROM schema_heads WHERE branch=?1))
             ORDER BY generation DESC LIMIT 64",
            &[json!(branch), json!(before)],
        )?;
        let mut entries = Vec::new();
        let next = rows.last().map(|r| &r["generation"]).filter(|n| *n != 1);
        for row in &rows {
            let generation = &row["generation"];
            let mut entry = json!({"generation":generation,"kind":row["kind"]});
            if !row["pin"].is_null() {
                let value = pin(row)?;
                if !self.visible(&value)? {
                    continue;
                }
                entry["pin"] = value;
                if !row["source_generation"].is_null() {
                    entry["source_generation"] = row["source_generation"].clone();
                }
            }
            entries.push(entry);
        }
        Ok(json!({"entries":entries,"next":next}))
    }

    pub(crate) fn change_schema(&self, op: &str) -> Result<Value, Failure> {
        let (branch, id, expected, source, preview, request) = if op == "rollback" {
            let r: Rollback = self.parse()?;
            let request = json!(r);
            (
                r.branch,
                r.id,
                r.expected_generation,
                Some(r.source_generation),
                Some(r.preview),
                request,
            )
        } else {
            let c: Clear = self.parse()?;
            let request = json!(c);
            (
                c.branch,
                c.id,
                c.expected_generation,
                None,
                c.preview,
                request,
            )
        };
        path(&branch)?;
        if std::iter::once(&id).chain(&preview).any(|s| {
            s.is_empty()
                || s.len() > 64
                || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        }) {
            return Err(Failure::bad_request("invalid schema identifier"));
        }
        self.schema_manager(&branch)?;
        let actor = &self.req.principal;
        let hash = format!(
            "{:x}",
            Sha256::digest(json!({"op":op,"request":request}).to_string())
        );
        if let Some(row) = self
            .query(
                "SELECT request_digest,receipt FROM schema_activations WHERE actor=?1 AND id=?2",
                &[json!(actor), json!(id)],
            )?
            .pop()
        {
            if row["request_digest"] != hash {
                return Err(stale());
            }
            let receipt: Value =
                serde_json::from_str(text(&row, "receipt")?).map_err(|_| Failure::internal())?;
            if !receipt["target"].is_null() && !self.visible(&receipt["target"])? {
                return Err(Failure::forbidden());
            }
            return Ok(receipt["reply"].clone());
        }
        let head = self
            .query(
                "SELECT pin FROM schema_heads JOIN schema_activations USING(branch,generation)
             WHERE branch=?1 AND generation=?2",
                &[json!(branch), json!(expected)],
            )?
            .pop()
            .ok_or_else(stale)?;
        let generation = expected.checked_add(1).ok_or_else(stale)?;
        let target = if let Some(n) = source {
            if n >= expected {
                return Err(stale());
            }
            let row=self.query(
                "SELECT pin FROM schema_activations WHERE branch=?1 AND generation=?2 AND pin IS NOT NULL",
                &[json!(branch),json!(n)],
            )?.pop().ok_or_else(stale)?;
            let mut value = pin(&row)?;
            value["generation"] = json!(generation);
            Some(value)
        } else {
            if head["pin"].is_null() {
                return Err(stale());
            }
            self.nearest(&branch, true)?
        };
        if let Some(ref value) = target {
            if !self.visible(value)? {
                return Err(stale());
            }
            let digest = self.check_preview(
                text(value, "scope")?,
                text(value, "name")?,
                text(value, "version")?,
                &branch,
                text(value, "mode")?,
                preview.as_deref().ok_or_else(stale)?,
            )?;
            if digest != value["digest"] {
                return Err(stale());
            }
        } else if preview.is_some() {
            return Err(stale());
        }
        let local = target.as_ref().filter(|_| source.is_some());
        let reply = local
            .cloned()
            .unwrap_or_else(|| json!({"generation":generation,"kind":"clear"}));
        let receipt = json!({"reply":reply,"target":target});
        self.query(
            "INSERT INTO schema_activations(branch,generation,actor,id,request_digest,created_at,pin,kind,source_generation,receipt)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
            &[json!(branch),json!(generation),json!(actor),json!(id),json!(hash),json!(self.req.now),
              json!(local.map(Value::to_string)),json!(op),json!(source),json!(receipt.to_string())],
        )?;
        self.set_head(&branch, generation)?;
        Ok(reply)
    }
}
