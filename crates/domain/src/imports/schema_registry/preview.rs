mod activation;

use super::{key, path};
use crate::{
    Failure, Operation,
    forest::not_found,
    schema_shapes::{Schema, compile},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    scope: String,
    name: String,
    version: String,
    branch: String,
    id: String,
    step: u64,
}

#[derive(Default, Serialize, Deserialize)]
struct Progress {
    snapshot: String,
    index: usize,
    after: String,
    seen: u64,
    subjects: u64,
    findings: u64,
    step: u64,
    done: bool,
    complete: bool,
}

fn stale() -> Failure {
    Failure::new(409, "stale schema preview")
}

fn limit() -> Failure {
    Failure::new(413, "schema preview limit exceeded")
}

impl Operation<'_> {
    fn preview_snapshot(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        branch: &str,
        digest: &Value,
    ) -> Result<(String, Vec<Value>), Failure> {
        // Valid paths end in '/'. The next ASCII character gives the exclusive bound.
        let end = format!(
            "{}0",
            branch.strip_suffix('/').ok_or_else(Failure::internal)?
        );
        let overrides = self.query(
            "SELECT h.branch,h.generation FROM schema_heads h
             JOIN schema_activations a USING(branch,generation)
             WHERE h.branch>?1 AND h.branch<?2 AND a.pin IS NOT NULL ORDER BY h.branch LIMIT 129",
            &[json!(branch), json!(end)],
        )?;
        if overrides.len() > 128 {
            return Err(limit());
        }
        let heads = self.query(
            "SELECT g.destination,g.source,g.version,r.id,r.ready,r.retired,r.assertions,r.bytes
            FROM import_graphs g LEFT JOIN rdf_index_revisions r USING(destination,source,version)
            WHERE g.destination>=?1 AND g.destination<?2
            AND NOT EXISTS (SELECT 1 FROM json_each(?3) o WHERE instr(g.destination,o.value->>'branch')=1)
            ORDER BY g.destination,g.source LIMIT 129",
            &[json!(branch), json!(end), json!(json!(overrides).to_string())],
        )?;
        if heads.len() > 128 {
            return Err(limit());
        }
        for head in &heads {
            self.schema_reader(head["destination"].as_str().ok_or_else(Failure::internal)?)?;
        }
        // Preserve schema 95 fingerprints in the absence of descendant pins.
        let mut binding = json!([scope, name, version, branch, digest, heads]);
        if !overrides.is_empty() {
            binding = json!([binding, overrides]);
        }
        Ok((format!("{:x}", Sha256::digest(binding.to_string())), heads))
    }

    pub(crate) fn preview_schema(&self) -> Result<Value, Failure> {
        let input: Request = self.parse()?;
        let Request {
            scope,
            name,
            version,
            branch,
            id,
            step,
        } = input;
        key(&scope, &name, &version)?;
        path(&branch)?;
        if !branch.starts_with(&scope)
            || id.is_empty()
            || id.len() > 64
            || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err(Failure::bad_request("invalid schema preview"));
        }
        self.schema_reader(&scope)?;
        self.schema_manager(&branch)?;
        let row = self.query(
            "SELECT turtle,digest FROM schema_versions WHERE scope=?1 AND name=?2 AND version=?3",
            &[json!(scope), json!(name), json!(version)]
        )?.pop().ok_or_else(not_found)?;
        let (snapshot, heads) =
            self.preview_snapshot(&scope, &name, &version, &branch, &row["digest"])?;
        let actor = &self.req.principal;
        let now = self.req.now;
        let previous = self
            .query(
                "SELECT state,expires_at FROM schema_previews WHERE actor=?1 AND id=?2",
                &[json!(actor), json!(id)],
            )?
            .pop();
        let mut state = if let Some(old) = previous {
            let state: Progress =
                serde_json::from_str(old["state"].as_str().ok_or_else(Failure::internal)?)
                    .map_err(|_| Failure::internal())?;
            if state.snapshot != snapshot
                || old["expires_at"].as_i64().ok_or_else(Failure::internal)? <= now
            {
                return Err(stale());
            }
            state
        } else {
            if step != 0 {
                return Err(stale());
            }
            // At most 16 rows belong to this actor. Global cleanup alone could
            // leave a full expired queue and roll back on every failed start.
            self.query(
                "DELETE FROM schema_previews WHERE actor=?1 AND expires_at<=?2",
                &[json!(actor), json!(now)],
            )?;
            self.query("DELETE FROM schema_previews WHERE (actor,id) IN
                (SELECT actor,id FROM schema_previews WHERE expires_at<=?1 ORDER BY expires_at LIMIT 16)",
                &[json!(now)])?;
            if !self
                .query(
                    "SELECT 1 FROM schema_previews WHERE actor=?1 LIMIT 1 OFFSET 15",
                    &[json!(actor)],
                )?
                .is_empty()
            {
                return Err(limit());
            }
            Progress {
                snapshot,
                ..Progress::default()
            }
        };
        // Mutating dispatch serializes the read, comparison, page and checkpoint in one transaction.
        if step == state.step && !state.done {
            let schema = compile(row["turtle"].as_str().ok_or_else(Failure::internal)?)?;
            if schema.digest() != row["digest"] {
                return Err(stale());
            }
            if heads.iter().any(|h| h["ready"] != 1 || h["retired"] != 0) {
                state.done = true;
            } else {
                if let Some(head) = heads.get(state.index) {
                    self.preview_page(&schema, head, &mut state)?;
                }
                state.done = state.index == heads.len();
                state.complete = state.done;
            }
            state.step += 1;
            self.query(
                "INSERT INTO schema_previews(actor,id,expires_at,state) VALUES (?1,?2,?3,?4)
                 ON CONFLICT(actor,id) DO UPDATE SET state=excluded.state",
                &[
                    json!(actor),
                    json!(id),
                    json!(now.saturating_add(900)),
                    json!(json!(state).to_string()),
                ],
            )?;
        } else if state.step.checked_sub(1) != Some(step) {
            return Err(stale());
        }
        Ok(
            json!({"id":id,"digest":row["digest"],"done":state.done,"complete":state.complete,
            "step":state.step,"subjects":state.subjects,"findings":state.findings}),
        )
    }

    fn preview_page(
        &self,
        schema: &Schema,
        head: &Value,
        state: &mut Progress,
    ) -> Result<(), Failure> {
        let complete = self.schema_page(&head["id"], &state.after.clone(), |subject, terms| {
            state.findings += schema.check_subject(subject, terms)?.len() as u64;
            state.after = subject.into();
            state.subjects += 1;
            state.seen += terms.len() as u64;
            Ok(true)
        })?;
        if !complete {
            return Ok(());
        }
        if state.seen != head["assertions"] {
            return Err(stale());
        }
        state.index += 1;
        state.after.clear();
        state.seen = 0;
        Ok(())
    }

    pub(in crate::imports) fn schema_page(
        &self,
        revision: &Value,
        after: &str,
        mut visit: impl FnMut(&str, &[(String, String)]) -> Result<bool, Failure>,
    ) -> Result<bool, Failure> {
        // Plan whole subjects before fetching terms. The last group in the lookahead
        // may be partial. Never evaluate it if it reaches the extra row.
        let groups = self.query(
            "SELECT subject,count(*) AS n,sum(size) AS bytes FROM
              (SELECT subject,length(CAST(predicate AS BLOB))+length(CAST(object AS BLOB)) AS size
               FROM rdf_assertions WHERE revision=?1 AND subject>?2 ORDER BY subject,predicate,object LIMIT 1025)
             GROUP BY subject ORDER BY subject LIMIT 65",
            &[revision.clone(), json!(after)])?;
        let mut rows = 0;
        let mut bytes = 0;
        for (index, group) in groups.iter().enumerate() {
            let subject = group["subject"].as_str().ok_or_else(Failure::internal)?;
            let n = group["n"].as_u64().ok_or_else(Failure::internal)?;
            rows += n;
            bytes +=
                subject.len() as u64 + group["bytes"].as_u64().ok_or_else(Failure::internal)?;
            if rows > 1024 || bytes > 262144 || index == 64 {
                if index == 0 {
                    return Err(limit());
                }
                return Ok(false);
            }
            let terms = self
                .query(
                    "SELECT predicate,object FROM rdf_assertions WHERE revision=?1 AND subject=?2",
                    &[revision.clone(), json!(subject)],
                )?
                .into_iter()
                .map(|r| {
                    let text = |k: &str| {
                        r[k].as_str()
                            .map(str::to_owned)
                            .ok_or_else(Failure::internal)
                    };
                    Ok((text("predicate")?, text("object")?))
                })
                .collect::<Result<Vec<_>, Failure>>()?;
            if !visit(subject, &terms)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
