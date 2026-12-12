mod change;
mod dry_run;

use super::{Progress, key, path, stale};
use crate::{
    Failure, Operation,
    authority::READ,
    forest::{not_found, tree},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Activate {
    scope: String,
    name: String,
    version: String,
    branch: String,
    mode: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    writes: bool,
    id: String,
    preview: String,
    expected_generation: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Effective {
    branch: String,
}

fn pin(row: &Value) -> Result<Value, Failure> {
    serde_json::from_str(row["pin"].as_str().ok_or_else(Failure::internal)?)
        .map_err(|_| Failure::internal())
}

impl Operation<'_> {
    pub(crate) fn effective_schema(&self) -> Result<Value, Failure> {
        let Effective { branch } = self.parse()?;
        path(&branch)?;
        self.schema_reader(&branch)?;
        let result = self.nearest(&branch, false)?;
        if let Some(pin) = result
            && self.visible(&pin)?
        {
            return Ok(json!({"pin":pin}));
        }
        Ok(json!({"pin":null}))
    }

    pub(in crate::imports) fn visible(&self, pin: &Value) -> Result<bool, Failure> {
        for key in ["scope", "branch"] {
            let p = pin[key].as_str().ok_or_else(Failure::internal)?;
            if !self.permitted_for(&self.req.principal, tree(p), p, READ)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(in crate::imports) fn nearest(
        &self,
        branch: &str,
        above: bool,
    ) -> Result<Option<Value>, Failure> {
        let ancestors: Vec<_> = branch
            .match_indices('/')
            .map(|(i, _)| &branch[..=i])
            .filter(|p| !above || *p != branch)
            .collect();
        let nearest = self.query(
            "SELECT a.pin FROM schema_heads h JOIN schema_activations a USING(branch,generation)
             WHERE h.branch IN (SELECT value FROM json_each(?1)) AND a.pin IS NOT NULL
             ORDER BY length(h.branch) DESC LIMIT 1",
            &[json!(json!(ancestors).to_string())],
        )?.pop();
        nearest.as_ref().map(pin).transpose()
    }

    pub(crate) fn activate_schema(&self) -> Result<Value, Failure> {
        let input: Activate = self.parse()?;
        let Activate {
            scope,
            name,
            version,
            branch,
            mode,
            writes,
            id,
            preview,
            expected_generation,
        } = &input;
        key(scope, name, version)?;
        path(branch)?;
        if (*writes && mode != "enforce")
            || !branch.starts_with(scope)
            || !matches!(mode.as_str(), "warn" | "enforce")
            || [id, preview].iter().any(|s| {
                s.is_empty()
                    || s.len() > 64
                    || !s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
            })
            || *expected_generation < 0
        {
            return Err(Failure::bad_request("invalid schema activation"));
        }
        self.schema_manager(branch)?;
        self.schema_reader(scope)?;
        let actor = &self.req.principal;
        let hash = format!("{:x}", Sha256::digest(json!(input).to_string()));
        if let Some(row) = self
            .query(
                "SELECT request_digest,pin FROM schema_activations WHERE actor=?1 AND id=?2",
                &[json!(actor), json!(id)],
            )?
            .pop()
        {
            if row["request_digest"] != hash {
                return Err(stale());
            }
            return pin(&row);
        }

        // The mutating route holds the project write transaction through both writes.
        let current = self
            .query(
                "SELECT generation FROM schema_heads WHERE branch=?1",
                &[json!(branch)],
            )?
            .pop();
        let previous = match current {
            None => 0,
            Some(row) => row["generation"].as_i64().ok_or_else(Failure::internal)?,
        };
        if previous != *expected_generation {
            return Err(stale());
        }
        let generation = previous.checked_add(1).ok_or_else(stale)?;
        let now = self.req.now;
        let digest = self.check_preview(scope, name, version, branch, mode, preview)?;
        let mut receipt = json!({"scope":scope,"name":name,"version":version,"branch":branch,"mode":mode,
            "generation":generation,"digest":digest});
        if *writes {
            receipt["writes"] = json!(true);
        }
        self.query(
            "INSERT INTO schema_activations(branch,generation,actor,id,request_digest,created_at,pin)
             VALUES (?1,?2,?3,?4,?5,?6,?7)",
            &[json!(branch), json!(generation), json!(actor), json!(id), json!(hash), json!(now), json!(receipt.to_string())],
        )?;
        self.set_head(branch, generation)?;
        Ok(receipt)
    }

    fn check_preview(
        &self,
        scope: &str,
        name: &str,
        version: &str,
        branch: &str,
        mode: &str,
        preview: &str,
    ) -> Result<Value, Failure> {
        let actor = &self.req.principal;
        let now = self.req.now;
        let saved = self
            .query(
                "SELECT state FROM schema_previews WHERE actor=?1 AND id=?2 AND expires_at>?3",
                &[json!(actor), json!(preview), json!(now)],
            )?
            .pop()
            .ok_or_else(stale)?;
        let state: Progress =
            serde_json::from_str(saved["state"].as_str().ok_or_else(Failure::internal)?)
                .map_err(|_| Failure::internal())?;
        let schema = self
            .query(
                "SELECT digest FROM schema_versions WHERE scope=?1 AND name=?2 AND version=?3",
                &[json!(scope), json!(name), json!(version)],
            )?
            .pop()
            .ok_or_else(not_found)?;
        let digest = &schema["digest"];
        if !state.done
            || !state.complete
            || (mode == "enforce" && state.findings > 0)
            || state.snapshot
                != self
                    .preview_snapshot(scope, name, version, branch, digest)?
                    .0
        {
            return Err(stale());
        }
        Ok(digest.clone())
    }

    fn set_head(&self, branch: &str, generation: i64) -> Result<(), Failure> {
        self.query(
            "INSERT INTO schema_heads(branch,generation) VALUES (?1,?2)
             ON CONFLICT(branch) DO UPDATE SET generation=excluded.generation",
            &[json!(branch), json!(generation)],
        )?;
        Ok(())
    }
}
