mod help;
mod preview;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    Failure, Operation,
    authority::{READ, validate_principal},
    forest::{not_found, tree},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    scope: String,
    principal: String,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    scope: String,
    name: String,
    version: String,
    turtle: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    scope: String,
    name: String,
    version: String,
    branch: String,
}

fn path(scope: &str) -> Result<(), Failure> {
    tixology::validate_path(scope).map_err(|e| Failure::bad_request(e.to_string()))?;
    if !matches!(tree(scope), "spec" | "history") {
        return Err(Failure::bad_request("expected spec or history scope"));
    }
    Ok(())
}

fn key(scope: &str, name: &str, version: &str) -> Result<(), Failure> {
    path(scope)?;
    for part in [name, version] {
        if part.is_empty()
            || part.len() > 64
            || !part
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err(Failure::bad_request("invalid schema name or version"));
        }
    }
    Ok(())
}

impl Operation<'_> {
    pub(crate) fn set_schema_authority(&self) -> Result<Value, Failure> {
        let Authority {
            scope,
            principal,
            enabled,
        } = self.parse()?;
        path(&scope)?;
        validate_principal(&principal)?;
        let root = self
            .management_root(&self.req.principal, tree(&scope))?
            .ok_or_else(Failure::forbidden)?;
        if enabled {
            self.query(
                "INSERT INTO schema_managers(scope,principal,issuer_root) VALUES (?1,?2,?3)
                 ON CONFLICT(principal,scope) DO UPDATE SET issuer_root=excluded.issuer_root",
                &[json!(scope), json!(principal), json!(root)],
            )?;
        } else {
            self.query(
                "DELETE FROM schema_managers WHERE scope=?1 AND principal=?2",
                &[json!(scope), json!(principal)],
            )?;
        }
        Ok(json!({"scope":scope, "principal":principal, "enabled":enabled}))
    }

    fn schema_reader(&self, scope: &str) -> Result<(), Failure> {
        if self.permitted_for(&self.req.principal, tree(scope), scope, READ)? {
            Ok(())
        } else {
            Err(Failure::forbidden())
        }
    }

    fn schema_manager(&self, scope: &str) -> Result<(), Failure> {
        self.schema_reader(scope)?;
        let actor = &self.req.principal;
        if self.management_root(actor, tree(scope))?.is_some() {
            return Ok(());
        }
        if self.query(
            "SELECT 1 FROM schema_managers m JOIN grants g ON g.id=m.issuer_root
             WHERE m.principal=?1 AND substr(?2,1,length(m.scope))=m.scope
             AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at>?3)
             AND NOT EXISTS (SELECT 1 FROM revoked_keys WHERE principal IN (m.principal,g.recipient))
             LIMIT 1",
            &[json!(actor),json!(scope),json!(self.req.now)],
        )?.is_empty() {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(crate) fn publish_schema(&self) -> Result<Value, Failure> {
        let Publication {
            scope,
            name,
            version,
            turtle,
        } = self.parse()?;
        key(&scope, &name, &version)?;
        self.schema_manager(&scope)?;
        let digest = super::schema_shapes::compile(&turtle)?.digest();
        let inserted = self.query(
            "INSERT INTO schema_versions(scope,name,version,digest,turtle,publisher,published_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(scope,name,version) DO NOTHING RETURNING version",
            &[
                json!(scope),
                json!(name),
                json!(version),
                json!(digest),
                json!(turtle),
                json!(self.req.principal),
                json!(self.req.now),
            ],
        )?;
        let receipt=self.query(
            "SELECT scope,name,version,digest FROM schema_versions WHERE scope=?1 AND name=?2 AND version=?3",
            &[json!(scope),json!(name),json!(version)],
        )?.pop().ok_or_else(Failure::internal)?;
        if receipt["digest"] != digest {
            return Err(Failure::new(409, "schema version already published"));
        }
        if !inserted.is_empty() {
            self.capture_schema_publication(&scope, &name, &version, &turtle)?;
        }
        Ok(receipt)
    }

    pub(crate) fn read_schema(&self) -> Result<Value, Failure> {
        let Lookup {
            scope,
            name,
            version,
            branch,
        } = self.parse()?;
        key(&scope, &name, &version)?;
        path(&branch)?;
        if !branch.starts_with(&scope) {
            return Err(Failure::bad_request("schema outside branch ancestry"));
        }
        self.schema_reader(&scope)?;
        self.schema_reader(&branch)?;
        self.query(
            "SELECT scope,name,version,digest,turtle FROM schema_versions WHERE scope=?1 AND name=?2 AND version=?3",
            &[json!(scope),json!(name),json!(version)],
        )?.pop().ok_or_else(not_found)
    }
}
