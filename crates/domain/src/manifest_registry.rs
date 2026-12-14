//! Private publication and readback of signed, immutable manifest roots.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tixology_identity::evidence::registry::{self, Kind, Manifest};

use crate::{
    Failure, Operation,
    authority::{READ, WRITE},
    validate_id,
};

mod mirror;

const REGISTRY: &str = "/spec/registry/";
const PAGE_SIZE: usize = 32;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configure {
    origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Authority {
    grant_id: String,
    kind: Kind,
    enabled: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Attachment {
    path: String,
    content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    grant_id: String,
    envelope: String,
    payloads: Vec<Attachment>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    publisher: String,
    namespace: String,
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pinned {
    publisher: String,
    namespace: String,
    name: String,
    version: String,
    manifest_digest: String,
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    publisher: String,
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    namespace: String,
    after: Option<Cursor>,
}

impl From<&Manifest> for Key {
    fn from(manifest: &Manifest) -> Self {
        Self {
            publisher: manifest.publisher.clone(),
            namespace: manifest.namespace.clone(),
            name: manifest.name.clone(),
            version: manifest.version.clone(),
        }
    }
}

impl Pinned {
    fn key(&self) -> Key {
        Key {
            publisher: self.publisher.clone(),
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
        }
    }
}

impl Key {
    fn validate(&self) -> Result<(), Failure> {
        if registry::publisher(&self.publisher)
            && registry::namespace(&self.namespace)
            && registry::object_name(&self.name)
            && registry::version(&self.version)
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }

    fn branch(&self) -> String {
        format!("{REGISTRY}{}/", self.namespace)
    }

    fn sql(&self) -> [Value; 4] {
        [
            json!(self.namespace),
            json!(self.publisher),
            json!(self.name),
            json!(self.version),
        ]
    }
}

fn invalid() -> Failure {
    Failure::bad_request("invalid registry manifest or selector")
}
fn missing() -> Failure {
    Failure::new(404, "registry object not found")
}
fn revoked() -> Failure {
    Failure::new(410, "registry object is revoked")
}
fn stored_text<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}
fn stored<T: serde::de::DeserializeOwned>(row: &Value, key: &str) -> Result<T, Failure> {
    serde_json::from_str(stored_text(row, key)?).map_err(|_| Failure::internal())
}

fn verify_attachments(
    manifest: &Manifest,
    payloads: Vec<Attachment>,
) -> Result<BTreeMap<&str, String>, Failure> {
    if payloads.len() != manifest.payloads.len() {
        return Err(invalid());
    }
    let supplied = payloads
        .into_iter()
        .map(|item| (item.path, item.content))
        .collect::<BTreeMap<_, _>>();
    manifest
        .payloads
        .iter()
        .map(|file| {
            let data = supplied.get(&file.path).ok_or_else(invalid)?;
            Ok((
                file.path.as_str(),
                file.verify(data).map_err(|_| invalid())?,
            ))
        })
        .collect()
}

impl Operation<'_> {
    fn registry_signed_body(&self) -> Result<(), Failure> {
        if matches!(self.mechanism, Some("nostr" | "jwt_dpop" | "oidc_dpop")) {
            Ok(())
        } else {
            Err(Failure::new(
                403,
                "manifest registry requires a signed request body",
            ))
        }
    }

    fn manifest_registry_origin(&self) -> Result<Option<String>, Failure> {
        self.query(
            "SELECT origin FROM registry_identity WHERE singleton = 1",
            &[],
        )?
        .pop()
        .map(|row| stored_text(&row, "origin").map(str::to_owned))
        .transpose()
    }

    pub(super) fn configure_manifest_registry(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        self.require_project_administrator()?;
        let config: Configure = self.parse()?;
        if !registry::origin(&config.origin) {
            return Err(invalid());
        }
        if let Some(current) = self.manifest_registry_origin()? {
            if current != config.origin {
                return Err(Failure::new(409, "registry origin is immutable"));
            }
        } else {
            self.query(
                "INSERT INTO registry_identity VALUES (1, ?1)",
                &[json!(config.origin)],
            )?;
        }
        Ok(json!({"origin": config.origin}))
    }

    pub(super) fn set_manifest_registry_authority(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        self.require_project_administrator()?;
        self.manifest_registry_origin()?.ok_or_else(missing)?;
        let authority: Authority = self.parse()?;
        validate_id(&authority.grant_id)?;
        let kind = json!(authority.kind);
        if authority.enabled {
            let grant = self
                .live_grant(&authority.grant_id)?
                .ok_or_else(Failure::forbidden)?;
            if grant.tree != "spec"
                || !grant.branch.starts_with(REGISTRY)
                || grant.actions & WRITE == 0
                || !registry::publisher(&grant.recipient)
            {
                return Err(Failure::forbidden());
            }
            self.query(
                "INSERT INTO registry_publishers VALUES (?1, ?2) ON CONFLICT DO NOTHING",
                &[json!(authority.grant_id), kind.clone()],
            )?;
        } else {
            self.query(
                "DELETE FROM registry_publishers WHERE grant_id = ?1 AND kind = ?2",
                &[json!(authority.grant_id), kind.clone()],
            )?;
        }
        Ok(json!({"grant_id": authority.grant_id, "kind": kind, "enabled": authority.enabled}))
    }

    pub(super) fn publish_manifest_registry(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let origin = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let input: Publication = self.parse()?;
        validate_id(&input.grant_id)?;
        let grant = self
            .live_grant(&input.grant_id)?
            .filter(|grant| {
                grant.tree == "spec"
                    && grant.branch.starts_with(REGISTRY)
                    && grant.recipient == self.req.principal
                    && grant.actions & WRITE != 0
            })
            .ok_or_else(Failure::forbidden)?;
        let verified = registry::verify(input.envelope.as_bytes(), &grant.recipient, &origin)
            .map_err(|error| {
                if error == registry::Error::Scope {
                    Failure::forbidden()
                } else {
                    invalid()
                }
            })?;
        let manifest = verified.manifest;
        let key = Key::from(&manifest);
        if !key.branch().starts_with(&grant.branch)
            || self
                .query(
                    "SELECT 1 FROM registry_publishers WHERE grant_id = ?1 AND kind = ?2",
                    &[json!(input.grant_id), json!(manifest.kind)],
                )?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        let payloads = verify_attachments(&manifest, input.payloads)?;
        if let Some(previous) = self.manifest_registry_entry(&key)? {
            if previous["manifest_digest"] != verified.manifest_digest {
                return Err(Failure::new(409, "registry version is already committed"));
            }
            if self
                .manifest_registry_revocation(&verified.manifest_digest)?
                .is_some()
            {
                return Err(revoked());
            }
            return stored(&previous, "receipt");
        }
        self.consume_event()?;
        let receipt = json!({"format_version": 1, "origin": origin, "project": self.project,
            "publisher": manifest.publisher, "namespace": manifest.namespace, "name": manifest.name,
            "version": manifest.version, "kind": manifest.kind, "manifest_digest": verified.manifest_digest,
            "envelope_digest": registry::sha256(input.envelope.as_bytes()), "grant_id": grant.id,
            "event_id": self.req.event_id, "recorded_at": self.now_micros});
        self.query("INSERT INTO registry_manifests
                       (manifest_digest, origin, publisher, namespace, name, version, receipt, manifest, envelope, payloads)
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)", &[
            json!(verified.manifest_digest), json!(origin), json!(manifest.publisher), json!(manifest.namespace),
            json!(manifest.name), json!(manifest.version), json!(receipt.to_string()),
            json!(serde_json::to_string(&manifest).map_err(|_| Failure::internal())?), json!(input.envelope),
            json!(serde_json::to_string(&payloads).map_err(|_| Failure::internal())?),
        ])?;
        Ok(receipt)
    }

    fn manifest_registry_entry(&self, key: &Key) -> Result<Option<Value>, Failure> {
        Ok(self
            .query(
                "SELECT manifest_digest, receipt, manifest, envelope FROM registry_manifests
                       WHERE namespace = ?1 AND publisher = ?2 AND name = ?3 AND version = ?4",
                &key.sql(),
            )?
            .pop())
    }

    fn manifest_registry_read_entry(&self, key: &Key) -> Result<Value, Failure> {
        key.validate()?;
        if !self.permitted("spec", &key.branch(), READ)? {
            return Err(Failure::forbidden());
        }
        self.manifest_registry_entry(key)?.ok_or_else(missing)
    }

    fn manifest_registry_revocation(&self, digest: &str) -> Result<Option<Value>, Failure> {
        self.query(
            "SELECT receipt FROM registry_revocations WHERE manifest_digest = ?1",
            &[json!(digest)],
        )?
        .pop()
        .map(|row| stored(&row, "receipt"))
        .transpose()
    }

    pub(super) fn read_manifest_registry(&self, receipt_only: bool) -> Result<Value, Failure> {
        let key: Key = self.parse()?;
        let entry = self.manifest_registry_read_entry(&key)?;
        let receipt: Value = stored(&entry, "receipt")?;
        if receipt_only {
            return Ok(receipt);
        }
        if self
            .manifest_registry_revocation(stored_text(&entry, "manifest_digest")?)?
            .is_some()
        {
            return Err(revoked());
        }
        Ok(
            json!({"receipt": receipt, "manifest": stored::<Manifest>(&entry, "manifest")?, "envelope": entry["envelope"]}),
        )
    }

    pub(super) fn read_manifest_registry_payload(&self) -> Result<Value, Failure> {
        let input: Pinned = self.parse()?;
        let path = input
            .path
            .as_deref()
            .filter(|value| registry::path(value))
            .ok_or_else(invalid)?;
        let entry = self.manifest_registry_read_entry(&input.key())?;
        let digest = stored_text(&entry, "manifest_digest")?;
        if input.manifest_digest != digest {
            return Err(Failure::new(409, "registry manifest digest differs"));
        }
        if self.manifest_registry_revocation(digest)?.is_some() {
            return Err(revoked());
        }
        let manifest: Manifest = stored(&entry, "manifest")?;
        let file = manifest
            .payloads
            .iter()
            .find(|file| file.path == path)
            .ok_or_else(missing)?;
        let row = self
            .query(
                "SELECT payloads FROM registry_manifests WHERE manifest_digest = ?1",
                &[json!(digest)],
            )?
            .pop()
            .ok_or_else(Failure::internal)?;
        let payloads: BTreeMap<String, String> = stored(&row, "payloads")?;
        let content = payloads.get(path).ok_or_else(Failure::internal)?;
        file.verify(content).map_err(|_| Failure::internal())?;
        Ok(
            json!({"manifest_digest": digest, "path": path, "content": content, "sha256": file.sha256, "size": file.size}),
        )
    }

    pub(super) fn discover_manifest_registry(&self) -> Result<Value, Failure> {
        let input: List = self.parse()?;
        if !registry::namespace(&input.namespace) {
            return Err(invalid());
        }
        if !self.permitted("spec", &format!("{REGISTRY}{}/", input.namespace), READ)? {
            return Err(Failure::forbidden());
        }
        let (publisher, name, version) = if let Some(after) = input.after {
            if !registry::publisher(&after.publisher)
                || !registry::object_name(&after.name)
                || !registry::version(&after.version)
            {
                return Err(invalid());
            }
            (after.publisher, after.name, after.version)
        } else {
            (String::new(), String::new(), String::new())
        };
        let rows = self.query("SELECT m.publisher, m.name, m.version, m.receipt FROM registry_manifests m
                             WHERE m.namespace = ?1 AND (m.publisher, m.name, m.version) > (?2, ?3, ?4)
                               AND NOT EXISTS (SELECT 1 FROM registry_revocations r WHERE r.manifest_digest = m.manifest_digest)
                             ORDER BY m.publisher, m.name, m.version LIMIT ?5", &[
            json!(input.namespace), json!(publisher), json!(name), json!(version), json!(PAGE_SIZE + 1),
        ])?;
        let next = (rows.len() > PAGE_SIZE).then(|| {
            let last = &rows[PAGE_SIZE - 1];
            json!({"publisher": last["publisher"], "name": last["name"], "version": last["version"]})
        });
        let receipts = rows
            .iter()
            .take(PAGE_SIZE)
            .map(|row| stored::<Value>(row, "receipt"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(json!({"receipts": receipts, "next": next}))
    }

    pub(super) fn revoke_manifest_registry(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        self.require_project_administrator()?;
        let input: Pinned = self.parse()?;
        if input.path.is_some() {
            return Err(invalid());
        }
        let key = input.key();
        key.validate()?;
        let entry = self.manifest_registry_entry(&key)?.ok_or_else(missing)?;
        let digest = stored_text(&entry, "manifest_digest")?;
        if input.manifest_digest != digest {
            return Err(Failure::new(409, "registry manifest digest differs"));
        }
        if let Some(receipt) = self.manifest_registry_revocation(digest)? {
            return Ok(receipt);
        }
        self.consume_event()?;
        let publication = stored::<Value>(&entry, "receipt")?;
        let receipt = json!({"format_version": 1, "origin": publication["origin"], "project": self.project,
            "manifest_digest": digest, "publisher": input.publisher, "namespace": input.namespace,
            "name": input.name, "version": input.version, "revoked": true, "actor": self.req.principal,
            "event_id": self.req.event_id, "recorded_at": self.now_micros});
        self.query(
            "INSERT INTO registry_revocations VALUES (?1, ?2)",
            &[json!(digest), json!(receipt.to_string())],
        )?;
        Ok(receipt)
    }
}
