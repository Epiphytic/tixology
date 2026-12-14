//! Explicit, scoped transfer of original manifests between independent registries.
use std::collections::BTreeSet;

use super::*;

mod checkpoint;

const MAX_SITES: usize = 3;
const TRANSFER_BRANCH: &str = "/spec/registry-mirror/";

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Direction {
    Import,
    Export,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Export => "export",
        }
    }

    fn action(self) -> u8 {
        match self {
            Self::Import => WRITE,
            Self::Export => READ,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    direction: Direction,
    peer_origin: String,
    origin: String,
    namespace: String,
    publisher: String,
    kind: Kind,
    grant_id: String,
    enabled: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Object {
    origin: String,
    publisher: String,
    namespace: String,
    name: String,
    version: String,
    manifest_digest: String,
    kind: Kind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Export {
    object: Object,
    grant_id: String,
    target_origin: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    object: Object,
    grant_id: String,
    peer_origin: String,
    target_origin: String,
    route: Vec<String>,
    envelope: String,
    payloads: Vec<Attachment>,
}

impl Object {
    fn key(&self) -> Key {
        Key {
            publisher: self.publisher.clone(),
            namespace: self.namespace.clone(),
            name: self.name.clone(),
            version: self.version.clone(),
        }
    }

    fn validate(&self) -> Result<(), Failure> {
        self.key().validate()?;
        if !registry::origin(&self.origin) || !registry::digest(&self.manifest_digest) {
            return Err(invalid());
        }
        Ok(())
    }

    fn matches(&self, manifest: &Manifest) -> bool {
        self.origin == manifest.origin
            && self.publisher == manifest.publisher
            && self.namespace == manifest.namespace
            && self.name == manifest.name
            && self.version == manifest.version
            && self.kind == manifest.kind
    }

    fn rule(&self, direction: Direction, peer_origin: &str, grant_id: &str) -> Rule {
        Rule {
            direction,
            peer_origin: peer_origin.into(),
            origin: self.origin.clone(),
            namespace: self.namespace.clone(),
            publisher: self.publisher.clone(),
            kind: self.kind,
            grant_id: grant_id.into(),
            enabled: true,
        }
    }
}

impl Rule {
    fn validate(&self, local: &str) -> Result<(), Failure> {
        validate_id(&self.grant_id)?;
        if !registry::origin(&self.peer_origin)
            || self.peer_origin == local
            || !registry::origin(&self.origin)
            || !registry::namespace(&self.namespace)
            || !registry::publisher(&self.publisher)
        {
            return Err(invalid());
        }
        Ok(())
    }

    fn covers(&self, grant: &crate::authority::Grant) -> bool {
        grant.tree == "spec"
            && grant.branch
                == format!(
                    "{TRANSFER_BRANCH}{}/{}/",
                    self.direction.as_str(),
                    self.namespace
                )
            && grant.actions == self.direction.action()
            && grant.delegable == 0
    }

    fn sql(&self) -> [Value; 7] {
        [
            json!(self.direction.as_str()),
            json!(self.peer_origin),
            json!(self.origin),
            json!(self.namespace),
            json!(self.publisher),
            json!(self.kind),
            json!(self.grant_id),
        ]
    }
}

fn check_route(route: &[String], origin: &str, peer: &str, target: &str) -> Result<(), Failure> {
    if route.len() >= MAX_SITES {
        return Err(Failure::new(409, "registry mirror hop limit reached"));
    }
    if route.first().map(String::as_str) != Some(origin)
        || route.last().map(String::as_str) != Some(peer)
        || !route.iter().all(|site| registry::origin(site))
    {
        return Err(invalid());
    }
    if route.iter().collect::<BTreeSet<_>>().len() != route.len()
        || route.iter().any(|site| site == target)
    {
        return Err(Failure::new(409, "registry mirror cycle"));
    }
    Ok(())
}

fn checked_manifest(row: &Value, object: &Object) -> Result<Manifest, Failure> {
    let manifest: Manifest = stored(row, "manifest")?;
    if !object.matches(&manifest) || row["manifest_digest"] != object.manifest_digest {
        return Err(Failure::new(409, "registry mirror object pin differs"));
    }
    Ok(manifest)
}

fn payload_list(row: &Value) -> Result<Vec<Attachment>, Failure> {
    let payloads: BTreeMap<String, String> = stored(row, "payloads")?;
    Ok(payloads
        .into_iter()
        .map(|(path, content)| Attachment { path, content })
        .collect())
}

impl Operation<'_> {
    pub(crate) fn set_manifest_mirror_authority(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        self.require_project_administrator()?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let rule: Rule = self.parse()?;
        rule.validate(&local)?;
        if rule.enabled {
            if !self
                .live_grant(&rule.grant_id)?
                .is_some_and(|grant| rule.covers(&grant))
            {
                return Err(Failure::forbidden());
            }
            self.query(
                "INSERT INTO registry_mirror_rules VALUES (?1,?2,?3,?4,?5,?6,?7) ON CONFLICT DO NOTHING",
                &rule.sql(),
            )?;
        } else {
            self.query(
                "DELETE FROM registry_mirror_rules WHERE direction=?1 AND peer_origin=?2
                  AND original_origin=?3 AND namespace=?4 AND publisher=?5 AND kind=?6 AND grant_id=?7",
                &rule.sql(),
            )?;
        }
        Ok(json!({"enabled": rule.enabled}))
    }

    fn require_mirror_rule(&self, rule: &Rule, local: &str) -> Result<(), Failure> {
        rule.validate(local)?;
        let allowed = self
            .live_grant(&rule.grant_id)?
            .is_some_and(|grant| grant.recipient == self.req.principal && rule.covers(&grant));
        if !allowed
            || self.query(
                "SELECT 1 FROM registry_mirror_rules WHERE direction=?1 AND peer_origin=?2
                  AND original_origin=?3 AND namespace=?4 AND publisher=?5 AND kind=?6 AND grant_id=?7",
                &rule.sql(),
            )?.is_empty()
        {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    fn mirrored_entry(&self, object: &Object) -> Result<Option<Value>, Failure> {
        let mut parameters = vec![json!(object.origin)];
        parameters.extend(object.key().sql());
        Ok(self.query(
            "SELECT manifest_digest, receipt, manifest, envelope, payloads, route FROM registry_mirrored_manifests
             WHERE origin=?1 AND namespace=?2 AND publisher=?3 AND name=?4 AND version=?5",
            &parameters,
        )?.pop())
    }

    pub(crate) fn export_manifest_mirror(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let export: Export = self.parse()?;
        let object = export.object;
        object.validate()?;
        self.require_mirror_rule(
            &object.rule(Direction::Export, &export.target_origin, &export.grant_id),
            &local,
        )?;
        self.require_live_mirror_checkpoint(&object)?;
        let (row, route) = if object.origin == local {
            let mut row = self
                .manifest_registry_entry(&object.key())?
                .ok_or_else(missing)?;
            checked_manifest(&row, &object)?;
            if self
                .manifest_registry_revocation(&object.manifest_digest)?
                .is_some()
            {
                return Err(revoked());
            }
            let payload = self
                .query(
                    "SELECT payloads FROM registry_manifests WHERE manifest_digest=?1",
                    &[json!(object.manifest_digest)],
                )?
                .pop()
                .ok_or_else(Failure::internal)?;
            row["payloads"] = payload["payloads"].clone();
            (row, vec![local.clone()])
        } else {
            let row = self.mirrored_entry(&object)?.ok_or_else(missing)?;
            checked_manifest(&row, &object)?;
            let route = stored::<Vec<String>>(&row, "route")?;
            (row, route)
        };
        check_route(&route, &object.origin, &local, &export.target_origin)?;
        Ok(
            json!({"object": object, "peer_origin": local, "target_origin": export.target_origin,
                  "route": route, "envelope": row["envelope"], "payloads": payload_list(&row)?}),
        )
    }

    pub(crate) fn import_manifest_mirror(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let mut transfer: Transfer = self.parse()?;
        let object = transfer.object;
        object.validate()?;
        if transfer.target_origin != local {
            return Err(Failure::forbidden());
        }
        self.require_mirror_rule(
            &object.rule(Direction::Import, &transfer.peer_origin, &transfer.grant_id),
            &local,
        )?;
        let verified = registry::verify(
            transfer.envelope.as_bytes(),
            &object.publisher,
            &object.origin,
        )
        .map_err(|_| invalid())?;
        if !object.matches(&verified.manifest) || verified.manifest_digest != object.manifest_digest
        {
            return Err(invalid());
        }
        if verified.manifest.origin == local {
            return Err(Failure::new(
                409,
                "registry mirror cannot return to its origin",
            ));
        }
        check_route(
            &transfer.route,
            &object.origin,
            &transfer.peer_origin,
            &local,
        )?;
        self.require_live_mirror_checkpoint(&object)?;
        let payloads = verify_attachments(&verified.manifest, transfer.payloads)?;
        if let Some(previous) = self.mirrored_entry(&object)? {
            checked_manifest(&previous, &object)?;
            return stored(&previous, "receipt");
        }
        self.consume_event()?;
        transfer.route.push(local.clone());
        let receipt = json!({"format_version": 1, "object": object, "origin": local, "upstream_origin": transfer.peer_origin,
            "route": transfer.route, "envelope_digest": registry::sha256(transfer.envelope.as_bytes()),
            "upstream_principal": self.req.principal, "grant_id": transfer.grant_id,
            "event_id": self.req.event_id, "recorded_at": self.now_micros});
        self.query(
            "INSERT INTO registry_mirrored_manifests
                    (origin,publisher,namespace,name,version,manifest_digest,receipt,manifest,envelope,payloads,route)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)",
            &[
                json!(object.origin), json!(object.publisher), json!(object.namespace), json!(object.name),
                json!(object.version), json!(object.manifest_digest), json!(receipt.to_string()),
                json!(serde_json::to_string(&verified.manifest).map_err(|_| Failure::internal())?),
                json!(transfer.envelope), json!(serde_json::to_string(&payloads).map_err(|_| Failure::internal())?),
                json!(json!(transfer.route).to_string()),
            ],
        )?;
        Ok(receipt)
    }

    fn require_mirror_read(&self, object: &Object) -> Result<(), Failure> {
        if !self.permitted(
            "spec",
            &format!("{TRANSFER_BRANCH}read/{}/", object.namespace),
            READ,
        )? {
            return Err(Failure::forbidden());
        }
        Ok(())
    }

    pub(crate) fn read_manifest_mirror(&self, receipt_only: bool) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let object: Object = self.parse()?;
        object.validate()?;
        self.require_mirror_read(&object)?;
        if !receipt_only {
            self.require_live_mirror_checkpoint(&object)?;
        }
        let row = self.mirrored_entry(&object)?.ok_or_else(missing)?;
        let manifest = checked_manifest(&row, &object)?;
        if receipt_only {
            return stored(&row, "receipt");
        }
        Ok(
            json!({"receipt": stored::<Value>(&row, "receipt")?, "manifest": manifest,
                  "envelope": row["envelope"], "payloads": payload_list(&row)?}),
        )
    }
}
