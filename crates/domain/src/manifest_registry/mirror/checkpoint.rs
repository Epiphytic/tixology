//! Metadata-only synchronization of original-publisher checkpoints.
use tixology_identity::evidence::registry::checkpoint::{self, Checkpoint, State};

use super::*;

const FRESH_FOR_SECONDS: i64 = 30;
const FUTURE_TOLERANCE_SECONDS: i64 = 5;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    object: Object,
    envelope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Delivery {
    object: Object,
    grant_id: String,
    peer_origin: String,
    target_origin: String,
    route: Vec<String>,
    envelope: String,
}

fn verified(envelope: &str, object: &Object, now: i64) -> Result<(Checkpoint, String), Failure> {
    let pin = checkpoint::Object {
        origin: object.origin.clone(),
        publisher: object.publisher.clone(),
        namespace: object.namespace.clone(),
        name: object.name.clone(),
        version: object.version.clone(),
        manifest_digest: object.manifest_digest.clone(),
        kind: object.kind,
    };
    let (checkpoint, digest) = checkpoint::verify(envelope.as_bytes(), &pin)
        .map_err(|_| Failure::bad_request("invalid signed registry checkpoint"))?;
    if checkpoint.issued_at > now.saturating_add(FUTURE_TOLERANCE_SECONDS) {
        return Err(Failure::bad_request(
            "registry checkpoint is from the future",
        ));
    }
    Ok((checkpoint, digest))
}

impl Operation<'_> {
    fn latest_mirror_checkpoint(&self, object: &Object) -> Result<Option<Value>, Failure> {
        let mut args = vec![json!(object.origin)];
        args.extend(object.key().sql());
        let row = self.query(
            "SELECT manifest_digest,kind,sequence,issued_at,state,checkpoint_digest,envelope,route,receipt
              FROM registry_mirror_checkpoints
             WHERE origin=?1 AND namespace=?2 AND publisher=?3 AND name=?4 AND version=?5
             ORDER BY sequence DESC LIMIT 1",
            &args,
        )?.pop();
        if row.as_ref().is_some_and(|row| {
            row["manifest_digest"] != object.manifest_digest || row["kind"] != json!(object.kind)
        }) {
            return Err(Failure::new(409, "registry checkpoint object pin differs"));
        }
        Ok(row)
    }

    pub(super) fn require_live_mirror_checkpoint(&self, object: &Object) -> Result<(), Failure> {
        if self
            .latest_mirror_checkpoint(object)?
            .is_some_and(|row| row["state"] == "withdrawn")
        {
            return Err(revoked());
        }
        Ok(())
    }

    fn save_mirror_checkpoint(
        &self,
        object: &Object,
        envelope: &str,
        route: Vec<String>,
        (checkpoint, digest): (Checkpoint, String),
        original_withdrawn: Option<bool>,
    ) -> Result<Value, Failure> {
        if let Some(previous) = self.latest_mirror_checkpoint(object)? {
            if previous["checkpoint_digest"] == digest {
                return stored(&previous, "receipt");
            }
            if previous["state"] == "withdrawn" {
                return Err(revoked());
            }
            let last_sequence = previous["sequence"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            let last_issued = previous["issued_at"]
                .as_i64()
                .ok_or_else(Failure::internal)?;
            if checkpoint.sequence <= last_sequence {
                if let Some(historical) = self
                    .query(
                        "SELECT receipt FROM registry_mirror_checkpoints WHERE checkpoint_digest=?1",
                        &[json!(digest)],
                    )?
                    .pop()
                {
                    return stored(&historical, "receipt");
                }
                return Err(Failure::new(
                    409,
                    "stale or conflicting registry checkpoint",
                ));
            }
            if checkpoint.issued_at < last_issued {
                return Err(Failure::new(
                    409,
                    "stale or conflicting registry checkpoint",
                ));
            }
        }
        if original_withdrawn
            .is_some_and(|withdrawn| withdrawn != (checkpoint.state == State::Withdrawn))
        {
            return Err(Failure::new(
                409,
                "checkpoint disagrees with original registry withdrawal state",
            ));
        }
        self.consume_event()?;
        let receipt = json!({
            "format_version": 1, "object": object, "checkpoint_digest": digest,
            "sequence": checkpoint.sequence, "issued_at": checkpoint.issued_at,
            "state": checkpoint.state, "route": route, "event_id": self.req.event_id,
            "recorded_at": self.now_micros, "transport_principal": self.req.principal,
        });
        self.query(
            "INSERT INTO registry_mirror_checkpoints
                (origin,publisher,namespace,name,version,manifest_digest,kind,sequence,issued_at,state,
                 checkpoint_digest,envelope,route,receipt)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            &[
                json!(object.origin), json!(object.publisher), json!(object.namespace), json!(object.name),
                json!(object.version), json!(object.manifest_digest), json!(object.kind), json!(checkpoint.sequence),
                json!(checkpoint.issued_at), json!(checkpoint.state), json!(digest), json!(envelope),
                json!(json!(route).to_string()), json!(receipt.to_string()),
            ],
        )?;
        Ok(receipt)
    }

    pub(crate) fn register_mirror_checkpoint(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        self.require_project_administrator()?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let input: Registration = self.parse()?;
        let object = input.object;
        object.validate()?;
        if object.origin != local {
            return Err(Failure::forbidden());
        }
        let row = self
            .manifest_registry_entry(&object.key())?
            .ok_or_else(missing)?;
        checked_manifest(&row, &object)?;
        let verified = verified(&input.envelope, &object, self.req.now)?;
        let withdrawn = self
            .manifest_registry_revocation(&object.manifest_digest)?
            .is_some();
        self.save_mirror_checkpoint(
            &object,
            &input.envelope,
            vec![local],
            verified,
            Some(withdrawn),
        )
    }

    pub(crate) fn export_mirror_checkpoint(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let export: Export = self.parse()?;
        let object = export.object;
        object.validate()?;
        self.require_mirror_rule(
            &object.rule(Direction::Export, &export.target_origin, &export.grant_id),
            &local,
        )?;
        let row = self.latest_mirror_checkpoint(&object)?;
        if object.origin == local
            && row.as_ref().is_none_or(|row| row["state"] != "withdrawn")
            && self
                .manifest_registry_revocation(&object.manifest_digest)?
                .is_some()
        {
            return Err(Failure::new(
                410,
                "original withdrawn; signed withdrawal checkpoint pending",
            ));
        }
        let row = row.ok_or_else(missing)?;
        let route: Vec<String> = stored(&row, "route")?;
        check_route(&route, &object.origin, &local, &export.target_origin)?;
        Ok(
            json!({"object":object, "peer_origin":local, "target_origin":export.target_origin,
            "route":route, "envelope":row["envelope"]}),
        )
    }

    pub(crate) fn import_mirror_checkpoint(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let mut delivery: Delivery = self.parse()?;
        let object = delivery.object;
        object.validate()?;
        if delivery.target_origin != local {
            return Err(Failure::forbidden());
        }
        self.require_mirror_rule(
            &object.rule(Direction::Import, &delivery.peer_origin, &delivery.grant_id),
            &local,
        )?;
        let verified = verified(&delivery.envelope, &object, self.req.now)?;
        check_route(
            &delivery.route,
            &object.origin,
            &delivery.peer_origin,
            &local,
        )?;
        if let Some(row) = self.mirrored_entry(&object)? {
            checked_manifest(&row, &object)?;
        }
        delivery.route.push(local);
        self.save_mirror_checkpoint(&object, &delivery.envelope, delivery.route, verified, None)
    }

    pub(crate) fn status_mirror_checkpoint(&self) -> Result<Value, Failure> {
        self.registry_signed_body()?;
        let object: Object = self.parse()?;
        object.validate()?;
        self.require_mirror_read(&object)?;
        let local = self.manifest_registry_origin()?.ok_or_else(missing)?;
        let payload = if object.origin == local {
            self.manifest_registry_entry(&object.key())?
        } else {
            self.mirrored_entry(&object)?
        };
        if let Some(row) = &payload {
            checked_manifest(row, &object)?;
        }
        let local_withdrawn = object.origin == local
            && self
                .manifest_registry_revocation(&object.manifest_digest)?
                .is_some();
        let row = self.latest_mirror_checkpoint(&object)?;
        let receipt = row
            .as_ref()
            .map(|row| stored::<Value>(row, "receipt"))
            .transpose()?;
        let signed_age = row
            .as_ref()
            .and_then(|row| row["issued_at"].as_i64())
            .map(|issued| self.req.now.saturating_sub(issued).max(0));
        let freshness =
            if local_withdrawn || row.as_ref().is_some_and(|row| row["state"] == "withdrawn") {
                "withdrawn"
            } else {
                match signed_age {
                    None => "unknown",
                    Some(age) if age >= FRESH_FOR_SECONDS => "stale",
                    Some(_) => "fresh",
                }
            };
        Ok(
            json!({"object":object, "freshness":freshness, "age_seconds":signed_age,
            "payload_present":payload.is_some(), "checkpoint_receipt":receipt}),
        )
    }
}
