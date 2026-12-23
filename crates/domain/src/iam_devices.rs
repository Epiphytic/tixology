//! Durable owner bindings for distinct, enrolled deployment device signers.
use super::*;

const PROOF_SECONDS: i64 = 300;
const MAX_PENDING_PER_OWNER: i64 = 16;
const MAX_PENDING: i64 = 1024;
const MAX_DEVICES_PER_OWNER: i64 = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepare {
    device: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    owner: String,
}

pub(super) fn dispatch(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
) -> Result<Reply, Failure> {
    let req = operation.req;
    let path: Vec<_> = req.route.split('/').collect();
    match (req.method.as_str(), path.as_slice()) {
        ("GET", ["", "devices"]) if req.body.is_empty() => list(operation, generation),
        ("POST", ["", "devices", "prepare"]) => prepare(operation, generation),
        ("POST", ["", "devices", "prove"]) => prove(operation, generation),
        ("POST", ["", "devices", device, "enroll"]) => enroll(operation, generation, cold, device),
        ("POST", ["", "devices", device, "revoke"]) => {
            revoke_device(operation, generation, cold, device)
        }
        _ => Err(crate::forest::not_found()),
    }
}

/// A durable account and its device keys are one party for access review.
pub(super) fn same_owner(
    operation: &Operation<'_>,
    actor: &str,
    requester: &str,
) -> Result<bool, Failure> {
    Ok(actor == requester
        || !operation
            .query(
                "SELECT 1 WHERE coalesce((SELECT owner FROM deployment_devices WHERE device=?1),?1)
                      = coalesce((SELECT owner FROM deployment_devices WHERE device=?2),?2)",
                &[json!(actor), json!(requester)],
            )?
            .is_empty())
}

fn list(operation: &Operation<'_>, generation: i64) -> Result<Reply, Failure> {
    let req = operation.req;
    let mut devices = operation.query(
        &format!(
            "{LIVE_DEPLOYMENT}
             SELECT d.*, EXISTS(SELECT 1 FROM live g WHERE g.generation=d.generation
                 AND g.id=d.grant_id AND g.recipient=d.device) AS live,
                 (revocation.principal IS NOT NULL OR EXISTS (
                     SELECT 1 FROM deployment_anchors a
                     WHERE a.principal=d.device AND a.revoked_at IS NOT NULL
                 )) AS revoked
             FROM deployment_devices d LEFT JOIN deployment_revocations revocation
                 ON revocation.principal=d.device
             WHERE d.owner=?4 ORDER BY d.enrolled_at,d.device LIMIT {MAX_DEVICES_PER_OWNER}"
        ),
        &[
            json!(generation),
            Value::Null,
            json!(req.now),
            json!(req.principal),
        ],
    )?;
    for device in &mut devices {
        for key in ["live", "revoked"] {
            device[key] = json!(device[key].as_i64() == Some(1));
        }
    }
    Ok(Reply {
        status: 200,
        body: json!({"owner":req.principal,"devices":devices}),
    })
}

fn require_owner(operation: &Operation<'_>, generation: i64, owner: &str) -> Result<(), Failure> {
    if !is_nostr_principal(owner)
        || operation
            .query(
                &format!(
                    "{LIVE_DEPLOYMENT}
             SELECT 1 FROM live WHERE recipient=?4 AND NOT EXISTS (
                SELECT 1 FROM deployment_devices WHERE device=?4
             ) LIMIT 1"
                ),
                &[
                    json!(generation),
                    Value::Null,
                    json!(operation.req.now),
                    json!(owner),
                ],
            )?
            .is_empty()
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn require_fresh(operation: &Operation<'_>, device: &str) -> Result<(), Failure> {
    if !is_nostr_principal(device)
        || revoked(operation.db, device)?
        || !operation.query(
            "SELECT 1 WHERE EXISTS (SELECT 1 FROM deployment_devices WHERE device=?1 OR owner=?1)
                OR EXISTS (SELECT 1 FROM deployment_anchors WHERE principal=?1)
                OR EXISTS (SELECT 1 FROM deployment_grants WHERE recipient=?1)",
            &[json!(device)],
        )?.is_empty()
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn prepare(operation: &Operation<'_>, generation: i64) -> Result<Reply, Failure> {
    let req = operation.req;
    let input: Prepare = operation.parse()?;
    require_owner(operation, generation, &req.principal)?;
    require_fresh(operation, &input.device)?;
    operation.consume_event()?;
    operation.query(
        "DELETE FROM deployment_device_proofs WHERE (device,owner) IN (
            SELECT device,owner FROM deployment_device_proofs WHERE expires_at<=?1
            ORDER BY expires_at LIMIT 32
        )",
        &[json!(req.now)],
    )?;
    operation.query(
        "DELETE FROM deployment_device_proofs WHERE device=?1 AND owner=?2
             AND (expires_at<=?3 OR generation<>?4)",
        &[
            json!(input.device),
            json!(req.principal),
            json!(req.now),
            json!(generation),
        ],
    )?;
    let existing = operation.query(
        "SELECT expires_at FROM deployment_device_proofs WHERE device=?1 AND owner=?2",
        &[json!(input.device), json!(req.principal)],
    )?;
    if let Some(proof) = existing.first() {
        return Ok(Reply {
            status: 200,
            body: json!({
                "device":input.device,"owner":req.principal,"expires_at":proof["expires_at"]
            }),
        });
    }
    let expires = req.now + PROOF_SECONDS;
    if operation.query(
        "INSERT INTO deployment_device_proofs (device,owner,generation,expires_at)
         SELECT ?1,?2,?3,?4
         WHERE (SELECT count(*) FROM deployment_device_proofs WHERE generation=?3 AND expires_at>?5)<?6
           AND (SELECT count(*) FROM deployment_device_proofs WHERE owner=?2 AND generation=?3 AND expires_at>?5)<?7
         RETURNING device",
        &[json!(input.device),json!(req.principal),json!(generation),json!(expires),
          json!(req.now),json!(MAX_PENDING),json!(MAX_PENDING_PER_OWNER)],
    )?.is_empty() {
        return Err(Failure::new(429, "pending device proof limit reached"));
    }
    Ok(Reply {
        status: 201,
        body: json!({
            "device":input.device,"owner":req.principal,"expires_at":expires
        }),
    })
}

fn prove(operation: &Operation<'_>, generation: i64) -> Result<Reply, Failure> {
    let req = operation.req;
    let input: Proof = operation.parse()?;
    require_owner(operation, generation, &input.owner)?;
    require_fresh(operation, &req.principal)?;
    let proof = operation
        .query(
            "SELECT expires_at FROM deployment_device_proofs
         WHERE device=?1 AND owner=?2 AND generation=?3 AND expires_at>?4",
            &[
                json!(req.principal),
                json!(input.owner),
                json!(generation),
                json!(req.now),
            ],
        )?
        .pop()
        .ok_or_else(crate::forest::not_found)?;
    operation.consume_event()?;
    operation.query(
        "UPDATE deployment_device_proofs SET event_id=?1
         WHERE device=?2 AND owner=?3 AND event_id IS NULL",
        &[
            json!(req.event_id),
            json!(req.principal),
            json!(input.owner),
        ],
    )?;
    Ok(Reply {
        status: 200,
        body: json!({
            "device":req.principal,"owner":input.owner,"expires_at":proof["expires_at"]
        }),
    })
}

fn enroll(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    device: &str,
) -> Result<Reply, Failure> {
    let req = operation.req;
    let mut input: GrantRequest = operation.parse()?;
    validate_external_grant_id(&input.id)?;
    if input.recipient != device || device == req.principal {
        return Err(Failure::forbidden());
    }
    let proof = operation
        .query(
            "SELECT event_id FROM deployment_device_proofs
         WHERE device=?1 AND owner=?2 AND generation=?3 AND expires_at>?4 AND event_id IS NOT NULL",
            &[
                json!(device),
                json!(req.principal),
                json!(generation),
                json!(req.now),
            ],
        )?
        .pop()
        .ok_or_else(crate::forest::not_found)?;
    require_owner(operation, generation, &req.principal)?;
    require_fresh(operation, device)?;
    let actions = branch_actions(&input)?.ok_or_else(|| {
        Failure::bad_request("device enrollment requires explicit project, branch, and actions")
    })?;
    input.delegable = Some(input.delegable.unwrap_or(false));
    let mut grant = delegate_grant(operation, generation, cold, input, Some(actions))?;
    // Keys deriving authority through an existing device cannot enroll siblings.
    if !operation
        .query(
            "WITH RECURSIVE lineage AS (
            SELECT parent_id,recipient FROM deployment_grants WHERE generation=?1 AND id=?2
            UNION ALL
            SELECT g.parent_id,g.recipient FROM lineage p JOIN deployment_grants g
                ON g.generation=?1 AND g.id=p.parent_id
         )
         SELECT 1 FROM lineage JOIN deployment_devices ON device=recipient LIMIT 1",
            &[json!(generation), json!(grant.parent_id)],
        )?
        .is_empty()
    {
        return Err(Failure::forbidden());
    }
    if !operation
        .query(
            "SELECT 1 WHERE (SELECT count(*) FROM deployment_devices WHERE owner=?1)>=?2",
            &[json!(req.principal), json!(MAX_DEVICES_PER_OWNER)],
        )?
        .is_empty()
    {
        return Err(Failure::new(429, "durable device inventory limit reached"));
    }
    operation.consume_event()?;
    insert(operation.db, &mut grant, req.now)?;
    let proof_event = &proof["event_id"];
    operation.query(
        "INSERT INTO deployment_devices(device,owner,generation,grant_id,proof_event_id,
            enrolled_at,enrolled_by,enrollment_event_id) VALUES (?1,?2,?3,?4,?5,?6,?2,?7)",
        &[
            json!(device),
            json!(req.principal),
            json!(generation),
            json!(grant.id),
            proof_event.clone(),
            json!(req.now),
            json!(req.event_id),
        ],
    )?;
    operation.query(
        "DELETE FROM deployment_device_proofs WHERE device=?1",
        &[json!(device)],
    )?;
    Ok(Reply {
        status: 201,
        body: json!({
            "owner":req.principal,"device":device,"grant":grant.response(),
            "enrolled_by":req.principal,"proof_event_id":proof_event,"enrollment_event_id":req.event_id
        }),
    })
}

fn revoke_device(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    device: &str,
) -> Result<Reply, Failure> {
    let req = operation.req;
    operation.parse_empty()?;
    let owned = operation.query(
        "SELECT owner FROM deployment_devices WHERE device=?1 AND owner=?2",
        &[json!(device), json!(req.principal)],
    )?;
    if owned.is_empty() {
        return Err(crate::forest::not_found());
    }
    require_owner(operation, generation, &req.principal)?;
    if protected_revocation_target(operation, generation, cold, device)? {
        require_key_revocation(operation, generation, cold, device)?;
    }
    operation.consume_event()?;
    if !revoked(operation.db, device)? {
        revoke(operation.db, generation, cold, device, req.now)?;
        ensure_superuser(operation, generation)?;
        record_revocation(operation, device)?;
    }
    Ok(Reply {
        status: 200,
        body: json!({"device":device,"revoked":true}),
    })
}

pub(super) fn record_revocation(operation: &Operation<'_>, device: &str) -> Result<(), Failure> {
    let req = operation.req;
    operation.query(
        "UPDATE deployment_devices SET revoked_at=?1,revoked_by=?2,revocation_event_id=?3
         WHERE device=?4 AND revoked_at IS NULL",
        &[
            json!(req.now),
            json!(req.principal),
            json!(req.event_id),
            json!(device),
        ],
    )?;
    Ok(())
}
