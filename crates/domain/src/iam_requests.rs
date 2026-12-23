//! Signed, grant-independent access requests held in the deployment ledger.
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    Db, Failure, MAX_BODY_BYTES, Operation, Reply, Request, Value,
    actions::canonical_json,
    authority::{action_mask, is_nostr_principal},
    deployment::{has_live_project_grant, revoked},
    forest::not_found,
    json, validate_id,
};

const MAX_TTL_SECONDS: i64 = 900;
const MAX_DURATION_SECONDS: i64 = 7 * 24 * 60 * 60;
const REQUESTER_PENDING_LIMIT: i64 = 8;
const REQUESTER_HOURLY_LIMIT: i64 = 32;
pub(super) const PROJECT_PENDING_LIMIT: i64 = 128;
const DEPLOYMENT_HOURLY_LIMIT: i64 = 1024;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Enrollment,
    Elevation,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Create {
    operation_id: String,
    kind: Kind,
    origin: String,
    project: String,
    principal: String,
    scope: String,
    permissions: Vec<String>,
    duration_seconds: i64,
    delegable: bool,
    reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    ticket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    request_ttl_seconds: Option<i64>,
}

impl Create {
    fn validate(&self, origin: &str, principal: &str) -> Result<(), Failure> {
        if !is_nostr_principal(&self.principal) {
            return Err(Failure::bad_request("invalid requester principal"));
        }
        if self.principal != principal {
            return Err(Failure::forbidden());
        }
        validate_id(&self.operation_id)?;
        validate_id(&self.project)?;
        tixology::validate_path(&self.scope)
            .map_err(|_| Failure::bad_request("invalid request scope"))?;
        action_mask(&self.permissions)?;
        for value in [&self.ticket, &self.agent_identity].into_iter().flatten() {
            validate_id(value)?;
        }
        if self.origin != origin
            || self.reason.trim().is_empty()
            || self.reason.len() > 2048
            || !(1..=MAX_DURATION_SECONDS).contains(&self.duration_seconds)
            || !(1..=MAX_TTL_SECONDS).contains(&self.request_ttl_seconds.unwrap_or(MAX_TTL_SECONDS))
        {
            return Err(Failure::bad_request("invalid access request binding"));
        }
        Ok(())
    }
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

pub(super) fn hex_lower(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn state(row: &Value, now: i64) -> Result<&str, Failure> {
    let raw = row["state"].as_str().ok_or_else(Failure::internal)?;
    let expiry = row["expires_at"].as_i64().ok_or_else(Failure::internal)?;
    Ok(if raw == "pending" && expiry <= now {
        "expired"
    } else {
        raw
    })
}

pub(super) fn response(row: &Value, now: i64, handoff: bool) -> Result<Value, Failure> {
    let request: Value =
        serde_json::from_str(row["document"].as_str().ok_or_else(Failure::internal)?)
            .map_err(|_| Failure::internal())?;
    let current = state(row, now)?;
    let mut reply = json!({
        "request_id": row["request_id"], "request_sha256": row["request_sha256"],
        "state": current, "request": request, "created_at": row["created_at"],
        "expires_at": row["expires_at"], "decided_at": row["decided_at"]
    });
    if handoff && current == "pending" {
        let token = row["link_secret"].as_str().ok_or_else(Failure::internal)?;
        let origin = row["origin"].as_str().ok_or_else(Failure::internal)?;
        let code = row["human_code"].as_str().ok_or_else(Failure::internal)?;
        let code = code
            .as_bytes()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| std::str::from_utf8(chunk).map_err(|_| Failure::internal()))
            .collect::<Result<Vec<_>, _>>()?
            .join("-");
        let link = format!("{origin}/v1/deployment/request#access={token}");
        reply["handoff"] = json!({"link":link,"code":code,"qr_payload":link});
        if let Ok(qr) = qrcode::QrCode::new(link.as_bytes()) {
            let modules: Vec<String> = qr
                .to_colors()
                .chunks(qr.width())
                .map(|row| {
                    row.iter()
                        .map(|color| match color {
                            qrcode::Color::Dark => '1',
                            qrcode::Color::Light => '0',
                        })
                        .collect()
                })
                .collect();
            reply["handoff"]["qr_modules"] = json!(modules);
        }
    }
    Ok(reply)
}

pub fn is_route(route: &str) -> bool {
    let path = route.split('?').next().unwrap_or_default();
    path == "/requests" || path.starts_with("/requests/")
}

pub fn dispatch(db: &dyn Db, req: &Request, origin: &str) -> Result<Reply, Failure> {
    dispatch_from(db, req, origin, None)
}

/// Access requests and administrator grant reviews contain private data.
pub fn is_private_route(route: &str) -> bool {
    is_route(route)
        || crate::is_human_run_route(route)
        || route.starts_with("/home/")
        || route == "/agents"
        || route.starts_with("/agents/")
        || matches!(
            route,
            "/home" | "/grants/list" | "/grants/preview" | "/grants/commit"
        )
}

/// Source attributes are taken from transport metadata by the host.
#[derive(Clone, Copy)]
pub enum Source {
    Peer(IpAddr),
    Network(u32),
}

pub fn dispatch_from(
    db: &dyn Db,
    req: &Request,
    origin: &str,
    source: Option<Source>,
) -> Result<Reply, Failure> {
    if req.body.len() > MAX_BODY_BYTES {
        return Err(Failure::new(413, "request body too large"));
    }
    if req.now > req.valid_until {
        return Err(Failure::new(401, "authentication event expired"));
    }
    if !is_nostr_principal(&req.principal) || revoked(db, &req.principal)? {
        return Err(
            if matches!(
                req.route.as_str(),
                "/requests/preview" | "/requests/pending"
            ) {
                not_found()
            } else {
                Failure::forbidden()
            },
        );
    }
    let op = Operation::new(db, req, "", 0);
    let path = req.route.split('/').collect::<Vec<_>>();
    match (req.method.as_str(), path.as_slice()) {
        ("POST", ["", "requests"]) => create(db, &op, origin, source),
        ("GET", ["", "requests", id]) if hex_lower(id, 48) && req.body.is_empty() => {
            let row = owned(&op, origin, id)?;
            Ok(Reply {
                status: 200,
                body: response(&row, req.now, false)?,
            })
        }
        ("POST", ["", "requests", id, "cancel"]) if hex_lower(id, 48) => cancel(&op, origin, id),
        _ => crate::deployment::iam_decisions::dispatch(&op, origin, &path),
    }
}

fn owned(op: &Operation<'_>, origin: &str, id: &str) -> Result<Value, Failure> {
    op.query(
        "SELECT * FROM deployment_iam_requests WHERE request_id=?1 AND origin=?2 AND principal=?3",
        &[json!(id), json!(origin), json!(op.req.principal)],
    )?
    .pop()
    .ok_or_else(not_found)
}

fn charge_source(op: &Operation<'_>, source: Option<Source>) -> Result<(), Failure> {
    let hour = op.req.now.div_euclid(3600);
    let epoch = op.query(
        "INSERT INTO deployment_iam_source_epoch(singleton,hour,salt)
         VALUES (1,?1,lower(hex(randomblob(32))))
         ON CONFLICT(singleton) DO UPDATE SET hour=excluded.hour,salt=excluded.salt
         WHERE deployment_iam_source_epoch.hour < excluded.hour RETURNING salt",
        &[json!(hour)],
    )?;
    let salt = if let Some(row) = epoch.first() {
        op.query("DELETE FROM deployment_iam_source_counts", &[])?;
        row["salt"].clone()
    } else {
        op.query("SELECT salt FROM deployment_iam_source_epoch", &[])?
            .pop()
            .ok_or_else(Failure::internal)?["salt"]
            .clone()
    };
    let mut hash = Sha256::new();
    hash.update(salt.as_str().ok_or_else(Failure::internal)?.as_bytes());
    match source {
        Some(Source::Peer(ip)) => match ip.to_canonical() {
            IpAddr::V4(ip) => hash.update(ip.to_string().as_bytes()),
            IpAddr::V6(ip) => {
                hash.update(b"ipv6-prefix:");
                hash.update(&ip.octets()[..8]);
            }
        },
        Some(Source::Network(asn)) => {
            hash.update(b"asn:");
            hash.update(asn.to_be_bytes());
        }
        None => {}
    }
    let bucket = format!("{:x}", hash.finalize());
    let charged = op.query(
        "INSERT INTO deployment_iam_source_counts(source,count) VALUES (?1,1)
         ON CONFLICT(source) DO UPDATE SET count=count+1 WHERE count<16 RETURNING count",
        &[json!(bucket)],
    )?;
    if charged.is_empty() {
        return Err(Failure::new(429, "access request source quota reached"));
    }
    Ok(())
}

fn create(
    db: &dyn Db,
    op: &Operation<'_>,
    origin: &str,
    source: Option<Source>,
) -> Result<Reply, Failure> {
    let input: Create = op.parse()?;
    input.validate(origin, &op.req.principal)?;
    let value = serde_json::to_value(&input).map_err(|_| Failure::internal())?;
    let document = canonical_json(&value)?;
    let digest = format!("{:x}", Sha256::digest(document.as_bytes()));
    let now = op.req.now;
    let expiry = now
        .checked_add(input.request_ttl_seconds.unwrap_or(MAX_TTL_SECONDS))
        .ok_or_else(Failure::internal)?;
    if let Some(row) = op.query(
        "SELECT * FROM deployment_iam_requests WHERE origin=?1 AND principal=?2 AND operation_id=?3",
        &[json!(origin), json!(op.req.principal), json!(input.operation_id)],
    )?.pop() {
        if row["request_sha256"] != digest {
            return Err(conflict("request operation already binds different input"));
        }
        return Ok(Reply { status:200, body: response(&row, now, true)? });
    }
    let granted = has_live_project_grant(db, &op.req.principal, &input.project, now)?;
    let quotas = op.query(
        "SELECT
           (SELECT count(*) FROM deployment_iam_requests
             WHERE origin=?1 AND principal=?2 AND state='pending' AND expires_at>?4) AS requester_pending,
           (SELECT count(*) FROM deployment_iam_requests
             WHERE origin=?1 AND principal=?2 AND created_at>?5) AS requester_recent,
           (SELECT count(*) FROM deployment_iam_requests
             WHERE origin=?1 AND project=?3 AND state='pending' AND expires_at>?4) AS project_pending,
           (SELECT count(*) FROM deployment_iam_requests
             WHERE origin=?1 AND created_at>?5) AS deployment_recent",
        &[json!(origin), json!(op.req.principal), json!(input.project), json!(now), json!(now.saturating_sub(3600))],
    )?.pop().ok_or_else(Failure::internal)?;
    for (key, limit) in [
        ("requester_pending", REQUESTER_PENDING_LIMIT),
        ("requester_recent", REQUESTER_HOURLY_LIMIT),
        (
            "project_pending",
            if granted { PROJECT_PENDING_LIMIT } else { 96 },
        ),
        (
            "deployment_recent",
            if granted {
                DEPLOYMENT_HOURLY_LIMIT
            } else {
                768
            },
        ),
    ] {
        if quotas[key].as_i64().ok_or_else(Failure::internal)? >= limit {
            return Err(Failure::new(429, "access request quota reached"));
        }
    }
    if !granted {
        charge_source(op, source)?;
    }
    op.consume_event()?;
    op.query(
        "DELETE FROM deployment_iam_requests WHERE request_id IN (
            SELECT request_id FROM deployment_iam_requests
            WHERE state IN ('pending','cancelled')
              AND CASE WHEN state='pending' THEN expires_at ELSE decided_at END <= ?1
            ORDER BY CASE WHEN state='pending' THEN expires_at ELSE decided_at END
            LIMIT 32
        )",
        &[json!(now.saturating_sub(3600))],
    )?;
    let row = op
        .query(
            "INSERT INTO deployment_iam_requests
          (request_id,origin,principal,project,operation_id,document,request_sha256,
           created_at,expires_at,state,link_secret,human_code)
         VALUES (lower(hex(randomblob(24))),?1,?2,?3,?4,?5,?6,?7,?8,
                 'pending',lower(hex(randomblob(32))),upper(hex(randomblob(10))))
         RETURNING *",
            &[
                json!(origin),
                json!(op.req.principal),
                json!(input.project),
                json!(input.operation_id),
                json!(document),
                json!(digest),
                json!(now),
                json!(expiry),
            ],
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
    Ok(Reply {
        status: 201,
        body: response(&row, now, true)?,
    })
}

fn cancel(op: &Operation<'_>, origin: &str, id: &str) -> Result<Reply, Failure> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Cancel {}
    let _: Cancel = op.parse()?;
    let row = owned(op, origin, id)?;
    let selected = match state(&row, op.req.now)? {
        "cancelled" => row,
        "pending" => {
            op.consume_event()?;
            op.query(
                "UPDATE deployment_iam_requests SET state='cancelled',decided_by=principal,decided_at=?4,
                    link_secret=NULL,human_code=NULL WHERE origin=?1 AND principal=?2 AND request_id=?3
                    AND state='pending' AND expires_at>?4 RETURNING *",
                &[json!(origin), json!(op.req.principal), json!(id), json!(op.req.now)],
            )?.pop().ok_or_else(|| conflict("access request is already terminal"))?
        }
        _ => return Err(conflict("access request is already terminal")),
    };
    Ok(Reply {
        status: 200,
        body: response(&selected, op.req.now, false)?,
    })
}

/// The credential opens a review workflow. It conveys no authority to decide.
#[derive(Clone, Copy)]
pub enum Handoff<'a> {
    Link(&'a str),
    Code(&'a str),
    RequestId(&'a str),
}

fn handoff_value(proof: Handoff<'_>) -> Result<(&'static str, String), Failure> {
    match proof {
        Handoff::RequestId(value) if hex_lower(value, 48) => Ok(("request_id", value.into())),
        Handoff::Link(value) if hex_lower(value, 64) => Ok(("link_secret", value.into())),
        Handoff::Code(value)
            if value.len() == 24
                && value.split('-').all(|part| {
                    part.len() == 4 && part.bytes().all(|byte| byte.is_ascii_hexdigit())
                }) =>
        {
            Ok(("human_code", value.replace('-', "").to_ascii_uppercase()))
        }
        _ => Err(not_found()),
    }
}

/// Lookup is internal. The caller must authenticate and authorize the reviewer
/// before exposing this response.
pub fn pending_handoff(
    db: &dyn Db,
    origin: &str,
    proof: Handoff<'_>,
    now: i64,
) -> Result<Value, Failure> {
    let (column, value) = handoff_value(proof)?;
    let row = query(
        db,
        &format!(
            "SELECT * FROM deployment_iam_requests WHERE origin=?1 AND {column}=?2
          AND state='pending' AND expires_at>?3"
        ),
        &[json!(origin), json!(value), json!(now)],
    )?
    .pop()
    .ok_or_else(not_found)?;
    response(&row, now, false)
}

#[derive(Clone, Copy)]
pub enum Decision {
    Approved,
    Denied,
}

/// Consume both handoff representations and record a decision on the exact
/// reviewed document. The caller must authorize the reviewer independently of the
/// handoff and combine this CAS with grant creation and audit in one transaction.
pub fn record_decision(
    db: &dyn Db,
    origin: &str,
    proof: Handoff<'_>,
    decider: &str,
    expected_digest: &str,
    decision: Decision,
    now: i64,
) -> Result<Value, Failure> {
    if !is_nostr_principal(decider) || revoked(db, decider)? {
        return Err(Failure::forbidden());
    }
    if !hex_lower(expected_digest, 64) {
        return Err(Failure::bad_request("invalid reviewed request digest"));
    }
    let (column, value) = handoff_value(proof)?;
    let requester = query(
        db,
        &format!(
            "SELECT principal FROM deployment_iam_requests WHERE origin=?1 AND {column}=?2
              AND state='pending' AND expires_at>?3 AND request_sha256=?4"
        ),
        &[
            json!(origin),
            json!(value),
            json!(now),
            json!(expected_digest),
        ],
    )?
    .pop()
    .ok_or_else(|| conflict("access request is unavailable or changed"))?;
    let requester = requester["principal"]
        .as_str()
        .ok_or_else(Failure::internal)?;
    if revoked(db, requester)? {
        return Err(Failure::forbidden());
    }

    let next = match decision {
        Decision::Approved => "approved",
        Decision::Denied => "denied",
    };
    let row = query(
        db,
        &format!(
            "UPDATE deployment_iam_requests SET state=?4,decided_by=?3,decided_at=?5,
            link_secret=NULL,human_code=NULL WHERE origin=?1 AND {column}=?2 AND principal<>?3
            AND state='pending' AND expires_at>?5 AND request_sha256=?6
         RETURNING *"
        ),
        &[
            json!(origin),
            json!(value),
            json!(decider),
            json!(next),
            json!(now),
            json!(expected_digest),
        ],
    )?
    .pop()
    .ok_or_else(|| conflict("access request is unavailable or changed"))?;
    response(&row, now, false)
}
