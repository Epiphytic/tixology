//! Private projects use the same deployment ledger as enrolled signers.
use super::*;

const PREFIX: &str = "home-";

pub fn is_human_home_project(project: &str) -> bool {
    project.strip_prefix(PREFIX).is_some_and(|suffix| {
        suffix.len() == 32
            && suffix
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    })
}

// NULL expiration means that at least one complete enrollment chain has no
// deadline. Keep each device tied to its actual enrollment grant.
const ELIGIBLE: &str = "
, enrollment AS (
    SELECT recipient, token, until FROM (
        SELECT recipient, token, coalesce(live_until, 9223372036854775807) AS until,
               row_number() OVER (
                   PARTITION BY recipient ORDER BY coalesce(live_until, 9223372036854775807) DESC, sequence DESC
               ) AS rank
        FROM live
        WHERE EXISTS (SELECT 1 FROM deployment_human_owners h WHERE h.owner=live.recipient)
          AND NOT EXISTS (SELECT 1 FROM deployment_devices d WHERE d.device=live.recipient)
    ) WHERE rank=1
), members AS (
    SELECT recipient AS owner, recipient, until, token FROM enrollment
    UNION ALL
    SELECT d.owner, d.device, min(e.until, coalesce(g.live_until, 9223372036854775807)),
           substr(e.token, 1, 32) || substr(g.token, 1, 32)
    FROM deployment_devices d
    JOIN deployment_human_home_devices h ON h.device=d.device AND h.owner=d.owner
    JOIN enrollment e ON e.recipient=d.owner
    JOIN live g ON g.generation=d.generation AND g.id=d.grant_id AND g.recipient=d.device
    WHERE d.revoked_at IS NULL
)";

pub(super) fn open(operation: &Operation<'_>, generation: i64) -> Result<Reply, Failure> {
    let req = operation.req;
    if !req.body.is_empty() {
        return Err(Failure::new(400, "home request body must be empty"));
    }
    recognize_passkey_owner(operation)?;
    let row = operation
        .query(
            &format!("{LIVE_DEPLOYMENT}{ELIGIBLE} SELECT owner FROM members WHERE recipient=?4"),
            &[
                json!(generation),
                Value::Null,
                json!(req.now),
                json!(req.principal),
            ],
        )?
        .pop()
        .ok_or_else(Failure::forbidden)?;
    operation.consume_event()?;
    let owner = &row["owner"];
    let created = operation.query(
        "INSERT INTO deployment_human_homes(owner, project)
         VALUES (?1, 'home-' || lower(hex(randomblob(16))))
         ON CONFLICT(owner) DO NOTHING RETURNING project",
        std::slice::from_ref(owner),
    )?;
    if !created.is_empty() {
        advance(operation.db)?;
    }
    let project = operation
        .query(
            "SELECT project FROM deployment_human_homes WHERE owner=?1",
            std::slice::from_ref(owner),
        )?
        .pop()
        .ok_or_else(Failure::internal)?;
    Ok(Reply {
        status: 200,
        body: json!({"owner":owner, "project":project["project"]}),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enroll {
    owner: String,
}

pub(super) fn dispatch(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
) -> Result<Reply, Failure> {
    match operation.req.route.as_str() {
        "/home" => open(operation, generation),
        "/home/enroll" if operation.req.principal == cold => {
            let input: Enroll = operation.parse()?;
            if input.owner == cold || !is_nostr_principal(&input.owner) {
                return Err(Failure::forbidden());
            }
            operation.consume_event()?;
            operation.query(
                &format!(
                    "{LIVE_DEPLOYMENT}
                 INSERT INTO deployment_human_owners(owner)
                 SELECT ?4 WHERE EXISTS (SELECT 1 FROM live WHERE recipient=?4)
                   AND NOT EXISTS (SELECT 1 FROM deployment_devices WHERE device=?4)
                 ON CONFLICT(owner) DO NOTHING"
                ),
                &[
                    json!(generation),
                    Value::Null,
                    json!(operation.req.now),
                    json!(input.owner),
                ],
            )?;
            require_owner(operation, generation, &input.owner)?;
            Ok(Reply {
                status: 200,
                body: json!({"owner": input.owner}),
            })
        }
        route if route.starts_with("/home/devices/") => {
            let device = &route["/home/devices/".len()..];
            if !is_nostr_principal(device) || !operation.req.body.is_empty() {
                return Err(crate::forest::not_found());
            }
            recognize_passkey_owner(operation)?;
            require_owner(operation, generation, &operation.req.principal)?;
            let permitted = operation.query(
                &format!(
                    "{LIVE_DEPLOYMENT}
                  SELECT 1 FROM deployment_devices d JOIN live g ON d.generation=g.generation
                    AND d.grant_id=g.id AND d.device=g.recipient
                  WHERE d.device=?4 AND d.owner=?5 AND d.revoked_at IS NULL"
                ),
                &[
                    json!(generation),
                    Value::Null,
                    json!(operation.req.now),
                    json!(device),
                    json!(operation.req.principal),
                ],
            )?;
            if permitted.is_empty() {
                return Err(crate::forest::not_found());
            }
            operation.consume_event()?;
            if !operation
                .query(
                    "INSERT INTO deployment_human_home_devices(device, owner)
                 VALUES (?1, ?2) ON CONFLICT(device) DO NOTHING RETURNING device",
                    &[json!(device), json!(operation.req.principal)],
                )?
                .is_empty()
            {
                advance(operation.db)?;
            }
            Ok(Reply {
                status: 200,
                body: json!({"device": device}),
            })
        }
        _ => Err(crate::forest::not_found()),
    }
}

fn require_owner(operation: &Operation<'_>, generation: i64, owner: &str) -> Result<(), Failure> {
    if operation
        .query(
            &format!("{LIVE_DEPLOYMENT}{ELIGIBLE} SELECT 1 FROM enrollment WHERE recipient=?4"),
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

fn recognize_passkey_owner(operation: &Operation<'_>) -> Result<(), Failure> {
    if !operation
        .query(
            "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='passkey_credentials'",
            &[],
        )?
        .is_empty()
    {
        operation.query(
            "INSERT INTO deployment_human_owners(owner)
             SELECT ?1 WHERE EXISTS (SELECT 1 FROM passkey_credentials WHERE account=?1)
               AND NOT EXISTS (SELECT 1 FROM deployment_devices WHERE device=?1)
             ON CONFLICT(owner) DO NOTHING",
            &[json!(operation.req.principal)],
        )?;
    }
    Ok(())
}

pub(super) fn grants(
    db: &dyn Db,
    generation: i64,
    project: &str,
    now: i64,
) -> Result<Vec<ProjectGrant>, Failure> {
    let rows = query(
        db,
        &format!(
            "{LIVE_DEPLOYMENT}{ELIGIBLE}
         SELECT m.owner, m.recipient, m.token, nullif(m.until, 9223372036854775807) AS expires_at
         FROM deployment_human_homes h JOIN members m ON m.owner=h.owner
         WHERE h.project=?4 ORDER BY m.recipient"
        ),
        &[json!(generation), Value::Null, json!(now), json!(project)],
    )?;
    let mut grants = Vec::new();
    for row in rows {
        let owner = row["owner"].as_str().ok_or_else(Failure::internal)?;
        let recipient = row["recipient"].as_str().ok_or_else(Failure::internal)?;
        let token = row["token"].as_str().ok_or_else(Failure::internal)?;
        for (tree, root, actions) in TREES {
            grants.push(ProjectGrant {
                id: format!("deployment-home-{token}-{tree}"),
                parent_id: None,
                issuer: owner.into(),
                recipient: recipient.into(),
                tree: tree.into(),
                branch: root.into(),
                actions: actions & !SECRETS_MANAGE,
                expires_at: row["expires_at"].as_i64(),
                delegable: 0,
                depth: 1,
            });
        }
    }
    Ok(grants)
}

/// Reject unknown and inaccessible home IDs alike before inspecting project storage.
pub fn authorize_human_home(
    db: &dyn Db,
    cold: &str,
    project: &str,
    principal: &str,
    now: i64,
) -> Result<(), Failure> {
    let generation = configure(db, cold, now)?;
    if is_human_home_project(project)
        && !query(
            db,
            &format!(
                "{LIVE_DEPLOYMENT}{ELIGIBLE}
           SELECT 1 FROM deployment_human_homes h JOIN members m ON m.owner=h.owner
           WHERE h.project=?4 AND m.recipient=?5"
            ),
            &[
                json!(generation),
                Value::Null,
                json!(now),
                json!(project),
                json!(principal),
            ],
        )?
        .is_empty()
    {
        return Ok(());
    }
    Err(crate::forest::not_found())
}
