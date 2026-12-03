use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::authority::{
    APPEND, CLAIM, READ, WRITE, action_mask, is_nostr_principal, validate_principal,
};
use crate::{Db, Failure, MAX_BODY_BYTES, Operation, Reply, Request, validate_id};

pub const DEPLOYMENT_MIGRATION: &str = include_str!("../../../migrations/deployment.sql");

const MAX_GRANTS: i64 = 2048;
const MAX_DEPTH: u8 = 32;
const PREFIX: &str = "deployment-";
const TREES: [(&str, &str, u8); 3] = [
    ("task", "/task/", READ | WRITE | CLAIM),
    ("spec", "/spec/", READ | WRITE),
    ("history", "/history/", READ | APPEND),
];

const LIVE_DEPLOYMENT: &str = "
WITH RECURSIVE live(id) AS (
    SELECT id FROM deployment_grants
    WHERE generation = ?1 AND parent_id IS NULL
      AND NOT EXISTS (SELECT 1 FROM deployment_anchors WHERE generation = ?1 AND revoked_at IS NOT NULL)
      AND recipient NOT IN (SELECT principal FROM deployment_revocations)
    UNION ALL
    SELECT g.id FROM live p
    JOIN deployment_grants g ON g.generation = ?1 AND g.parent_id = p.id
    WHERE g.recipient NOT IN (SELECT principal FROM deployment_revocations)
      AND (?2 IS NULL OR g.project IS NULL OR g.project = ?2)
)
";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct EpochRequest {
    id: String,
    recipient: String,
    expires_at: Option<i64>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct GrantRequest {
    id: String,
    parent_id: String,
    recipient: String,
    project: Option<String>,
    branch: Option<String>,
    actions: Option<Vec<String>>,
    expires_at: Option<i64>,
    delegable: Option<bool>,
}

#[derive(Debug, Deserialize, Serialize)]
struct DeploymentGrant {
    generation: i64,
    id: String,
    parent_id: Option<String>,
    issuer: String,
    recipient: String,
    project: Option<String>,
    branch: Option<String>,
    actions: Option<u8>,
    expires_at: Option<i64>,
    delegable: u8,
    depth: u8,
}

impl DeploymentGrant {
    fn projected(&self) -> impl Iterator<Item = ProjectGrant> + '_ {
        TREES.into_iter().filter_map(|(tree, root, actions)| {
            let branch = self.branch.as_deref().unwrap_or(root);
            if !branch.starts_with(root) {
                return None;
            }
            Some(ProjectGrant {
                id: format!("{PREFIX}{}-{}-{tree}", self.generation, self.id),
                issuer: self.issuer.clone(),
                recipient: self.recipient.clone(),
                tree: tree.into(),
                branch: branch.into(),
                actions: self.actions.unwrap_or(actions),
                expires_at: self.expires_at,
                delegable: self.delegable,
                depth: self.depth,
            })
        })
    }

    fn response(&self) -> Value {
        let roots = self
            .projected()
            .map(|p| (p.tree, json!(p.id)))
            .collect::<serde_json::Map<_, _>>();
        json!({
            "id": self.id, "parent_id": self.parent_id, "recipient": self.recipient,
            "project": self.project, "branch": self.branch, "expires_at": self.expires_at,
            "delegable": self.delegable != 0, "roots": roots
        })
    }
}

#[derive(Debug, Deserialize, Serialize)]
struct ProjectGrant {
    id: String,
    issuer: String,
    recipient: String,
    tree: String,
    branch: String,
    actions: u8,
    expires_at: Option<i64>,
    delegable: u8,
    depth: u8,
}

#[derive(Debug, Deserialize, Serialize)]
struct Revocation {
    principal: String,
    revoked_at: i64,
}

/// Trusted hosts transfer a snapshot internally from the deployment ledger to a
/// project transaction. Project callers never supply snapshots.
#[derive(Debug, Deserialize, Serialize)]
pub struct DeploymentSnapshot {
    version: i64,
    since: Option<i64>,
    grants: Vec<ProjectGrant>,
    revocations: Vec<Revocation>,
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

fn decode<T: DeserializeOwned>(row: Value) -> Result<T, Failure> {
    serde_json::from_value(row).map_err(|_| Failure::internal())
}

fn number(row: &Value, field: &str) -> Result<i64, Failure> {
    row[field].as_i64().ok_or_else(Failure::internal)
}

/// Read the latest ledger version, observing a new configured anchor atomically.
pub fn deployment_version(db: &dyn Db, cold: &str, now: i64) -> Result<i64, Failure> {
    configure(db, cold, now)?;
    current_version(db)
}

fn current_version(db: &dyn Db) -> Result<i64, Failure> {
    let rows = query(
        db,
        "SELECT version FROM deployment_version WHERE singleton = 1",
        &[],
    )?;
    number(&rows[0], "version")
}

fn advance(db: &dyn Db) -> Result<(), Failure> {
    query(
        db,
        "UPDATE deployment_version SET version = version + 1 WHERE singleton = 1",
        &[],
    )?;
    Ok(())
}

fn revoked(db: &dyn Db, principal: &str) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT principal FROM deployment_revocations WHERE principal = ?1
         UNION ALL
         SELECT principal FROM deployment_anchors WHERE principal = ?1 AND revoked_at IS NOT NULL",
        &[json!(principal)],
    )?
    .is_empty())
}

fn revoke(
    db: &dyn Db,
    generation: i64,
    cold: &str,
    principal: &str,
    now: i64,
) -> Result<(), Failure> {
    if principal == cold {
        query(
            db,
            "UPDATE deployment_anchors SET revoked_at = ?1 WHERE generation = ?2",
            &[json!(now), json!(generation)],
        )?;
        return advance(db);
    }

    query(
        db,
        "INSERT INTO deployment_revocations (principal, revoked_at, version)
         SELECT ?1, ?2, version + 1 FROM deployment_version WHERE singleton = 1",
        &[json!(principal), json!(now)],
    )?;
    advance(db)
}

/// Observe config in the same transaction as the ledger operation. Earlier
/// anchors stay in the ledger so restoring an old setting cannot revive them.
fn configure(db: &dyn Db, cold: &str, now: i64) -> Result<i64, Failure> {
    if !is_nostr_principal(cold) {
        return Err(Failure::bad_request("invalid deployment cold public key"));
    }
    let latest = query(
        db,
        "SELECT generation, principal FROM deployment_anchors ORDER BY generation DESC LIMIT 1",
        &[],
    )?;
    if let Some(latest) = latest.first() {
        if latest["principal"] == cold {
            return number(latest, "generation");
        }
        if revoked(db, cold)? {
            return Err(Failure::forbidden());
        }
        query(
            db,
            "UPDATE deployment_anchors SET revoked_at = coalesce(revoked_at, ?1) WHERE generation = ?2",
            &[json!(now), json!(number(latest, "generation")?)],
        )?;
    }
    let rows = query(
        db,
        "INSERT INTO deployment_anchors (principal, configured_version)
         SELECT ?1, version + 1 FROM deployment_version WHERE singleton = 1 RETURNING generation",
        &[json!(cold)],
    )?;
    advance(db)?;
    number(&rows[0], "generation")
}

fn validate_grant_id(id: &str) -> Result<(), Failure> {
    validate_id(id)?;
    if id.len() > 94 {
        return Err(Failure::bad_request("deployment grant ID exceeds 94 bytes"));
    }
    Ok(())
}

fn insert(db: &dyn Db, grant: &DeploymentGrant) -> Result<(), Failure> {
    let count = query(
        db,
        "SELECT count(*) AS total FROM deployment_grants WHERE generation = ?1",
        &[json!(grant.generation)],
    )?;
    if number(&count[0], "total")? >= MAX_GRANTS {
        return Err(Failure::new(409, "deployment grant limit reached"));
    }
    let rows = query(
        db,
        "INSERT INTO deployment_grants (
             generation, id, parent_id, issuer, recipient, project, branch, actions,
             expires_at, delegable, depth
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(generation, id) DO NOTHING RETURNING id",
        &[
            json!(grant.generation),
            json!(grant.id),
            json!(grant.parent_id),
            json!(grant.issuer),
            json!(grant.recipient),
            json!(grant.project),
            json!(grant.branch),
            json!(grant.actions),
            json!(grant.expires_at),
            json!(grant.delegable),
            json!(grant.depth),
        ],
    )?;
    if rows.is_empty() {
        return Err(Failure::new(409, "deployment grant ID already exists"));
    }
    advance(db)
}

fn issue_epoch(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
) -> Result<DeploymentGrant, Failure> {
    let req = operation.req;
    if req.principal != cold {
        return Err(Failure::forbidden());
    }
    let input: EpochRequest = operation.parse()?;
    validate_grant_id(&input.id)?;
    if !is_nostr_principal(&input.recipient) {
        return Err(Failure::bad_request(
            "expected a lowercase hex Nostr working key",
        ));
    }
    if input.recipient == cold
        || revoked(operation.db, &input.recipient)?
        || input.expires_at.is_some_and(|value| value <= req.now)
    {
        return Err(Failure::forbidden());
    }

    Ok(DeploymentGrant {
        generation,
        id: input.id,
        parent_id: None,
        issuer: cold.into(),
        recipient: input.recipient,
        project: None,
        branch: None,
        actions: None,
        expires_at: input.expires_at,
        delegable: 1,
        depth: 1,
    })
}

fn delegate(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
) -> Result<DeploymentGrant, Failure> {
    let req = operation.req;
    let input: GrantRequest = operation.parse()?;
    validate_grant_id(&input.id)?;
    validate_grant_id(&input.parent_id)?;
    validate_principal(&input.recipient)?;
    if let Some(project) = &input.project {
        validate_id(project)?;
    }
    let actions = match (&input.project, &input.branch, &input.actions) {
        (Some(_), Some(branch), Some(actions)) => {
            tixology::validate_path(branch)
                .map_err(|error| Failure::bad_request(error.to_string()))?;
            let mask = action_mask(actions)?;
            let supported = TREES
                .iter()
                .any(|(_, root, allowed)| branch.starts_with(root) && (allowed & mask) == mask);
            if !supported {
                return Err(Failure::bad_request("grant actions do not match its tree"));
            }
            Some(mask)
        }
        (_, None, None) => None,
        _ => {
            return Err(Failure::bad_request(
                "branch grants require a project, branch and actions",
            ));
        }
    };
    let parent: DeploymentGrant = operation
        .query(
            &format!(
                "{LIVE_DEPLOYMENT}
            SELECT g.* FROM live JOIN deployment_grants g ON g.generation = ?1 AND live.id = g.id
            WHERE g.id = ?3 AND g.recipient = ?4 AND g.delegable = 1
              AND (g.expires_at IS NULL OR g.expires_at > ?5)"
            ),
            &[
                json!(generation),
                json!(input.project),
                json!(input.parent_id),
                json!(req.principal),
                json!(req.now),
            ],
        )?
        .pop()
        .map(decode)
        .transpose()?
        .ok_or_else(Failure::forbidden)?;
    let expires_at = input.expires_at.or(parent.expires_at);
    if parent.depth >= MAX_DEPTH
        || parent
            .project
            .as_ref()
            .is_some_and(|scope| input.project.as_ref() != Some(scope))
        || parent.branch.as_ref().is_some_and(|scope| {
            input
                .branch
                .as_ref()
                .is_none_or(|branch| !branch.starts_with(scope))
        })
        || parent
            .actions
            .is_some_and(|allowed| actions.is_none_or(|mask| (allowed & mask) != mask))
        || expires_at.is_some_and(|value| value <= req.now)
        || parent
            .expires_at
            .zip(expires_at)
            .is_some_and(|(limit, value)| value > limit)
        || input.recipient == cold
        || revoked(operation.db, &input.recipient)?
    {
        return Err(Failure::forbidden());
    }
    Ok(DeploymentGrant {
        generation,
        id: input.id,
        parent_id: Some(input.parent_id),
        issuer: req.principal.clone(),
        recipient: input.recipient,
        project: input.project,
        branch: input.branch,
        actions,
        expires_at,
        delegable: u8::from(input.delegable.unwrap_or(true)),
        depth: parent.depth + 1,
    })
}

fn revoke_key(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    key: &str,
) -> Result<Value, Failure> {
    let req = operation.req;
    operation.parse_empty()?;
    validate_principal(key)?;
    if req.principal != cold {
        let epoch_key = !operation
            .query(
                "SELECT id FROM deployment_grants
             WHERE generation = ?1 AND recipient = ?2 AND parent_id IS NULL LIMIT 1",
                &[json!(generation), json!(key)],
            )?
            .is_empty();
        if key == cold || epoch_key || operation.query(
            &format!("{LIVE_DEPLOYMENT}
                SELECT g.id FROM live JOIN deployment_grants g ON g.generation = ?1 AND live.id = g.id
                WHERE g.recipient = ?3 AND g.project IS NULL AND g.delegable = 1
                  AND (g.expires_at IS NULL OR g.expires_at > ?4) LIMIT 1"),
            &[json!(generation), Value::Null, json!(req.principal), json!(req.now)],
        )?.is_empty() {
            return Err(Failure::forbidden());
        }
    }
    if !revoked(operation.db, key)? {
        revoke(operation.db, generation, cold, key, req.now)?;
    }
    Ok(json!({"principal": key, "revoked": true}))
}

/// Run a ledger request inside a host transaction and commit only on success.
/// The host verifies NIP-98 before dispatching writes.
pub fn dispatch_deployment(db: &dyn Db, req: &Request, cold: &str) -> Result<Reply, Failure> {
    if req.body.len() > MAX_BODY_BYTES {
        return Err(Failure::new(413, "request body too large"));
    }
    let generation = configure(db, cold, req.now)?;
    let cold_revoked = revoked(db, cold)?;
    let operation = Operation::new(db, req, "", 0);
    if req.method == "GET" && matches!(req.route.as_str(), "" | "/") {
        let epoch_initialized = !operation.query(
            "SELECT id FROM deployment_grants WHERE generation = ?1 AND parent_id IS NULL LIMIT 1",
            &[json!(generation)],
        )?.is_empty();
        let epoch = if cold_revoked {
            Value::Null
        } else {
            operation
                .query(
                    "SELECT id, recipient, expires_at FROM deployment_grants
                 WHERE generation = ?1 AND parent_id IS NULL
                   AND recipient NOT IN (SELECT principal FROM deployment_revocations)
                   AND (expires_at IS NULL OR expires_at > ?2)
                 ORDER BY sequence DESC LIMIT 1",
                    &[json!(generation), json!(req.now)],
                )?
                .pop()
                .unwrap_or(Value::Null)
        };
        return Ok(Reply {
            status: 200,
            body: json!({"cold_root": cold, "cold_revoked": cold_revoked, "epoch": epoch, "epoch_initialized": epoch_initialized}),
        });
    }
    if req.method != "POST" {
        return Err(Failure::new(404, "route not found"));
    }
    if cold_revoked || revoked(db, &req.principal)? || !is_nostr_principal(&req.principal) {
        return Err(Failure::forbidden());
    }
    operation.consume_event()?;
    let segments: Vec<_> = req.route.trim_start_matches('/').split('/').collect();
    let grant = match segments.as_slice() {
        ["epochs"] => issue_epoch(&operation, generation, cold)?,
        ["grants"] => delegate(&operation, generation, cold)?,
        ["keys", key, "revoke"] => {
            return revoke_key(&operation, generation, cold, key)
                .map(|body| Reply { status: 200, body });
        }
        _ => return Err(Failure::new(404, "route not found")),
    };
    insert(db, &grant)?;
    Ok(Reply {
        status: 201,
        body: grant.response(),
    })
}

/// Produce the versioned project projection in a serialized ledger transaction.
/// Expiration remains part of the projected grants and is evaluated per operation.
pub fn deployment_snapshot(
    db: &dyn Db,
    cold: &str,
    project: &str,
    now: i64,
) -> Result<DeploymentSnapshot, Failure> {
    deployment_snapshot_since(db, cold, project, now, None)
}

/// Read a projection and only the revocations added after the applied project
/// version. A host uses a full snapshot for an uninitialized project.
pub fn deployment_snapshot_since(
    db: &dyn Db,
    cold: &str,
    project: &str,
    now: i64,
    previous: Option<i64>,
) -> Result<DeploymentSnapshot, Failure> {
    validate_id(project)?;
    let generation = configure(db, cold, now)?;
    let version = current_version(db)?;
    if previous.is_some_and(|previous| previous < 0 || previous > version) {
        return Err(Failure::new(
            409,
            "invalid previous deployment authority version",
        ));
    }
    let mut grants = Vec::new();
    for row in query(
        db,
        &format!(
            "{LIVE_DEPLOYMENT}
            SELECT g.* FROM live JOIN deployment_grants g ON g.generation = ?1 AND live.id = g.id"
        ),
        &[json!(generation), json!(project)],
    )? {
        let grant: DeploymentGrant = decode(row)?;
        grants.extend(grant.projected());
    }
    let revocations = query(
        db,
        "SELECT principal, revoked_at FROM deployment_revocations WHERE version > ?1
         UNION ALL
         SELECT principal, coalesce(revoked_at, 0) AS revoked_at
         FROM deployment_anchors WHERE configured_version > ?1",
        &[json!(previous.unwrap_or_default())],
    )?
    .into_iter()
    .map(decode)
    .collect::<Result<_, _>>()?;
    Ok(DeploymentSnapshot {
        version,
        since: previous,
        grants,
        revocations,
    })
}

/// Return the last committed authority version, if a projection exists.
pub fn applied_deployment_version(db: &dyn Db) -> Result<Option<i64>, Failure> {
    if query(
        db,
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name = 'deployment_projection'",
        &[],
    )?
    .is_empty()
    {
        return Ok(None);
    }
    query(
        db,
        "SELECT version FROM deployment_projection WHERE singleton = 1",
        &[],
    )?
    .first()
    .map(|row| number(row, "version"))
    .transpose()
}

pub(super) fn owns_project(db: &dyn Db) -> Result<bool, Failure> {
    Ok(applied_deployment_version(db)?.is_some())
}

/// A host without live deployment configuration must never serve a previously
/// projected project with the legacy authority path.
pub fn require_legacy_authority(db: &dyn Db) -> Result<(), Failure> {
    if owns_project(db)? {
        return Err(Failure::forbidden());
    }
    Ok(())
}

pub(super) fn reserved_id(id: &str) -> bool {
    id.starts_with(PREFIX)
}

/// Preflight cold-mode bootstrap before a host allocates project storage.
pub fn authorize_deployment_bootstrap(
    snapshot: &DeploymentSnapshot,
    req: &Request,
) -> Result<(), Failure> {
    if req.method != "POST" || req.route != "/bootstrap" {
        return Err(Failure::forbidden());
    }
    bootstrap_recipient(req)?;
    let permitted = TREES.iter().all(|(tree, root, actions)| {
        snapshot.grants.iter().any(|grant| {
            grant.recipient == req.principal
                && grant.tree == *tree
                && grant.branch == *root
                && (grant.actions & actions) == *actions
                && grant.expires_at.is_none_or(|limit| limit > req.now)
        })
    });
    if !permitted {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn bootstrap_recipient(req: &Request) -> Result<(), Failure> {
    if !req.body.is_empty() && crate::parse_root_recipient(&req.body)? != req.principal {
        return Err(Failure::forbidden());
    }
    Ok(())
}

pub(super) fn bootstrap(operation: &Operation<'_>) -> Result<Value, Failure> {
    bootstrap_recipient(operation.req)?;
    let rows = operation.query(
        "SELECT id, issuer, recipient, tree, branch, actions, expires_at, delegable, deployment_depth AS depth
         FROM grants WHERE deployment_depth IS NOT NULL
           AND recipient = ?1 AND revoked_at IS NULL
           AND (expires_at IS NULL OR expires_at > ?2)
           AND recipient NOT IN (SELECT principal FROM revoked_keys)",
        &[json!(operation.req.principal), json!(operation.req.now)],
    )?;
    let grants: Vec<ProjectGrant> = rows.into_iter().map(decode).collect::<Result<_, _>>()?;
    if !TREES.iter().all(|(tree, root, actions)| {
        grants.iter().any(|grant| {
            grant.tree == *tree && grant.branch == *root && (grant.actions & actions) == *actions
        })
    }) {
        return Err(Failure::forbidden());
    }
    let public: Vec<_> = grants
        .into_iter()
        .map(|grant| {
            crate::authority::grant_response(
                grant.id,
                grant.issuer,
                grant.recipient,
                grant.tree,
                grant.branch,
                grant.actions,
                grant.expires_at,
                grant.delegable,
                grant.depth,
            )
        })
        .collect();
    Ok(json!({"grants": public}))
}

/// Reconcile only snapshots at least as recent as the last committed
/// projection. Run this and the project operation in serialized transactions.
pub fn reconcile_deployment(
    db: &dyn Db,
    snapshot: &DeploymentSnapshot,
    now: i64,
) -> Result<(), Failure> {
    let versions = query(
        db,
        "SELECT version FROM deployment_projection WHERE singleton = 1",
        &[],
    )?;
    let current = versions
        .first()
        .map(|row| number(row, "version"))
        .transpose()?;
    if current == Some(snapshot.version) {
        return Ok(());
    }
    if current.is_some_and(|current| current > snapshot.version) {
        return Err(Failure::new(409, "stale deployment authority snapshot"));
    }
    if snapshot
        .since
        .is_some_and(|start| current.is_none_or(|version| version < start))
    {
        return Err(Failure::new(
            409,
            "missing deployment authority snapshot version",
        ));
    }
    let grant_ids: Vec<_> = snapshot
        .grants
        .iter()
        .map(|grant| grant.id.as_str())
        .collect();
    let grant_ids = serde_json::to_string(&grant_ids).map_err(|_| Failure::internal())?;
    query(
        db,
        "UPDATE grants SET revoked_at = ?1
         WHERE parent_id IS NULL AND revoked_at IS NULL
           AND (deployment_depth IS NULL OR id NOT IN (
               SELECT value FROM json_each(?2)
           ))",
        &[json!(now), json!(grant_ids)],
    )?;
    for grants in snapshot.grants.chunks(128) {
        let grants = serde_json::to_string(grants).map_err(|_| Failure::internal())?;
        query(
        db,
        "INSERT INTO grants (
             id, issuer, recipient, tree, branch, actions, expires_at, delegable, depth, deployment_depth
         )
         SELECT value ->> '$.id', value ->> '$.issuer', value ->> '$.recipient',
                value ->> '$.tree', value ->> '$.branch', value ->> '$.actions',
                value ->> '$.expires_at', value ->> '$.delegable', 1, value ->> '$.depth'
         FROM json_each(?1) WHERE true
         ON CONFLICT(id) DO NOTHING",
        &[json!(grants)],
    )?;
    }
    for revocations in snapshot.revocations.chunks(512) {
        let revocations = serde_json::to_string(revocations).map_err(|_| Failure::internal())?;
        query(
            db,
            "INSERT INTO revoked_keys (principal, revoked_at)
             SELECT value ->> '$.principal', value ->> '$.revoked_at' FROM json_each(?1)
             WHERE true ON CONFLICT(principal) DO NOTHING",
            &[json!(revocations)],
        )?;
        crate::authority::release_unclaimable_leases(
            db,
            now,
            "SELECT id FROM grants WHERE recipient IN (SELECT value ->> '$.principal' FROM json_each(?2))",
            json!(revocations),
        )?;
    }
    query(
        db,
        "INSERT INTO deployment_projection (singleton, version) VALUES (1, ?1)
         ON CONFLICT(singleton) DO UPDATE SET version = excluded.version",
        &[json!(snapshot.version)],
    )?;

    crate::authority::release_unclaimable_leases(
        db,
        now,
        "SELECT id FROM grants WHERE revoked_at = ?2",
        json!(now),
    )
}
