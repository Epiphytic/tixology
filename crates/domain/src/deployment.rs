#[path = "iam_agents.rs"]
mod iam_agents;
#[path = "iam_attachment_delegations.rs"]
pub mod iam_attachment_delegations;
#[path = "iam_attachment_models.rs"]
pub mod iam_attachment_models;
#[path = "iam_conversation_attachments.rs"]
pub mod iam_conversation_attachments;
#[path = "iam_conversations.rs"]
pub(crate) mod iam_conversations;
#[path = "iam_human_runs.rs"]
pub(super) mod iam_human_runs;
#[path = "iam_pairings.rs"]
pub(crate) mod iam_pairings;
#[path = "iam_sessions.rs"]
pub(super) mod iam_sessions;
pub use iam_agents::require_agent_conversation;
pub use iam_conversations::require_queued_message;
#[path = "iam_decisions.rs"]
pub(super) mod iam_decisions;
#[path = "iam_devices.rs"]
mod iam_devices;
#[path = "iam_home.rs"]
mod iam_home;
pub use iam_home::{authorize_human_home, is_human_home_project};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::authority::{
    APPEND, APPROVE, CLAIM, READ, SECRETS_MANAGE, SUGGEST, WRITE, action_mask, is_nostr_principal,
    validate_principal,
};
use crate::{Db, Failure, MAX_BODY_BYTES, Operation, Reply, Request, validate_id};

pub const DEPLOYMENT_MIGRATION: &str = concat!(
    include_str!("../../../migrations/deployment.sql"),
    include_str!("../../../migrations/deployment_attachment_models.sql")
);

const MAX_GRANTS: i64 = 2048;
const MAX_DEPTH: u8 = 32;
const PREFIX: &str = "deployment-";
const IAM_GRANT_PREFIX: &str = "iam-";
const TREES: [(&str, &str, u8); 3] = [
    (
        "task",
        "/task/",
        READ | WRITE | CLAIM | SUGGEST | APPROVE | SECRETS_MANAGE,
    ),
    ("spec", "/spec/", READ | WRITE | SUGGEST | APPROVE),
    ("history", "/history/", READ | APPEND),
];

const LIVE_DEPLOYMENT: &str = "
WITH RECURSIVE live AS (
    SELECT deployment_grants.*, expires_at AS live_until FROM deployment_grants
    WHERE generation = ?1 AND parent_id IS NULL AND (expires_at IS NULL OR expires_at > ?3)
      AND NOT EXISTS (SELECT 1 FROM deployment_anchors WHERE generation = ?1 AND revoked_at IS NOT NULL)
      AND recipient NOT IN (SELECT principal FROM deployment_revocations)
      AND NOT EXISTS (SELECT 1 FROM deployment_grant_revocations r
                      WHERE r.generation = ?1 AND r.grant_id = deployment_grants.id)
    UNION ALL
    SELECT g.*, CASE
        WHEN g.expires_at IS NULL THEN p.live_until
        WHEN p.live_until IS NULL THEN g.expires_at
        ELSE min(g.expires_at, p.live_until) END
    FROM live p
    CROSS JOIN deployment_grants g INDEXED BY deployment_grants_parent ON g.generation = ?1 AND g.parent_id = p.id
    WHERE (g.expires_at IS NULL OR g.expires_at > ?3)
      AND g.recipient NOT IN (SELECT principal FROM deployment_revocations)
      AND NOT EXISTS (SELECT 1 FROM deployment_grant_revocations r
                      WHERE r.generation = ?1 AND r.grant_id = g.id)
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

#[derive(Clone, Debug, Deserialize, Serialize)]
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

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Role {
    Viewer,
    Contributor,
    Maintainer,
    ProjectAdministrator,
    DeploymentSuperuser,
    Custom,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Contributor => "contributor",
            Self::Maintainer => "maintainer",
            Self::ProjectAdministrator => "project-administrator",
            Self::DeploymentSuperuser => "deployment-superuser",
            Self::Custom => "custom",
        }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RoleRequest {
    id: String,
    parent_id: Option<String>,
    recipient: String,
    role: Role,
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
    token: String,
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
            let actions = self.actions.map_or(actions, |mask| mask & actions);
            if actions == 0 {
                return None;
            }
            Some(ProjectGrant {
                id: format!("{PREFIX}{}-{tree}", self.token),
                parent_id: None,
                issuer: self.issuer.clone(),
                recipient: self.recipient.clone(),
                tree: tree.into(),
                branch: branch.into(),
                actions,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    parent_id: Option<String>,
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
    version: i64,
    principal: String,
    revoked_at: i64,
}

/// Trusted hosts transfer a snapshot internally from the deployment ledger to a
/// project transaction. Project callers never supply snapshots.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct DeploymentVersion {
    pub version: i64,
    pub ledger: String,
    pub revision: String,
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Serialize)]
pub struct DeploymentProgress {
    cursor: i64,
    #[serde(flatten)]
    tip: DeploymentVersion,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct DeploymentSnapshot {
    version: DeploymentVersion,
    since: Option<DeploymentVersion>,
    after: Option<DeploymentProgress>,
    next: Option<i64>,
    grants: Vec<ProjectGrant>,
    #[serde(default)]
    secret_managers: Vec<Value>,
    revocations: Vec<Revocation>,
}

impl DeploymentSnapshot {
    pub fn is_complete(&self) -> bool {
        self.next.is_none()
    }
}

const REVOCATION_PAGE_SIZE: usize = 512;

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
pub fn deployment_version(db: &dyn Db, cold: &str, now: i64) -> Result<DeploymentVersion, Failure> {
    configure(db, cold, now)?;
    current_version(db)
}

fn current_version(db: &dyn Db) -> Result<DeploymentVersion, Failure> {
    query(
        db,
        "SELECT v.version, v.ledger, r.revision
         FROM deployment_version v JOIN deployment_revisions r ON r.version = v.version
         WHERE v.singleton = 1",
        &[],
    )?
    .pop()
    .map(decode)
    .transpose()?
    .ok_or_else(Failure::internal)
}

fn advance(db: &dyn Db) -> Result<(), Failure> {
    query(
        db,
        "UPDATE deployment_version SET version = version + 1 WHERE singleton = 1",
        &[],
    )?;
    query(
        db,
        "INSERT INTO deployment_revisions (version, revision)
         SELECT version, lower(hex(randomblob(32))) FROM deployment_version WHERE singleton = 1",
        &[],
    )?;
    Ok(())
}

pub(super) fn revoked(db: &dyn Db, principal: &str) -> Result<bool, Failure> {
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

fn insert(db: &dyn Db, grant: &mut DeploymentGrant, now: i64) -> Result<(), Failure> {
    let count = query(
        db,
        "SELECT count(*) AS total FROM deployment_grants WHERE generation = ?1",
        &[json!(grant.generation)],
    )?;
    if number(&count[0], "total")? >= MAX_GRANTS {
        let live = query(
            db,
            &format!("{LIVE_DEPLOYMENT} SELECT count(*) AS total FROM live"),
            &[json!(grant.generation), Value::Null, json!(now)],
        )?;
        if number(&live[0], "total")? >= MAX_GRANTS {
            return Err(Failure::new(409, "active deployment grant limit reached"));
        }
    }
    let rows = query(
        db,
        "INSERT INTO deployment_grants (
             generation, id, token, parent_id, issuer, recipient, project, branch, actions,
             expires_at, delegable, depth
         ) VALUES (?1, ?2, lower(hex(randomblob(32))), ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
         ON CONFLICT(generation, id) DO NOTHING RETURNING token",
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
    let row = rows
        .first()
        .ok_or_else(|| Failure::new(409, "deployment grant ID already exists"))?;
    grant.token = row["token"].as_str().ok_or_else(Failure::internal)?.into();
    advance(db)
}

fn validate_external_grant_id(id: &str) -> Result<(), Failure> {
    validate_id(id)?;
    if id.starts_with(IAM_GRANT_PREFIX) {
        return Err(Failure::bad_request(
            "grant ID prefix is reserved for IAM decisions",
        ));
    }
    Ok(())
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
    validate_external_grant_id(&input.id)?;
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
        token: String::new(),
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
    let input: GrantRequest = operation.parse()?;
    validate_external_grant_id(&input.id)?;
    let actions = branch_actions(&input)?;
    delegate_grant(operation, generation, cold, input, actions)
}

fn branch_actions(input: &GrantRequest) -> Result<Option<u8>, Failure> {
    match (&input.project, &input.branch, &input.actions) {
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
            Ok(Some(mask))
        }
        (_, None, None) => Ok(None),
        _ => Err(Failure::bad_request(
            "branch grants require a project, branch and actions",
        )),
    }
}

fn delegate_grant(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    input: GrantRequest,
    actions: Option<u8>,
) -> Result<DeploymentGrant, Failure> {
    let req = operation.req;
    validate_id(&input.id)?;
    validate_id(&input.parent_id)?;
    validate_principal(&input.recipient)?;
    if let Some(project) = &input.project {
        validate_id(project)?;
    }
    let parent: DeploymentGrant = operation
        .query(
            &format!(
                "{LIVE_DEPLOYMENT}
            SELECT * FROM live WHERE id = ?4 AND recipient = ?5 AND delegable = 1"
            ),
            &[
                json!(generation),
                json!(input.project),
                json!(req.now),
                json!(input.parent_id),
                json!(req.principal),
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
        token: String::new(),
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

// A legacy unrestricted delegate can act across projects, but cannot
// administer deployment authority. Only named administrators can do both.
const NAMED_SUPERUSER: &str = "EXISTS (
    SELECT 1 FROM deployment_role_audit a WHERE a.generation = g.generation
        AND a.grant_id = g.id AND a.role = 'deployment-superuser'
)";

fn ensure_superuser(operation: &Operation<'_>, generation: i64) -> Result<(), Failure> {
    let missing = operation.query(
        &format!(
            "{LIVE_DEPLOYMENT}
         SELECT 1 WHERE EXISTS (
             SELECT 1 FROM deployment_role_audit
             WHERE generation = ?1 AND role = 'deployment-superuser'
         ) AND NOT EXISTS (SELECT 1 FROM live g WHERE {NAMED_SUPERUSER})"
        ),
        &[json!(generation), Value::Null, json!(operation.req.now)],
    )?;
    if missing.is_empty() {
        Ok(())
    } else {
        Err(Failure::new(
            409,
            "cannot remove the last permanent deployment superuser",
        ))
    }
}

fn enroll_role(operation: &Operation<'_>, generation: i64, cold: &str) -> Result<Reply, Failure> {
    let input: RoleRequest = operation.parse()?;
    let (grant, action) = prepare_role(operation, generation, cold, &input)?;
    commit_role(operation, grant, action, input.role)
}

fn prepare_role(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    input: &RoleRequest,
) -> Result<(DeploymentGrant, &'static str), Failure> {
    validate_external_grant_id(&input.id)?;
    let req = operation.req;
    if !is_nostr_principal(&input.recipient) {
        return Err(Failure::bad_request(
            "expected a lowercase hex Nostr public key",
        ));
    }
    let superuser = matches!(input.role, Role::DeploymentSuperuser);
    let custom = matches!(input.role, Role::Custom);
    if superuser == input.project.is_some()
        || (custom && (input.branch.is_none() || input.actions.is_none()))
        || (!custom && (input.branch.is_some() || input.actions.is_some()))
        || (superuser && (input.expires_at.is_some() || input.delegable == Some(false)))
    {
        return Err(Failure::bad_request(
            "invalid scope, rights or duration for role",
        ));
    }
    let role_delegates = matches!(
        input.role,
        Role::ProjectAdministrator | Role::DeploymentSuperuser | Role::Custom
    );
    if !role_delegates && input.delegable == Some(true) {
        return Err(Failure::bad_request("role does not permit delegation"));
    }
    let (grant, action) = if let Some(parent_id) = input.parent_id.clone() {
        let grant_input = GrantRequest {
            id: input.id.clone(),
            parent_id,
            recipient: input.recipient.clone(),
            project: input.project.clone(),
            branch: input.branch.clone(),
            actions: input.actions.clone(),
            expires_at: input.expires_at,
            delegable: Some(input.delegable.unwrap_or(role_delegates && !custom)),
        };
        let actions = match input.role {
            Role::Viewer => Some(READ),
            Role::Contributor => Some(READ | WRITE | CLAIM | SUGGEST),
            Role::Maintainer => Some(READ | WRITE | CLAIM | SUGGEST | APPROVE | APPEND),
            Role::ProjectAdministrator => {
                Some(READ | WRITE | CLAIM | SUGGEST | APPROVE | APPEND | SECRETS_MANAGE)
            }
            Role::DeploymentSuperuser => None,
            Role::Custom => branch_actions(&grant_input)?,
        };
        let grant = delegate_grant(operation, generation, cold, grant_input, actions)?;
        if superuser
            && operation
                .query(
                    &format!(
                        "{LIVE_DEPLOYMENT} SELECT 1 FROM live g WHERE g.id = ?4 AND ({NAMED_SUPERUSER})"
                    ),
                    &[
                        json!(generation),
                        Value::Null,
                        json!(req.now),
                        json!(grant.parent_id),
                    ],
                )?
                .is_empty()
        {
            return Err(Failure::forbidden());
        }
        (grant, "enroll")
    } else {
        if !superuser
            || req.principal != cold
            || input.recipient == cold
            || revoked(operation.db, &input.recipient)?
        {
            return Err(Failure::forbidden());
        }
        let previous = operation.query(
            "SELECT 1 FROM deployment_role_audit WHERE role = 'deployment-superuser' LIMIT 1",
            &[],
        )?;
        (
            DeploymentGrant {
                generation,
                id: input.id.clone(),
                token: String::new(),
                parent_id: None,
                issuer: cold.into(),
                recipient: input.recipient.clone(),
                project: None,
                branch: None,
                actions: None,
                expires_at: None,
                delegable: 1,
                depth: 1,
            },
            if previous.is_empty() {
                "bootstrap"
            } else {
                "recover"
            },
        )
    };
    Ok((grant, action))
}

fn commit_role(
    operation: &Operation<'_>,
    mut grant: DeploymentGrant,
    action: &str,
    role: Role,
) -> Result<Reply, Failure> {
    let req = operation.req;
    insert(operation.db, &mut grant, req.now)?;
    operation.query(
        "INSERT INTO deployment_role_audit (generation, grant_id, role, action, actor, event_id, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        &[json!(grant.generation), json!(grant.id), json!(role.name()), json!(action),
          json!(req.principal), json!(req.event_id), json!(req.now)],
    )?;
    let mut body = grant.response();
    body["role"] = json!(role.name());
    Ok(Reply { status: 201, body })
}

fn revoke_grant(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    id: &str,
) -> Result<Reply, Failure> {
    operation.parse_empty()?;
    validate_id(id)?;
    revocable(operation, generation, cold, id)?;
    commit_revocation(operation, generation, id)
}

fn revocable(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    id: &str,
) -> Result<DeploymentGrant, Failure> {
    operation
        .query(
            &format!(
                "{LIVE_DEPLOYMENT}
         SELECT target.* FROM deployment_grants target
         WHERE target.generation = ?1 AND target.id = ?4
           AND (?5 = ?6 OR EXISTS (
               SELECT 1 FROM live g WHERE g.recipient = ?5 AND
                   ((g.id = target.parent_id AND g.delegable = 1) OR ({NAMED_SUPERUSER}))
           ))"
            ),
            &[
                json!(generation),
                Value::Null,
                json!(operation.req.now),
                json!(id),
                json!(operation.req.principal),
                json!(cold),
            ],
        )?
        .pop()
        .map(decode)
        .transpose()?
        .ok_or_else(Failure::forbidden)
}

fn commit_revocation(
    operation: &Operation<'_>,
    generation: i64,
    id: &str,
) -> Result<Reply, Failure> {
    let req = operation.req;
    let inserted = operation.query(
        "INSERT INTO deployment_grant_revocations (generation, grant_id, revoked_at, actor, event_id)
         VALUES (?1, ?2, ?3, ?4, ?5)
         ON CONFLICT(generation, grant_id) DO NOTHING RETURNING grant_id",
        &[json!(generation), json!(id), json!(req.now), json!(req.principal), json!(req.event_id)],
    )?;
    if !inserted.is_empty() {
        ensure_superuser(operation, generation)?;
        advance(operation.db)?;
    }
    Ok(Reply {
        status: 200,
        body: json!({"id": id, "revoked": true}),
    })
}

fn protected_revocation_target(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    key: &str,
) -> Result<bool, Failure> {
    Ok(key == cold
        || !operation
            .query(
                &format!(
                    "SELECT 1 FROM deployment_grants g WHERE g.generation=?1 AND g.recipient=?2
             AND (g.parent_id IS NULL OR ({NAMED_SUPERUSER})) LIMIT 1"
                ),
                &[json!(generation), json!(key)],
            )?
            .is_empty())
}

fn require_key_revocation(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    key: &str,
) -> Result<(), Failure> {
    let req = operation.req;
    validate_principal(key)?;
    if req.principal != cold
        && (key == cold
            || operation
                .query(
                    &format!(
                        "{LIVE_DEPLOYMENT}
             SELECT 1 FROM live g WHERE g.recipient = ?4 AND (
                 {NAMED_SUPERUSER}
                 OR (g.parent_id IS NULL AND NOT EXISTS (
                     SELECT 1 FROM live g WHERE g.recipient = ?5 AND ({NAMED_SUPERUSER})
                 ))
             ) AND NOT EXISTS (
                 SELECT 1 FROM deployment_grants g WHERE g.generation = ?1
                   AND g.recipient = ?5 AND g.parent_id IS NULL AND NOT ({NAMED_SUPERUSER})
             ) LIMIT 1"
                    ),
                    &[
                        json!(generation),
                        Value::Null,
                        json!(req.now),
                        json!(req.principal),
                        json!(key),
                    ],
                )?
                .is_empty())
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn revoke_key(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    key: &str,
) -> Result<Value, Failure> {
    let req = operation.req;
    operation.parse_empty()?;
    require_key_revocation(operation, generation, cold, key)?;
    operation.consume_event()?;
    if !operation
        .query(
            "SELECT 1 FROM deployment_agent_sessions WHERE worker=?1",
            &[json!(key)],
        )?
        .is_empty()
    {
        if req.principal != cold {
            return Err(Failure::forbidden());
        }
        operation.query(
            "INSERT INTO deployment_agent_session_cancellations
             SELECT id,?1,'',?2 FROM deployment_agent_sessions WHERE worker=?3
             ON CONFLICT DO NOTHING",
            &[json!(req.event_id), json!(req.now), json!(key)],
        )?;
    }
    if !revoked(operation.db, key)? {
        revoke(operation.db, generation, cold, key, req.now)?;
        // The configured cold root can intentionally shut down its whole generation.
        if key != cold {
            ensure_superuser(operation, generation)?;
            iam_devices::record_revocation(operation, key)?;
        }
    }
    Ok(json!({"principal": key, "revoked": true}))
}

pub fn require_passkey_signer(
    db: &dyn Db,
    cold: &str,
    principal: &str,
    now: i64,
) -> Result<(), Failure> {
    let generation = configure(db, cold, now)?;
    if !is_nostr_principal(principal) || revoked(db, cold)? || revoked(db, principal)? {
        return Err(Failure::forbidden());
    }
    if principal == cold
        || !query(
            db,
            &format!("{LIVE_DEPLOYMENT} SELECT 1 FROM live WHERE recipient=?4 LIMIT 1"),
            &[json!(generation), Value::Null, json!(now), json!(principal)],
        )?
        .is_empty()
    {
        Ok(())
    } else {
        Err(Failure::forbidden())
    }
}

pub(super) fn has_live_project_grant(
    db: &dyn Db,
    principal: &str,
    project: &str,
    now: i64,
) -> Result<bool, Failure> {
    let generation = query(
        db,
        "SELECT max(generation) AS generation FROM deployment_anchors",
        &[],
    )?
    .pop()
    .ok_or_else(Failure::internal)?;
    Ok(!query(
        db,
        &format!(
            "{LIVE_DEPLOYMENT} SELECT 1 FROM live WHERE recipient=?4
             AND (project IS NULL OR project=?2) LIMIT 1"
        ),
        &[
            generation["generation"].clone(),
            json!(project),
            json!(now),
            json!(principal),
        ],
    )?
    .is_empty())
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
        let epoch_initialized = !operation
            .query(
                &format!(
                    "SELECT 1 FROM deployment_grants g WHERE g.generation = ?1
                        AND g.parent_id IS NULL AND NOT ({NAMED_SUPERUSER}) LIMIT 1"
                ),
                &[json!(generation)],
            )?
            .is_empty();
        let epoch = if cold_revoked {
            Value::Null
        } else {
            operation
                .query(
                    &format!(
                        "SELECT g.id, g.recipient, g.expires_at FROM deployment_grants g
                 WHERE g.generation = ?1 AND g.parent_id IS NULL AND NOT ({NAMED_SUPERUSER})
                   AND g.recipient NOT IN (SELECT principal FROM deployment_revocations)
                   AND NOT EXISTS (SELECT 1 FROM deployment_grant_revocations r
                                   WHERE r.generation = g.generation AND r.grant_id = g.id)
                   AND (g.expires_at IS NULL OR g.expires_at > ?2)
                 ORDER BY g.sequence DESC LIMIT 1"
                    ),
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
    if req.route == "/devices"
        || req.route.starts_with("/devices/")
        || req.route == "/agents"
        || req.route.starts_with("/agents/")
    {
        if req.now > req.valid_until {
            return Err(Failure::new(401, "authentication event expired"));
        }
        if cold_revoked || revoked(db, &req.principal)? || !is_nostr_principal(&req.principal) {
            return Err(Failure::forbidden());
        }
        if req.route == "/agents" || req.route.starts_with("/agents/") {
            return iam_agents::dispatch(&operation, generation, cold);
        }
        return iam_devices::dispatch(&operation, generation, cold);
    }
    if req.method != "POST" {
        return Err(Failure::new(404, "route not found"));
    }
    if cold_revoked || revoked(db, &req.principal)? || !is_nostr_principal(&req.principal) {
        return Err(Failure::forbidden());
    }
    if req.route == "/home" || req.route.starts_with("/home/") {
        if req.now > req.valid_until {
            return Err(Failure::new(401, "authentication event expired"));
        }
        return iam_home::dispatch(&operation, generation, cold);
    }
    let segments: Vec<_> = req
        .route
        .strip_prefix('/')
        .unwrap_or_default()
        .split('/')
        .collect();
    if let ["keys", key, "revoke"] = segments.as_slice() {
        return revoke_key(&operation, generation, cold, key)
            .map(|body| Reply { status: 200, body });
    }
    operation.consume_event()?;
    let mut grant = match segments.as_slice() {
        [
            "secrets",
            action @ ("designate" | "withdraw" | "checkout" | "renew" | "release"),
        ] => {
            let body = operation.manage_secrets_at(action, true)?;
            advance(db)?;
            return Ok(Reply { status: 200, body });
        }
        ["epochs"] => issue_epoch(&operation, generation, cold)?,
        ["grants", "list"] => return admin_list(&operation, generation),
        ["grants", "preview"] => return admin_change(&operation, generation, cold, false),
        ["grants", "commit"] => return admin_change(&operation, generation, cold, true),
        ["grants"] => delegate(&operation, generation, cold)?,
        ["roles"] => return enroll_role(&operation, generation, cold),
        ["grants", id, "revoke"] => return revoke_grant(&operation, generation, cold, id),
        _ => return Err(Failure::new(404, "route not found")),
    };
    insert(db, &mut grant, req.now)?;
    Ok(Reply {
        status: 201,
        body: grant.response(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminPage {
    project: String,
    after: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "action", content = "input", rename_all = "snake_case")]
enum AdminChange {
    Grant(GrantRequest),
    Role(RoleRequest),
    Revoke(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminReview {
    project: String,
    change: AdminChange,
    review_digest: Option<String>,
}

fn admin_list(operation: &Operation<'_>, generation: i64) -> Result<Reply, Failure> {
    let input: AdminPage = operation.parse()?;
    validate_id(&input.project)?;
    if let Some(id) = &input.after {
        validate_id(id)?;
    }
    const PAGE_SIZE: usize = 32;
    let mut rows = operation.query(
        &format!(
            "{LIVE_DEPLOYMENT} SELECT DISTINCT target.* FROM live target
             WHERE target.id > ?5 AND
             (target.recipient = ?4 OR EXISTS (SELECT 1 FROM live g
              WHERE g.recipient = ?4 AND ((target.parent_id = g.id AND g.delegable = 1)
               OR ({NAMED_SUPERUSER}))))
             ORDER BY target.id LIMIT ?6"
        ),
        &[
            json!(generation),
            json!(input.project),
            json!(operation.req.now),
            json!(operation.req.principal),
            json!(input.after.unwrap_or_default()),
            json!(PAGE_SIZE + 1),
        ],
    )?;
    let next_after = if rows.len() > PAGE_SIZE {
        rows.pop();
        rows.last().map(|row| row["id"].clone())
    } else {
        None
    };
    let grants = rows
        .into_iter()
        .map(decode)
        .map(|grant| grant.map(|grant| iam_decisions::grant_view(&grant)))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Reply {
        status: 200,
        body: json!({"grants": grants, "next_after": next_after}),
    })
}

fn admin_change(
    operation: &Operation<'_>,
    generation: i64,
    cold: &str,
    commit: bool,
) -> Result<Reply, Failure> {
    let input: AdminReview = operation.parse()?;
    validate_id(&input.project)?;
    let (mut grant, role) = match &input.change {
        AdminChange::Grant(grant) => {
            validate_external_grant_id(&grant.id)?;
            let actions = branch_actions(grant)?;
            if grant.project.as_ref() != Some(&input.project) || actions.is_none() {
                return Err(Failure::bad_request("expected a scoped grant"));
            }
            (
                delegate_grant(operation, generation, cold, grant.clone(), actions)?,
                None,
            )
        }
        AdminChange::Role(role) => {
            if !matches!(role.role, Role::DeploymentSuperuser) {
                return Err(Failure::bad_request("expected deployment superuser role"));
            }
            let (grant, action) = prepare_role(operation, generation, cold, role)?;
            (grant, Some((action, role.role)))
        }
        AdminChange::Revoke(id) => {
            validate_id(id)?;
            let grant = revocable(operation, generation, cold, id)?;
            if grant
                .project
                .as_ref()
                .is_some_and(|project| project != &input.project)
            {
                return Err(Failure::forbidden());
            }
            let live = operation.query(
                &format!("{LIVE_DEPLOYMENT} SELECT id FROM live WHERE id = ?4"),
                &[
                    json!(generation),
                    json!(input.project),
                    json!(operation.req.now),
                    json!(id),
                ],
            )?;
            if live.is_empty() {
                return Err(Failure::new(409, "grant is no longer active"));
            }
            (grant, None)
        }
    };
    let grant_view = iam_decisions::grant_view(&grant);
    let revoke = matches!(input.change, AdminChange::Revoke(_));
    let body = json!({
        "project": input.project, "actor": operation.req.principal, "change": input.change,
        "current_grant": revoke.then_some(&grant_view),
        "proposed_grant": (!revoke).then_some(&grant_view),
    });
    let digest = iam_decisions::digest(&json!({
        "version": current_version(operation.db)?,
        "review": body,
    }))?;
    if !commit {
        if input.review_digest.is_some() {
            return Err(Failure::bad_request("preview does not accept a digest"));
        }
        let mut body = body;
        body["review_digest"] = json!(digest);
        return Ok(Reply { status: 200, body });
    }
    if input.review_digest.as_deref() != Some(&digest) {
        return Err(Failure::new(409, "grant review changed"));
    }
    if revoke {
        return commit_revocation(operation, generation, &grant.id);
    }
    if let Some((action, role)) = role {
        return commit_role(operation, grant, action, role);
    }
    insert(operation.db, &mut grant, operation.req.now)?;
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
    previous: Option<DeploymentVersion>,
) -> Result<DeploymentSnapshot, Failure> {
    deployment_snapshot_page(db, cold, project, now, previous, None)
}

/// Read one bounded page. Both bookmarks must be in the current ledger's
/// history before any rows are returned.
pub fn deployment_snapshot_page(
    db: &dyn Db,
    cold: &str,
    project: &str,
    now: i64,
    previous: Option<DeploymentVersion>,
    after: Option<DeploymentProgress>,
) -> Result<DeploymentSnapshot, Failure> {
    validate_id(project)?;
    let generation = configure(db, cold, now)?;
    let version = current_version(db)?;
    for bookmark in previous
        .iter()
        .chain(after.iter().map(|progress| &progress.tip))
    {
        if bookmark.ledger != version.ledger
            || bookmark.version > version.version
            || query(
                db,
                "SELECT version FROM deployment_revisions WHERE version = ?1 AND revision = ?2",
                &[json!(bookmark.version), json!(bookmark.revision)],
            )?
            .is_empty()
        {
            return Err(Failure::new(409, "deployment authority history mismatch"));
        }
    }
    let previous_number = previous.as_ref().map_or(0, |previous| previous.version);
    let after_number = after.as_ref().map_or(previous_number, |after| after.cursor);
    if after_number < previous_number {
        return Err(Failure::new(
            409,
            "stale deployment authority snapshot cursor",
        ));
    }
    let mut revocations: Vec<Revocation> = query(
        db,
        "SELECT version, principal, revoked_at FROM deployment_revocations WHERE version > ?1
         UNION ALL
         SELECT configured_version AS version, principal, coalesce(revoked_at, 0) AS revoked_at
         FROM deployment_anchors WHERE configured_version > ?1
         ORDER BY version LIMIT ?2",
        &[json!(after_number), json!(REVOCATION_PAGE_SIZE + 1)],
    )?
    .into_iter()
    .map(decode)
    .collect::<Result<_, _>>()?;
    let next = if revocations.len() > REVOCATION_PAGE_SIZE {
        revocations.pop();
        Some(revocations.last().ok_or_else(Failure::internal)?.version)
    } else {
        None
    };
    let mut grants = Vec::new();
    // The first page can preflight bootstrap. Intermediate pages only transfer
    // revocations. The final page reads grants from the exact committed revision.
    if (next.is_none() || (previous.is_none() && after.is_none())) && is_human_home_project(project)
    {
        grants = iam_home::grants(db, generation, project, now)?;
    } else if next.is_none() || (previous.is_none() && after.is_none()) {
        for row in query(
            db,
            &format!("{LIVE_DEPLOYMENT} SELECT live.*, parent.token AS parent_token FROM live
                LEFT JOIN deployment_grants parent ON parent.id=live.parent_id AND parent.generation=live.generation"),
            &[json!(generation), json!(project), json!(now)],
        )? {
            let parent = row["parent_token"].as_str().map(str::to_owned);
            let grant: DeploymentGrant = decode(row)?;
            grants.extend(grant.projected().map(|mut projected| {
                projected.parent_id = parent.as_ref().map(|token| format!("{PREFIX}{token}-{}", projected.tree));
                projected
            }));
        }
    }
    let secret_managers = if next.is_none() && !is_human_home_project(project) {
        query(
            db,
            "SELECT d.reference, d.manager, d.purpose, d.recipients, d.max_ttl,
                 d.grant_id, c.generation, c.expires_at
             FROM secret_designations d JOIN grants g ON g.id=d.grant_id
             LEFT JOIN secret_checkouts c USING(scope_kind,scope_path,reference,manager)
             ORDER BY d.reference, d.manager",
            &[],
        )?
    } else {
        Vec::new()
    };
    Ok(DeploymentSnapshot {
        secret_managers,
        version,
        since: previous,
        after,
        next,
        grants,
        revocations,
    })
}

pub fn deployment_projection_pending(db: &dyn Db) -> Result<Option<DeploymentProgress>, Failure> {
    if query(
        db,
        "SELECT 1 FROM sqlite_schema WHERE name = 'deployment_sync'",
        &[],
    )?
    .is_empty()
    {
        return Ok(None);
    }
    query(
        db,
        "SELECT cursor, version, ledger, revision FROM deployment_sync WHERE singleton = 1",
        &[],
    )?
    .pop()
    .map(decode)
    .transpose()
}

/// Return the last committed authority version, if a projection exists.
pub fn applied_deployment_version(db: &dyn Db) -> Result<Option<DeploymentVersion>, Failure> {
    if query(
        db,
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name = 'deployment_projection'",
        &[],
    )?
    .is_empty()
    {
        return Ok(None);
    }
    projected_version(db)
}

fn projected_version(db: &dyn Db) -> Result<Option<DeploymentVersion>, Failure> {
    query(
        db,
        "SELECT version, ledger, revision FROM deployment_projection WHERE singleton = 1",
        &[],
    )?
    .pop()
    .map(decode)
    .transpose()
}

pub(super) fn owns_project(db: &dyn Db) -> Result<bool, Failure> {
    Ok(applied_deployment_version(db)?.is_some() || deployment_projection_pending(db)?.is_some())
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
        let actions = actions & !(SUGGEST | APPROVE | SECRETS_MANAGE);
        snapshot.grants.iter().any(|grant| {
            grant.recipient == req.principal
                && grant.tree == *tree
                && grant.branch == *root
                && (grant.actions & actions) == actions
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
        let actions = actions & !(SUGGEST | APPROVE | SECRETS_MANAGE);
        grants.iter().any(|grant| {
            grant.tree == *tree && grant.branch == *root && (grant.actions & actions) == actions
        })
    }) {
        return Err(Failure::forbidden());
    }
    let public: Vec<_> = grants
        .into_iter()
        .map(|grant| {
            crate::authority::Grant {
                id: grant.id,
                parent_id: None,
                issuer: grant.issuer,
                recipient: grant.recipient,
                tree: grant.tree,
                branch: grant.branch,
                actions: grant.actions,
                expires_at: grant.expires_at,
                delegable: grant.delegable,
                depth: grant.depth,
                deployment_depth: None,
                revoked_at: None,
            }
            .public()
        })
        .collect();
    Ok(json!({"grants": public}))
}

/// Mirror only root-scoped authority. Project and subtree designations remain local.
fn project_secret_managers(db: &dyn Db, rows: &[Value]) -> Result<(), Failure> {
    query(db, "DELETE FROM secret_checkouts WHERE scope_kind=0", &[])?;
    query(
        db,
        "DELETE FROM secret_designations WHERE scope_kind=0",
        &[],
    )?;
    for batch in rows.chunks(8) {
        let encoded = json!(serde_json::to_string(batch).map_err(|_| Failure::internal())?);
        let args = std::slice::from_ref(&encoded);
        query(
            db,
            "INSERT INTO secret_designations
            SELECT 0,'/task/', r.value->>'$.reference',r.value->>'$.manager',g.id,
                r.value->>'$.purpose',r.value->>'$.max_ttl',r.value->>'$.recipients'
            FROM json_each(?1) r JOIN grants g ON g.id=r.value->>'$.grant_id'
            WHERE g.revoked_at IS NULL",
            args,
        )?;
        query(db, "INSERT INTO secret_checkouts
            SELECT 0,'/task/', d.reference,d.manager,r.value->>'$.generation',r.value->>'$.expires_at'
            FROM json_each(?1) r JOIN secret_designations d ON d.scope_kind=0
                AND d.reference=r.value->>'$.reference' AND d.manager=r.value->>'$.manager'
            WHERE r.value->>'$.generation' IS NOT NULL", args)?;
    }
    Ok(())
}

/// Reconcile only snapshots at least as recent as the last committed
/// projection. Run this and the project operation in serialized transactions.
pub fn reconcile_deployment(
    db: &dyn Db,
    snapshot: &DeploymentSnapshot,
    now: i64,
) -> Result<(), Failure> {
    if !snapshot.is_complete() {
        return Err(Failure::new(
            503,
            "deployment authority synchronization pending",
        ));
    }
    apply_deployment_page(db, snapshot, now).map(|_| ())
}

pub fn apply_deployment_page(
    db: &dyn Db,
    snapshot: &DeploymentSnapshot,
    now: i64,
) -> Result<bool, Failure> {
    let current = projected_version(db)?;
    let pending = deployment_projection_pending(db)?;
    if current.as_ref() == Some(&snapshot.version) && pending.is_none() {
        return Ok(true);
    }
    if current.as_ref().is_some_and(|applied| {
        applied.ledger != snapshot.version.ledger || applied.version >= snapshot.version.version
    }) {
        return Err(Failure::new(409, "deployment authority history mismatch"));
    }
    if current != snapshot.since || pending != snapshot.after {
        return Err(Failure::new(409, "stale deployment authority snapshot"));
    }
    let revocations =
        serde_json::to_string(&snapshot.revocations).map_err(|_| Failure::internal())?;
    query(
        db,
        "INSERT INTO revoked_keys (principal, revoked_at)
         SELECT value ->> '$.principal', value ->> '$.revoked_at' FROM json_each(?1)
         WHERE true ON CONFLICT(principal) DO NOTHING",
        &[json!(revocations)],
    )?;
    if let Some(next) = &snapshot.next {
        // Remember only recipients with project grants. Finalization checks
        // their leases after the new grant set is in place.
        query(
            db,
            "INSERT INTO deployment_sync_keys (principal)
             SELECT value ->> '$.principal' FROM json_each(?1)
             WHERE EXISTS (
                 SELECT 1 FROM grants WHERE recipient = value ->> '$.principal'
             )
             ON CONFLICT(principal) DO NOTHING",
            &[json!(revocations)],
        )?;
        query(
            db,
            "INSERT INTO deployment_sync (singleton, cursor, version, ledger, revision) VALUES (1, ?1, ?2, ?3, ?4)
             ON CONFLICT(singleton) DO UPDATE SET cursor = excluded.cursor, version = excluded.version,
                                                  revision = excluded.revision",
            &[json!(next), json!(snapshot.version.version), json!(snapshot.version.ledger),
              json!(snapshot.version.revision)],
        )?;
        return Ok(false);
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
    query(db, "DELETE FROM projected_grant_parents", &[])?;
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
         ON CONFLICT(id) DO UPDATE SET actions = excluded.actions
         WHERE grants.actions != excluded.actions AND grants.deployment_depth IS NOT NULL",
        &[json!(grants)],
    )?;
        query(
            db,
            "INSERT INTO projected_grant_parents
            SELECT value->>'$.id', value->>'$.parent_id' FROM json_each(?1)
            WHERE value->>'$.parent_id' IS NOT NULL",
            &[json!(grants)],
        )?;
    }
    project_secret_managers(db, &snapshot.secret_managers)?;
    query(
        db,
        "INSERT INTO deployment_projection (singleton, version, ledger, revision) VALUES (1, ?1, ?2, ?3)
         ON CONFLICT(singleton) DO UPDATE SET version = excluded.version, revision = excluded.revision",
        &[json!(snapshot.version.version), json!(snapshot.version.ledger), json!(snapshot.version.revision)],
    )?;

    let staged_recipients = if pending.is_some() {
        "UNION SELECT principal FROM deployment_sync_keys"
    } else {
        ""
    };
    crate::authority::release_unclaimable_leases(
        db,
        now,
        &format!(
            "SELECT id FROM grants WHERE revoked_at = ?1 OR recipient IN (
                SELECT value ->> '$.principal' FROM json_each(?2) {staged_recipients}
            )"
        ),
        json!(revocations),
    )?;
    if pending.is_some() {
        query(db, "DELETE FROM deployment_sync_keys", &[])?;
        query(db, "DELETE FROM deployment_sync", &[])?;
    }
    Ok(true)
}
