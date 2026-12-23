use super::{LIVE_DEPLOYMENT, NAMED_SUPERUSER, revoked};
use crate::{Failure, Operation, Reply, is_nostr_principal, validate_id};
use serde::Deserialize;
use serde_json::{Value, json};

const DISCOVER: i64 = 1;
const CONVERSE: i64 = 2;
const CONFIGURE: i64 = 4;
const ADMINISTER: i64 = 8;
const MAX_AGENTS: i64 = 256;
const MAX_GRANTS: i64 = 256;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    id: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Configuration {
    name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ProjectRole {
    Viewer = 1,
    Contributor,
    Maintainer,
    ProjectAdministrator,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    id: String,
    principal: Option<String>,
    project: Option<String>,
    minimum_role: Option<ProjectRole>,
    actions: Vec<Action>,
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Action {
    Discover = 1,
    Converse = 2,
    Configure = 4,
    Administer = 8,
}

fn hidden() -> Failure {
    Failure::new(404, "route or agent not found")
}

fn directory_authority() -> String {
    format!(
        "{LIVE_DEPLOYMENT}, directory_admins AS (
            SELECT g.recipient FROM live g WHERE g.project IS NULL
              AND (g.parent_id IS NULL OR ({NAMED_SUPERUSER}))
        )"
    )
}

fn directory_admin(op: &Operation<'_>, generation: i64, cold: &str) -> Result<bool, Failure> {
    Ok(op.req.principal == cold
        || !op
            .query(
                &format!(
                    "{} SELECT 1 FROM directory_admins WHERE recipient=?4 LIMIT 1",
                    directory_authority()
                ),
                &[
                    json!(generation),
                    Value::Null,
                    json!(op.req.now),
                    json!(op.req.principal),
                ],
            )?
            .is_empty())
}

fn validate_name(name: &str) -> Result<(), Failure> {
    if name.trim().is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
        return Err(Failure::bad_request("invalid agent name"));
    }
    Ok(())
}

// Only explicit project roles satisfy membership. Deployment-wide authority
// and custom branch permissions are separate from named project roles.
const ACCESS_PREDICATE: &str = "
    EXISTS (
        SELECT 1 FROM deployment_agent_grants a
        WHERE a.generation=?1 AND a.agent=d.id AND (a.actions & ?5) != 0
          AND a.revoked_at IS NULL AND (a.expires_at IS NULL OR a.expires_at>?3)
          AND (a.issuer=?7 OR EXISTS (
              SELECT 1 FROM directory_admins WHERE recipient=a.issuer
          ))
          AND (a.principal=?4 OR (a.project=?2 AND EXISTS (
            SELECT 1 FROM live g JOIN deployment_role_audit r
              ON r.generation=g.generation AND r.grant_id=g.id
            WHERE g.project=?2 AND g.recipient=?4
              AND CASE r.role
                  WHEN 'viewer' THEN 1 WHEN 'contributor' THEN 2
                  WHEN 'maintainer' THEN 3 WHEN 'project-administrator' THEN 4
                  ELSE 0 END >= a.minimum_role
          )))
    )
";

fn allowed(
    op: &Operation<'_>,
    generation: i64,
    cold: &str,
    agent: &str,
    project: Option<&str>,
    action: i64,
) -> Result<bool, Failure> {
    Ok(!op
        .query(
            &format!(
                "{}
             SELECT 1 FROM deployment_agents d
             WHERE d.generation=?1 AND d.id=?6 AND {ACCESS_PREDICATE}",
                directory_authority()
            ),
            &[
                json!(generation),
                json!(project),
                json!(op.req.now),
                json!(op.req.principal),
                json!(action),
                json!(agent),
                json!(cold),
            ],
        )?
        .is_empty())
}

/// Check an authenticated caller in the deployment transaction immediately before
/// conversation admission. Resolve project context from the target conversation,
/// and keep the admission write within the same transaction.
pub fn require_agent_conversation(
    db: &dyn crate::Db,
    request: &crate::Request,
    cold: &str,
    agent: &str,
    project: Option<&str>,
) -> Result<(), Failure> {
    if request.now > request.valid_until {
        return Err(Failure::new(401, "authentication event expired"));
    }
    if !is_nostr_principal(&request.principal)
        || revoked(db, cold)?
        || revoked(db, &request.principal)?
    {
        return Err(hidden());
    }
    validate_id(agent)?;
    if let Some(project) = project {
        validate_id(project)?;
    }
    let generation = super::configure(db, cold, request.now)?;
    let op = Operation::new(db, request, "", 0);
    let row = op
        .query(
            "SELECT owner FROM deployment_agents WHERE generation=?1 AND id=?2",
            &[json!(generation), json!(agent)],
        )?
        .pop()
        .ok_or_else(hidden)?;
    if (row["owner"] == request.principal && directory_admin(&op, generation, cold)?)
        || allowed(&op, generation, cold, agent, project, CONVERSE)?
    {
        return Ok(());
    }
    Err(hidden())
}

pub(super) fn dispatch(op: &Operation<'_>, generation: i64, cold: &str) -> Result<Reply, Failure> {
    if op.req.method == "GET" && !op.req.body.is_empty() {
        return Err(Failure::bad_request("unexpected read body"));
    }
    let route: Vec<_> = op.req.route.trim_start_matches('/').split('/').collect();
    let method = op.req.method.as_str();
    let admin = directory_admin(op, generation, cold)?;
    if route == ["agents"] && method == "POST" {
        if !admin {
            return Err(hidden());
        }
        let input: Registration = op.parse()?;
        validate_id(&input.id)?;
        validate_name(&input.name)?;
        op.consume_event()?;
        let inserted = op.query(
            "INSERT INTO deployment_agents (generation,id,name,owner)
             SELECT ?1,?2,?3,?4 WHERE
               (SELECT count(*) FROM deployment_agents WHERE generation=?1) < ?5
             ON CONFLICT DO NOTHING RETURNING id,name",
            &[
                json!(generation),
                json!(input.id),
                json!(input.name),
                json!(op.req.principal),
                json!(MAX_AGENTS),
            ],
        )?;
        return Ok(Reply {
            status: 201,
            body: inserted
                .into_iter()
                .next()
                .ok_or_else(|| Failure::new(409, "agent exists or directory is full"))?,
        });
    }
    if method == "GET"
        && matches!(
            route.as_slice(),
            ["agents"] | ["agents", "projects", _, "directory"]
        )
    {
        let project = route.get(2).copied();
        if let Some(project) = project {
            validate_id(project)?;
        }
        let visible = op.query(
            &format!(
                "{}
                 SELECT d.id,d.name FROM deployment_agents d
                 WHERE d.generation=?1 AND (?6 OR {ACCESS_PREDICATE})
                 ORDER BY d.id",
                directory_authority()
            ),
            &[
                json!(generation),
                json!(project),
                json!(op.req.now),
                json!(op.req.principal),
                json!(DISCOVER),
                json!(i64::from(admin)),
                json!(cold),
            ],
        )?;
        return Ok(Reply {
            status: 200,
            body: json!({"agents": visible}),
        });
    }
    let ["agents", agent, rest @ ..] = route.as_slice() else {
        return Err(hidden());
    };
    validate_id(agent)?;
    let (project, rest) = match rest {
        ["projects", project, rest @ ..] => {
            validate_id(project)?;
            (Some(*project), rest)
        }
        _ => (None, rest),
    };
    if (method, rest) == ("GET", &["converse"][..]) {
        require_agent_conversation(op.db, op.req, cold, agent, project)?;
        return Ok(Reply {
            status: 200,
            body: json!({"allowed": true}),
        });
    }
    let row = op
        .query(
            "SELECT name FROM deployment_agents WHERE generation=?1 AND id=?2",
            &[json!(generation), json!(agent)],
        )?
        .pop()
        .ok_or_else(hidden)?;
    let required = match (method, rest) {
        ("GET", []) => DISCOVER,
        ("POST", ["configure"]) => CONFIGURE,
        ("GET", ["grants"]) => ADMINISTER,
        ("POST", ["grants"]) if admin && project.is_none() => ADMINISTER,
        ("POST", ["grants", _, "revoke"]) => ADMINISTER,
        _ => return Err(hidden()),
    };
    if !admin && !allowed(op, generation, cold, agent, project, required)? {
        return Err(hidden());
    }
    let keys = [json!(generation), json!(agent)];
    let (status, body) = match (method, rest) {
        ("GET", []) => (200, json!({"id": agent, "name": row["name"]})),
        ("POST", ["configure"]) => {
            let input: Configuration = op.parse()?;
            validate_name(&input.name)?;
            op.consume_event()?;
            op.query(
                "UPDATE deployment_agents SET name=?3 WHERE generation=?1 AND id=?2",
                &[keys[0].clone(), keys[1].clone(), json!(input.name)],
            )?;
            (200, json!({"id": agent, "name": input.name}))
        }
        ("GET", ["grants"]) => (
            200,
            json!({"grants": op.query(
            "SELECT id,principal,project,minimum_role,actions,issuer,issued_at,expires_at,revoked_at
             FROM deployment_agent_grants WHERE generation=?1 AND agent=?2 ORDER BY id", &keys,
        )?}),
        ),
        ("POST", ["grants"]) => (201, issue(op, &keys)?),
        ("POST", ["grants", id, "revoke"]) => {
            validate_id(id)?;
            op.consume_event()?;
            let removed = op.query(
                "UPDATE deployment_agent_grants SET revoked_at=coalesce(revoked_at,?4)
                 WHERE generation=?1 AND agent=?2 AND id=?3 RETURNING id,revoked_at",
                &[
                    keys[0].clone(),
                    keys[1].clone(),
                    json!(id),
                    json!(op.req.now),
                ],
            )?;
            (200, removed.into_iter().next().ok_or_else(hidden)?)
        }
        _ => return Err(hidden()),
    };
    Ok(Reply { status, body })
}

fn issue(op: &Operation<'_>, keys: &[Value; 2]) -> Result<Value, Failure> {
    let input: Grant = op.parse()?;
    validate_id(&input.id)?;
    let role = match (&input.principal, &input.project, input.minimum_role) {
        (Some(principal), None, None)
            if is_nostr_principal(principal) && !revoked(op.db, principal)? =>
        {
            None
        }
        (None, Some(project), Some(role)) => {
            validate_id(project)?;
            Some(role as i64)
        }
        _ => {
            return Err(Failure::bad_request(
                "supply a live principal or a project and minimum role",
            ));
        }
    };
    let actions = input
        .actions
        .into_iter()
        .fold(0, |mask, action| mask | action as i64);
    if actions == 0 || input.expires_at.is_some_and(|at| at <= op.req.now) {
        return Err(Failure::bad_request(
            "grant requires actions and a future expiration if provided",
        ));
    }
    op.consume_event()?;
    op.query(
        "INSERT INTO deployment_agent_grants
         (generation,agent,id,principal,project,minimum_role,actions,issuer,issued_at,expires_at)
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 WHERE
           (SELECT count(*) FROM deployment_agent_grants WHERE generation=?1 AND agent=?2) < ?11
         ON CONFLICT DO NOTHING RETURNING id,principal,project,minimum_role,actions,issuer,issued_at,expires_at",
        &[keys[0].clone(), keys[1].clone(), json!(input.id), json!(input.principal),
          json!(input.project), json!(role), json!(actions), json!(op.req.principal),
          json!(op.req.now), json!(input.expires_at), json!(MAX_GRANTS)],
    )?.into_iter().next().ok_or_else(|| Failure::new(409, "grant exists or agent grant inventory is full"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEPLOYMENT_MIGRATION, Request, authority::rdf_validation_tests::Sqlite};
    use rusqlite::Connection;

    #[test]
    fn denied_conversation_stops_admission_before_queue_worker_and_budget() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
        let cold = tixology_identity::public_key(&format!("{:064x}", 3)).unwrap();
        let user = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
        super::super::configure(&db, &cold, 100).unwrap();
        db.0.execute(
            "INSERT INTO deployment_agents VALUES (1, 'agent', 'Test agent', ?1)",
            [&cold],
        )
        .unwrap();
        assert!(
            db.0.execute(
                "INSERT INTO deployment_agent_grants
             (generation,agent,id,project,actions,issuer,issued_at)
             VALUES (1,'agent','invalid','workspace',2,?1,100)",
                [&cold],
            )
            .is_err()
        );
        let req = Request {
            method: "POST".into(),
            route: "/conversation".into(),
            principal: user.clone(),
            event_id: "event".into(),
            now: 100,
            valid_until: 160,
            operator: cold.clone(),
            body: Vec::new(),
        };
        let mut effects = [0; 3];
        let mut dispatch = || {
            require_agent_conversation(&db, &req, &cold, "agent", None)?;
            for effect in &mut effects {
                *effect += 1;
            }
            Ok::<_, Failure>(())
        };
        assert_eq!(dispatch().unwrap_err().status, 404);
        db.0.execute(
            "INSERT INTO deployment_agent_grants
             (generation,agent,id,principal,actions,issuer,issued_at)
             VALUES (1,'agent','inactive-issuer',?1,2,?1,100)",
            [&user],
        )
        .unwrap();
        assert_eq!(dispatch().unwrap_err().status, 404);
        db.0.execute(
            "INSERT INTO deployment_agent_grants
             (generation,agent,id,principal,actions,issuer,issued_at)
             VALUES (1,'agent','valid',?1,2,?2,100)",
            [&user, &cold],
        )
        .unwrap();
        dispatch().unwrap();
        assert_eq!(effects, [1; 3]);
    }
}
