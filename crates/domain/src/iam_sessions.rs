use std::collections::BTreeMap;

use super::*;
use crate::{PasskeyRequest, PasskeyResponse};

const CONTROL: &str = "/v1/passkeys";
const SESSION_SECONDS: i64 = 600;
const REVIEW_SECONDS: i64 = 60;

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
enum Mode {
    #[default]
    ReadOnly,
    ReadWrite,
    Admin,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    origin: String,
    human: String,
    device: String,
    worker: String,
    agent: String,
    nonce: String,
    expires_at: i64,
    #[serde(default)]
    mode: Mode,
    projects: BTreeMap<String, Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Discover {
    agent: String,
    #[serde(default)]
    mode: Mode,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    review: String,
    worker_proof: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cancel {
    session: String,
}

#[derive(Deserialize, Serialize)]
pub struct AgentSessionAccess {
    pub session: String,
    pub human: String,
    pub device: String,
    pub worker: String,
    pub agent: String,
    pub generation: i64,
    pub project: String,
    pub operation: String,
    pub event: String,
    pub expires_at: i64,
    pub authorized_at: i64,
    pub scopes: Vec<String>,
    mode: Mode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) conversation_action: Option<super::iam_conversations::ProjectAction>,
}

pub(super) fn proof(
    req: &PasskeyRequest,
    header: &str,
    route: &str,
    body: &[u8],
) -> Result<tixology_identity::Verified, Failure> {
    tixology_identity::verify(
        header,
        &format!("{}{CONTROL}{route}", req.origin),
        "POST",
        body,
        req.now,
    )
    .map_err(|_| Failure::forbidden())
}

pub(super) fn live_login(
    db: &dyn Db,
    login: &str,
    origin: &str,
    now: i64,
) -> Result<(String, i64), Failure> {
    let row = query(
        db,
        "SELECT account, expires_at FROM passkey_sessions
         WHERE token_digest=?1 AND origin=?2 AND expires_at>?3",
        &[json!(login), json!(origin), json!(now)],
    )?
    .pop()
    .ok_or_else(Failure::forbidden)?;
    Ok((
        row["account"]
            .as_str()
            .ok_or_else(Failure::internal)?
            .to_owned(),
        number(&row, "expires_at")?,
    ))
}

pub(super) fn require_device(
    db: &dyn Db,
    generation: i64,
    human: &str,
    device: &str,
    now: i64,
) -> Result<(), Failure> {
    if query(
        db,
        &format!(
            "{LIVE_DEPLOYMENT}
        SELECT 1 FROM live WHERE recipient=?4 AND (
            ?4=?5 OR EXISTS (
                SELECT 1 FROM deployment_devices d JOIN live leaf ON leaf.id=d.grant_id
                 AND leaf.generation=d.generation AND leaf.recipient=d.device
                WHERE d.owner=?4 AND d.device=?5 AND d.revoked_at IS NULL
            )
        ) LIMIT 1"
        ),
        &[
            json!(generation),
            Value::Null,
            json!(now),
            json!(human),
            json!(device),
        ],
    )?
    .is_empty()
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn required_actions(mode: Mode, scope: &str) -> u8 {
    match (mode, scope.split('/').nth(1)) {
        (Mode::ReadOnly, _) => READ,
        (_, Some("history")) => READ | APPEND,
        (_, _) => READ | WRITE,
    }
}

fn require_scope(
    db: &dyn Db,
    cold: &str,
    generation: i64,
    caller: &str,
    project: &str,
    scope: &str,
    mode: Mode,
    now: i64,
) -> Result<(), Failure> {
    if is_human_home_project(project) {
        authorize_human_home(db, cold, project, caller, now)?;
        return if mode == Mode::Admin {
            Err(Failure::forbidden())
        } else {
            Ok(())
        };
    }
    if query(
        db,
        &format!(
            "{LIVE_DEPLOYMENT}
        SELECT 1 FROM live WHERE recipient=?4
          AND (project IS NULL OR project=?2)
          AND (branch IS NULL OR substr(?5,1,length(branch))=branch)
          AND (actions IS NULL OR (actions & ?6)=?6)
          AND (?7=0 OR delegable=1)
        LIMIT 1"
        ),
        &[
            json!(generation),
            json!(project),
            json!(now),
            json!(caller),
            json!(scope),
            json!(required_actions(mode, scope)),
            json!(i64::from(mode == Mode::Admin)),
        ],
    )?
    .is_empty()
    {
        return Err(Failure::forbidden());
    }
    Ok(())
}

fn validate(
    manifest: &Manifest,
    origin: &str,
    login: (&str, i64),
    device: &str,
    now: i64,
) -> Result<(), Failure> {
    validate_id(&manifest.nonce)?;
    validate_id(&manifest.agent)?;
    if manifest.origin != origin
        || manifest.human != login.0
        || manifest.device != device
        || manifest.worker == manifest.human
        || manifest.worker == device
        || !is_nostr_principal(&manifest.worker)
        || manifest.expires_at <= now
        || manifest.expires_at > login.1
        || manifest.expires_at > now.saturating_add(SESSION_SECONDS)
        || manifest.projects.is_empty()
        || manifest.projects.len() > 16
    {
        return Err(Failure::forbidden());
    }
    for (project, scopes) in &manifest.projects {
        validate_id(project)?;
        if scopes.is_empty()
            || scopes.len() > 16
            || scopes
                .iter()
                .any(|scope| tixology::validate_path(scope).is_err())
        {
            return Err(Failure::bad_request("invalid session scopes"));
        }
    }
    Ok(())
}

fn admit_manifest(
    db: &dyn Db,
    cold: &str,
    generation: i64,
    manifest: &Manifest,
    request: &Request,
) -> Result<(), Failure> {
    require_device(
        db,
        generation,
        &manifest.human,
        &manifest.device,
        request.now,
    )?;
    let mut human = request.clone();
    human.principal.clone_from(&manifest.human);
    for (project, scopes) in &manifest.projects {
        super::require_agent_conversation(db, &human, cold, &manifest.agent, Some(project))?;
        for scope in scopes {
            require_scope(
                db,
                cold,
                generation,
                &manifest.human,
                project,
                scope,
                manifest.mode,
                request.now,
            )?;
            if manifest.device != manifest.human {
                require_scope(
                    db,
                    cold,
                    generation,
                    &manifest.device,
                    project,
                    scope,
                    manifest.mode,
                    request.now,
                )?;
            }
        }
    }
    Ok(())
}

pub(super) fn domain_request(
    req: &PasskeyRequest,
    verified: tixology_identity::Verified,
) -> Request {
    Request {
        principal: verified.principal,
        event_id: verified.event_id,
        method: req.method.clone(),
        route: req.route.clone(),
        body: req.body.clone(),
        now: req.now,
        valid_until: verified.valid_until,
        operator: String::new(),
    }
}

fn discover(
    db: &dyn Db,
    cold: &str,
    generation: i64,
    human: &str,
    operation: &Operation<'_>,
) -> Result<Value, Failure> {
    let input: Discover = operation.parse()?;
    validate_id(&input.agent)?;
    let request = operation.req;
    let device = &request.principal;
    require_device(db, generation, human, device, request.now)?;
    let rows = query(
        db,
        &format!(
            "{LIVE_DEPLOYMENT}
        SELECT project FROM live WHERE project IS NOT NULL AND (recipient=?4 OR recipient=?5)
        UNION SELECT project FROM deployment_human_homes WHERE owner=?4
        ORDER BY project LIMIT 65"
        ),
        &[
            json!(generation),
            Value::Null,
            json!(request.now),
            json!(human),
            json!(device),
        ],
    )?;
    let catalogue_limited = rows.len() > 64;
    let mut caller = request.clone();
    caller.principal = human.to_owned();
    let mut projects = BTreeMap::new();
    let mut exclusions = 0;
    let mut scope_limited = false;
    for project in rows.iter().take(64) {
        let project = project["project"].as_str().ok_or_else(Failure::internal)?;
        match super::require_agent_conversation(db, &caller, cold, &input.agent, Some(project)) {
            Ok(()) => {}
            Err(failure) if matches!(failure.status, 403 | 404) => {
                exclusions += 1;
                continue;
            }
            Err(failure) => return Err(failure),
        }
        let mut candidates = Vec::from(["/task/".to_owned(), "/spec/".to_owned()]);
        if input.mode == Mode::ReadOnly {
            candidates.push("/history/".to_owned());
        }
        let explicit = query(
            db,
            &format!(
                "{LIVE_DEPLOYMENT}
             SELECT DISTINCT branch FROM live WHERE branch IS NOT NULL
              AND (project IS NULL OR project=?2) AND (recipient=?4 OR recipient=?5)
             ORDER BY branch LIMIT 65"
            ),
            &[
                json!(generation),
                json!(project),
                json!(request.now),
                json!(human),
                json!(device),
            ],
        )?;
        scope_limited |= explicit.len() > 64;
        candidates.extend(
            explicit
                .into_iter()
                .take(64)
                .filter_map(|row| row["branch"].as_str().map(str::to_owned)),
        );
        candidates.sort_unstable();
        let mut scopes: Vec<String> = Vec::new();
        for scope in candidates {
            if scopes.iter().any(|parent| scope.starts_with(parent)) {
                continue;
            }
            let permission = require_scope(
                db,
                cold,
                generation,
                human,
                project,
                &scope,
                input.mode,
                request.now,
            )
            .and_then(|()| {
                require_scope(
                    db,
                    cold,
                    generation,
                    device,
                    project,
                    &scope,
                    input.mode,
                    request.now,
                )
            });
            match permission {
                Ok(()) => scopes.push(scope),
                Err(failure) if matches!(failure.status, 403 | 404) => {}
                Err(failure) => return Err(failure),
            }
        }
        if !scopes.is_empty() {
            projects.insert(project.to_owned(), scopes);
        } else {
            exclusions += 1;
        }
    }
    let complete = !catalogue_limited
        && !scope_limited
        && projects.len() <= 16
        && projects.values().all(|scopes| scopes.len() <= 16);
    let nonenumerable = human == cold
        || device == cold
        || !query(
            db,
            &format!(
                "{LIVE_DEPLOYMENT} SELECT 1 FROM live WHERE project IS NULL
             AND recipient IN (?4,?5) LIMIT 1"
            ),
            &[
                json!(generation),
                Value::Null,
                json!(request.now),
                json!(human),
                json!(device),
            ],
        )?
        .is_empty();
    Ok(json!({"projects":projects,"fits_session":complete,
        "exclusions":{"ineligible_project_count":exclusions,
            "catalogue_limited":catalogue_limited,"scope_limited":scope_limited,
            "outside_catalogue_requires_explicit_selection":nonenumerable}}))
}

pub(super) fn conversation_signer(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<(Request, String, i64), Failure> {
    if req.method != "POST" || revoked(db, cold)? {
        return Err(Failure::forbidden());
    }
    let login = crate::passkeys::digest(req.session.as_deref().ok_or_else(Failure::forbidden)?);
    let (human, _) = live_login(db, &login, &req.origin, req.now)?;
    let header = req
        .session_authorization
        .as_deref()
        .ok_or_else(Failure::forbidden)?;
    let verified = proof(req, header, &req.route, &req.body)?;
    let request = domain_request(req, verified);
    let generation = configure(db, cold, req.now)?;
    require_device(db, generation, &human, &request.principal, req.now)?;
    Ok((request, human, generation))
}

pub(super) fn conversation_scope(
    operation: &Operation<'_>,
    cold: &str,
    human: &str,
    generation: i64,
    agent: &str,
    context: Option<(&str, &str)>,
    write: bool,
) -> Result<(), Failure> {
    let mut request = operation.req.clone();
    request.principal = human.into();
    super::require_agent_conversation(
        operation.db,
        &request,
        cold,
        agent,
        context.map(|(project, _)| project),
    )?;
    if let Some((project, scope)) = context {
        let mode = if write {
            Mode::ReadWrite
        } else {
            Mode::ReadOnly
        };
        for actor in [human, operation.req.principal.as_str()] {
            require_scope(
                operation.db,
                cold,
                generation,
                actor,
                project,
                scope,
                mode,
                operation.req.now,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn control(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<PasskeyResponse, Failure> {
    if req.method != "POST" || revoked(db, cold)? {
        return Err(Failure::forbidden());
    }
    let login = crate::passkeys::digest(req.session.as_deref().ok_or_else(Failure::forbidden)?);
    let account = live_login(db, &login, &req.origin, req.now)?;
    let human_proof = req
        .session_authorization
        .as_deref()
        .ok_or_else(Failure::forbidden)?;
    let verified = proof(req, human_proof, &req.route, &req.body)?;
    let request = domain_request(req, verified);
    let generation = configure(db, cold, req.now)?;
    let operation = Operation::new(db, &request, "", 0);
    let body = match req.route.as_str() {
        "/agent-sessions/projects" => discover(db, cold, generation, &account.0, &operation)?,
        "/agent-sessions/review" => {
            let manifest: Manifest = operation.parse()?;
            validate(
                &manifest,
                &req.origin,
                (&account.0, account.1),
                &request.principal,
                req.now,
            )?;
            admit_manifest(db, cold, generation, &manifest, &request)?;
            operation.consume_event()?;
            let raw = serde_json::to_string(&manifest).map_err(|_| Failure::internal())?;
            query(
                db,
                "DELETE FROM deployment_agent_session_reviews WHERE id IN (
                SELECT id FROM deployment_agent_session_reviews WHERE expires_at<=?1 LIMIT 32
            )",
                &[json!(req.now)],
            )?;
            let result = query(
                db,
                "INSERT INTO deployment_agent_session_reviews
                 SELECT lower(hex(randomblob(16))),?1,?2,?3,?4 WHERE
                    (SELECT count(*) FROM deployment_agent_session_reviews)<1024
                    AND (SELECT count(*) FROM deployment_agent_session_reviews WHERE login=?1)<16
                 RETURNING id",
                &[
                    json!(login),
                    json!(request.principal),
                    json!(raw),
                    json!(req.now + REVIEW_SECONDS),
                ],
            )?
            .pop()
            .ok_or_else(|| Failure::new(429, "session review capacity reached"))?;
            json!({"review":result["id"],"manifest":raw})
        }
        "/agent-sessions/open" => {
            let input: Open = operation.parse()?;
            let raw = query(
                db,
                "DELETE FROM deployment_agent_session_reviews
                WHERE id=?1 AND login=?2 AND device=?3 AND expires_at>?4 RETURNING manifest",
                &[
                    json!(input.review),
                    json!(login),
                    json!(request.principal),
                    json!(req.now),
                ],
            )?
            .pop()
            .ok_or_else(Failure::forbidden)?;
            let raw = raw["manifest"].as_str().ok_or_else(Failure::internal)?;
            let manifest: Manifest = serde_json::from_str(raw).map_err(|_| Failure::internal())?;
            validate(
                &manifest,
                &req.origin,
                (&account.0, account.1),
                &request.principal,
                req.now,
            )?;
            let pairing = query(db,
                "SELECT stopped,review,worker_proof,expires_at FROM deployment_listener_pairings WHERE worker=?1",
                &[json!(manifest.worker)])?.pop();
            if let Some(pairing) = &pairing
                && (pairing["stopped"] != 0
                    || pairing["review"] != input.review
                    || pairing["worker_proof"] != input.worker_proof
                    || number(pairing, "expires_at")? <= req.now)
            {
                return Err(Failure::forbidden());
            }
            let proof_route = if pairing.is_some() {
                format!("/agent-sessions/proof/{}", input.review)
            } else {
                "/agent-sessions/proof".into()
            };
            let worker = proof(req, &input.worker_proof, &proof_route, raw.as_bytes())?;
            if worker.principal != manifest.worker
                || revoked(db, &worker.principal)?
                || !query(
                    db,
                    "SELECT 1 WHERE EXISTS (
                   SELECT 1 FROM deployment_grants WHERE recipient=?1 OR issuer=?1
                ) OR EXISTS (SELECT 1 FROM deployment_devices WHERE device=?1 OR owner=?1)",
                    &[json!(worker.principal)],
                )?
                .is_empty()
            {
                return Err(Failure::forbidden());
            }
            admit_manifest(db, cold, generation, &manifest, &request)?;
            operation.consume_event()?;
            let worker_request = domain_request(req, worker);
            Operation::new(db, &worker_request, "", 0).consume_event()?;
            // Session keys never enter the normal project or deployment authority path.
            advance(db)?;
            query(
                db,
                "INSERT INTO deployment_revocations SELECT ?1,?2,version FROM deployment_version",
                &[json!(manifest.worker), json!(req.now)],
            )?;
            query(
                db,
                "INSERT INTO deployment_agent_sessions VALUES
                (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
                &[
                    json!(input.review),
                    json!(generation),
                    json!(req.origin),
                    json!(manifest.human),
                    json!(manifest.device),
                    json!(login),
                    json!(manifest.worker),
                    json!(manifest.agent),
                    json!(manifest.mode),
                    json!(raw),
                    json!(manifest.expires_at),
                    json!(human_proof),
                    json!(input.worker_proof),
                ],
            )?;
            json!({"session":input.review,"manifest":manifest})
        }
        "/agent-sessions/cancel" => {
            let input: Cancel = operation.parse()?;
            if query(
                db,
                "SELECT 1 FROM deployment_agent_sessions WHERE id=?1 AND login=?2 AND device=?3",
                &[json!(input.session), json!(login), json!(request.principal)],
            )?
            .is_empty()
            {
                return Err(crate::forest::not_found());
            }
            operation.consume_event()?;
            query(
                db,
                "INSERT INTO deployment_agent_session_cancellations VALUES (?1,?2,?3,?4)
                 ON CONFLICT DO NOTHING",
                &[
                    json!(input.session),
                    json!(request.event_id),
                    json!(human_proof),
                    json!(req.now),
                ],
            )?;
            json!({"cancelled":true})
        }
        _ => return Err(crate::forest::not_found()),
    };
    Ok(PasskeyResponse { body, cookie: None })
}

pub fn authorize_agent_session(
    db: &dyn Db,
    cold: &str,
    origin: &str,
    project: &str,
    req: &Request,
    session: &str,
    signature: &str,
) -> Result<AgentSessionAccess, Failure> {
    if agent_session_route(&req.route).map(|(id, _)| id) != Some(session) {
        return Err(Failure::forbidden());
    }
    let route = agent_session_route(&req.route)
        .ok_or_else(Failure::forbidden)?
        .1;
    if !allowed_operation(&req.method, route) || req.body.len() > 16 * 1024 {
        return Err(Failure::forbidden());
    }
    if req.now > req.valid_until || revoked(db, cold)? {
        return Err(Failure::forbidden());
    }
    let signed = tixology_identity::verify(
        signature,
        &format!("{origin}/projects/{project}{}", req.route),
        &req.method,
        &req.body,
        req.now,
    )
    .map_err(|_| Failure::forbidden())?;
    if signed.principal != req.principal || signed.event_id != req.event_id {
        return Err(Failure::forbidden());
    }
    let (permit, write) = if let Some((thread, id)) = super::iam_conversations::action_route(route)
    {
        let op = Operation::new(db, req, "", 0);
        let (permit, write) = super::iam_conversations::authorize_action(
            &op, cold, origin, project, session, thread, id,
        )?;
        (Some(permit), Some(write))
    } else {
        (None, None)
    };
    let mut access = live_session_access(db, cold, origin, project, req, session, write)?;
    access.conversation_action = permit;
    let operation = format!("{} {}", req.method, req.route);
    query(
        db,
        "INSERT INTO deployment_agent_session_audit SELECT ?1,?2,?3,?4,?5,?6
         WHERE (SELECT count(*) FROM deployment_agent_session_audit WHERE session=?2)<1024
         ON CONFLICT DO NOTHING RETURNING event",
        &[
            json!(req.event_id),
            json!(session),
            json!(operation),
            json!(project),
            json!(signature),
            json!(req.now),
        ],
    )?
    .pop()
    .ok_or_else(|| Failure::new(409, "session event already used"))?;
    Ok(access)
}

pub(super) fn live_session_access(
    db: &dyn Db,
    cold: &str,
    origin: &str,
    project: &str,
    req: &Request,
    session: &str,
    coding: Option<bool>,
) -> Result<AgentSessionAccess, Failure> {
    if req.now > req.valid_until || revoked(db, cold)? {
        return Err(Failure::forbidden());
    }
    let generation = configure(db, cold, req.now)?;
    let row = query(db,
        "SELECT s.manifest,s.login FROM deployment_agent_sessions s WHERE id=?1 AND worker=?2
          AND origin=?3 AND generation=?4 AND expires_at>?5
          AND NOT EXISTS (SELECT 1 FROM deployment_agent_session_cancellations c WHERE c.session=s.id)",
        &[json!(session),json!(req.principal),json!(origin),json!(generation),json!(req.now)],
    )?.pop().ok_or_else(Failure::forbidden)?;
    let manifest: Manifest = decode(
        serde_json::from_str(row["manifest"].as_str().ok_or_else(Failure::internal)?)
            .map_err(|_| Failure::internal())?,
    )?;
    let (human, until) = live_login(
        db,
        row["login"].as_str().ok_or_else(Failure::internal)?,
        origin,
        req.now,
    )?;
    if human != manifest.human {
        return Err(Failure::forbidden());
    }
    let needed = match (coding, req.method.as_str()) {
        (Some(false), _) | (None, "GET") => Mode::ReadOnly,
        (Some(true), _) if manifest.mode != Mode::ReadOnly => manifest.mode,
        (None, "PUT") if manifest.mode == Mode::Admin => Mode::Admin,
        (None, "POST" | "PATCH") if manifest.mode != Mode::ReadOnly => manifest.mode,
        _ => return Err(Failure::forbidden()),
    };
    require_device(db, generation, &human, &manifest.device, req.now)?;
    let mut human_request = req.clone();
    human_request.principal.clone_from(&human);
    super::require_agent_conversation(db, &human_request, cold, &manifest.agent, Some(project))?;
    let mut scopes = Vec::new();
    for scope in manifest
        .projects
        .get(project)
        .ok_or_else(Failure::forbidden)?
    {
        let permission = require_scope(
            db, cold, generation, &human, project, scope, needed, req.now,
        )
        .and_then(|()| {
            require_scope(
                db,
                cold,
                generation,
                &manifest.device,
                project,
                scope,
                needed,
                req.now,
            )
        });
        match permission {
            Ok(()) => scopes.push(scope.clone()),
            Err(failure) if matches!(failure.status, 403 | 404) => {}
            Err(failure) => return Err(failure),
        }
    }
    if scopes.is_empty() {
        return Err(Failure::forbidden());
    }
    Ok(AgentSessionAccess {
        session: session.to_owned(),
        human,
        device: manifest.device,
        worker: manifest.worker,
        agent: manifest.agent,
        generation,
        project: project.to_owned(),
        operation: format!("{} {}", req.method, req.route),
        event: req.event_id.clone(),
        expires_at: manifest.expires_at.min(until),
        authorized_at: req.now,
        scopes,
        mode: manifest.mode,
        conversation_action: None,
    })
}

pub fn agent_session_route(route: &str) -> Option<(&str, &str)> {
    route.strip_prefix("/agent-session/")?.split_once('/')
}

fn allowed_operation(method: &str, route: &str) -> bool {
    match (method, route.split_once('/')) {
        ("POST", None) => route == "nodes",
        ("POST", Some(("conversations", _))) => {
            super::iam_conversations::action_route(route).is_some()
        }
        ("GET" | "PATCH", Some(("nodes", id))) => validate_id(id).is_ok(),
        ("PUT", Some(("priority", id))) => validate_id(id).is_ok(),
        _ => false,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateTitle {
    path: String,
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditTitle {
    expected_version: i64,
    title: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditPriority {
    expected_version: i64,
    priority: u8,
}

pub(super) fn check_project_scope(
    op: &Operation<'_>,
    access: &AgentSessionAccess,
    path: &str,
    action: u8,
) -> Result<(), Failure> {
    let tree = path.split('/').nth(1).ok_or_else(Failure::forbidden)?;
    if !access.scopes.iter().any(|scope| path.starts_with(scope)) {
        return Err(Failure::forbidden());
    }
    for actor in [&access.human, &access.device] {
        crate::authority::applicable_grant_with_delegation(
            op.db,
            op.req.now,
            actor,
            tree,
            path,
            action,
            op.req.method != "GET" && access.mode == Mode::Admin,
        )?
        .ok_or_else(Failure::forbidden)?;
        if access.human == access.device {
            break;
        }
    }
    Ok(())
}

/// Dispatch only the session API's bounded forest operations in a project
/// transaction. Never pass the original request to the general route dispatcher.
pub fn dispatch_agent_session_project(
    db: &dyn Db,
    req: &Request,
    project: &str,
    now_micros: i64,
    access: &AgentSessionAccess,
) -> Result<Reply, Failure> {
    let (session, route) = agent_session_route(&req.route).ok_or_else(Failure::forbidden)?;
    let now = now_micros / 1_000_000;
    if access.session != session
        || access.worker != req.principal
        || access.project != project
        || access.event != req.event_id
        || access.operation != format!("{} {}", req.method, req.route)
        || now >= access.expires_at
        || now > req.valid_until
        || now < access.authorized_at
        || now > access.authorized_at.saturating_add(5)
        || !allowed_operation(&req.method, route)
    {
        return Err(Failure::forbidden());
    }
    let mut request = req.clone();
    request.principal.clone_from(&access.human);
    request.now = now;
    let op = Operation::new(db, &request, project, now_micros);
    if op.key_revoked(&request.principal)? {
        return Err(Failure::forbidden());
    }
    if let Some(action) = &access.conversation_action {
        return super::iam_conversations::execute(&op, access, action);
    }
    match (req.method.as_str(), route.split_once('/')) {
        ("GET", Some(("nodes", id))) if req.body.is_empty() => {
            let row = op.load_node(id)?;
            node_scope(&op, access, &row.path, READ)?;
            Ok(Reply {
                status: 200,
                body: json!({
                    "id":row.id, "path":row.path, "title":row.title, "version":row.version, "priority":row.priority,
                }),
            })
        }
        ("POST", None) if access.mode != Mode::ReadOnly => {
            let body: CreateTitle = op.parse()?;
            if !body.path.starts_with("/task/") && !body.path.starts_with("/spec/") {
                return Err(Failure::forbidden());
            }
            check_project_scope(&op, access, &body.path, WRITE)?;
            let id = op
                .query("SELECT 'session-' || lower(hex(randomblob(16))) AS id", &[])?
                .pop()
                .and_then(|row| row["id"].as_str().map(str::to_owned))
                .ok_or_else(Failure::internal)?;
            op.insert_session_node(tixology::Node {
                id,
                path: body.path,
                title: body.title,
            })
            .map(|body| Reply {
                status: 201,
                body: node_summary(body),
            })
        }
        ("PATCH", Some(("nodes", id))) if access.mode != Mode::ReadOnly => {
            let input: EditTitle = op.parse()?;
            let row = op.load_node(id)?;
            node_scope(&op, access, &row.path, WRITE)?;
            // Reuse update validation; the session cannot submit documents,
            // revisions, lease credentials or follow-up operations.
            let mut update = request.clone();
            update.body = json!({"expected_version":input.expected_version,"title":input.title})
                .to_string()
                .into_bytes();
            Operation::new(db, &update, project, now_micros)
                .update_node(id)
                .map(|body| Reply {
                    status: 200,
                    body: node_summary(body),
                })
        }
        ("PUT", Some(("priority", id))) if access.mode == Mode::Admin => {
            let input: EditPriority = op.parse()?;
            let row = op.load_node(id)?;
            node_scope(&op, access, &row.path, WRITE)?;
            let mut update = request.clone();
            update.body =
                json!({"expected_version":input.expected_version,"priority":input.priority})
                    .to_string()
                    .into_bytes();
            Operation::new(db, &update, project, now_micros)
                .update_node(id)
                .map(|body| Reply {
                    status: 200,
                    body: node_summary(body),
                })
        }
        _ => Err(Failure::forbidden()),
    }
}

fn node_summary(row: Value) -> Value {
    json!({"id":row["id"], "path":row["path"], "title":row["title"], "version":row["version"], "priority":row["priority"]})
}

fn node_scope(
    op: &Operation<'_>,
    access: &AgentSessionAccess,
    path: &str,
    action: u8,
) -> Result<(), Failure> {
    check_project_scope(op, access, path, action).map_err(|failure| {
        if failure.status == 403 {
            crate::forest::not_found()
        } else {
            failure
        }
    })
}
