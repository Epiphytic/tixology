use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{
    configure,
    iam_conversation_attachments::{self as attachments, Release},
    iam_conversations::{human, retained, thread, thread_for_removal},
    iam_sessions::{conversation_scope, conversation_signer, live_login, require_device},
    revoked,
};
use crate::{
    Db, Failure, Operation, PasskeyRequest, PasskeyResponse, Reply, Request, is_nostr_principal,
    validate_id,
};

const MAX_TTL: i64 = 300;
const MAX_LIVE: i64 = 64;
const MAX_HISTORY: i64 = 512;
const MAX_DELEGATED_HISTORY: i64 = 384;
const MAX_PER_DELEGATION: i64 = 16;
const MAX_GRANTS: i64 = 128;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    id: String,
    recipient: String,
    ttl_seconds: i64,
    #[serde(default)]
    attachments: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: String,
    artifact: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Clone, Serialize, Deserialize)]
pub enum Phase {
    Check,
    Prepare,
    Commit(Value),
    Abort,
    Detach,
    List,
}

pub enum Step {
    Authority(Phase),
    Project(Request),
}

fn hidden() -> Failure {
    Failure::new(404, "attachment delegation not found")
}

fn field<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

fn id_valid(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn route(route: &str) -> bool {
    matches!(
        route.split('/').collect::<Vec<_>>().as_slice(),
        [
            "",
            "conversation-attachments",
            _,
            "attach" | "list" | "detach"
        ]
    )
}

fn recipient_allowed(
    op: &Operation<'_>,
    cold: &str,
    human: &str,
    recipient: &str,
    agent: &str,
) -> Result<(), Failure> {
    if !is_nostr_principal(recipient)
        || revoked(op.db, recipient)?
        || !op
            .query(
                "SELECT 1 FROM deployment_agent_sessions WHERE worker=?1
            UNION ALL SELECT 1 FROM deployment_listener_pairings WHERE worker=?1 OR id=?1 LIMIT 1",
                &[json!(recipient)],
            )?
            .is_empty()
    {
        return Err(hidden());
    }
    if human != recipient {
        if !op
            .query(
                "SELECT 1 FROM deployment_devices WHERE device=?1 LIMIT 1",
                &[json!(recipient)],
            )?
            .is_empty()
        {
            return Err(hidden());
        }
        let mut request = op.req.clone();
        request.principal = recipient.into();
        // No project context means only the live owner or a principal-specific
        // converse grant qualifies. The project catalog is authorized separately.
        super::require_agent_conversation(op.db, &request, cold, agent, None).map_err(conceal)?;
    }
    Ok(())
}

pub(crate) fn human_control(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<PasskeyResponse, Failure> {
    if req.body.len() > 4096 {
        return Err(hidden());
    }
    let (request, person, generation) = conversation_signer(db, req, cold)?;
    let human = human(db, &request, cold, &person, &req.origin, generation);
    let op = &human.op;
    let parts: Vec<_> = req.route.split('/').collect();
    let body = match parts.as_slice() {
        [
            "",
            "conversations",
            thread_id,
            "attachment-delegations",
            "issue",
        ] => {
            let mut input: Issue = op.parse()?;
            if input.attachments.len() > 16 {
                return Err(Failure::bad_request("too many shared attachments"));
            }
            for id in &input.attachments {
                validate_id(id)?;
            }
            input.attachments.sort();
            input.attachments.dedup();
            if !id_valid(&input.id) || !(1..=MAX_TTL).contains(&input.ttl_seconds) {
                return Err(Failure::bad_request("invalid attachment delegation"));
            }
            let row = thread(&human, thread_id, true)?;
            retained(&row, req.now)?;
            if row["cancelled"] != 0 {
                return Err(hidden());
            }
            let personal;
            let project = if let Some(project) = row["project"].as_str() {
                project
            } else {
                personal = op
                    .query(
                        "SELECT project FROM deployment_human_homes WHERE owner=?1",
                        &[json!(person)],
                    )?
                    .pop()
                    .ok_or_else(hidden)?;
                field(&personal, "project")?
            };
            if super::is_human_home_project(project) {
                if input.recipient != person {
                    return Err(hidden());
                }
                for actor in [&person, &request.principal] {
                    super::authorize_human_home(db, cold, project, actor, req.now)
                        .map_err(conceal)?;
                }
            }
            recipient_allowed(op, cold, &person, &input.recipient, field(&row, "agent")?)?;
            let login = crate::passkeys::digest(req.session.as_deref().ok_or_else(hidden)?);
            let (_, login_expires) = live_login(db, &login, &req.origin, req.now)?;
            let expires = (req.now + input.ttl_seconds)
                .min(login_expires)
                .min(row["expires_at"].as_i64().ok_or_else(hidden)?);
            if let Some(existing) = op
                .query(
                    "SELECT * FROM deployment_attachment_delegations WHERE id=?1",
                    &[json!(input.id)],
                )?
                .pop()
            {
                if existing["conversation"] != row["key"]
                    || existing["login"] != login
                    || existing["device"] != request.principal
                    || existing["recipient"] != input.recipient
                    || existing["ttl"] != input.ttl_seconds
                    || existing["revoked"] != 0
                    || existing["expires_at"]
                        .as_i64()
                        .is_none_or(|end| end <= req.now)
                {
                    return Err(hidden());
                }
                let shares = op.query("SELECT attachment FROM deployment_delegation_shared_attachments WHERE delegation=?1 ORDER BY attachment", &[json!(input.id)])?;
                if shares
                    .iter()
                    .map(|row| row["attachment"].as_str())
                    .ne(input.attachments.iter().map(|id| Some(id.as_str())))
                {
                    return Err(hidden());
                }
                return Ok(PasskeyResponse {
                    body: json!({"id":input.id,"project":project,"expires_at":existing["expires_at"]}),
                    cookie: None,
                });
            }
            op.consume_event()?;
            let added = op.query("INSERT INTO deployment_attachment_delegations
                (id,conversation,project,origin,generation,human,device,recipient,login,ttl,expires_at)
                SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11 WHERE
                (SELECT count(*) FROM deployment_attachment_delegations
                 WHERE conversation=?2 AND revoked=0 AND expires_at>?13)<?12 RETURNING id",
                &[json!(input.id),row["key"].clone(),json!(project),json!(req.origin),json!(generation),json!(person),
                  json!(request.principal),json!(input.recipient),json!(login),json!(input.ttl_seconds),json!(expires),json!(MAX_GRANTS),json!(req.now)])?;
            if added.is_empty() {
                return Err(Failure::new(409, "attachment delegation inventory is full"));
            }
            for id in &input.attachments {
                let inserted = op.query("INSERT INTO deployment_delegation_shared_attachments(delegation,attachment,digest,revision)
                    SELECT ?1,id,sha256,revision FROM deployment_conversation_attachments
                    WHERE conversation=?2 AND id=?3 AND source_project=?4 AND detached=0 AND sha256 IS NOT NULL RETURNING attachment",
                    &[json!(input.id),row["key"].clone(),json!(id),json!(project)])?;
                if inserted.is_empty() {
                    return Err(hidden());
                }
            }
            json!({"id":input.id,"project":project,"expires_at":expires})
        }
        [
            "",
            "conversations",
            thread_id,
            "attachment-delegations",
            id,
            "revoke",
        ] => {
            let _: Empty = op.parse()?;
            let thread = thread_for_removal(&human, thread_id)?;
            let existing = op.query("SELECT revoked FROM deployment_attachment_delegations WHERE id=?1 AND conversation=?2",
                &[json!(id),thread["key"].clone()])?.pop().ok_or_else(hidden)?;
            if existing["revoked"] == 0 {
                op.consume_event()?;
                op.query(
                    "UPDATE deployment_attachment_delegations SET revoked=1 WHERE id=?1",
                    &[json!(id)],
                )?;
            }
            json!({"id":id,"revoked":true})
        }
        _ => return Err(hidden()),
    };
    Ok(PasskeyResponse { body, cookie: None })
}

fn authorized(
    op: &Operation<'_>,
    cold: &str,
    origin: &str,
    project: &str,
    id: &str,
) -> Result<Value, Failure> {
    if !id_valid(id) || op.req.now > op.req.valid_until {
        return Err(hidden());
    }
    let generation = configure(op.db, cold, op.req.now)?;
    if revoked(op.db, cold)? {
        return Err(hidden());
    }
    let row=op.query("SELECT d.*, c.agent,c.scope,c.expires_at AS thread_expires,c.cancelled,c.purged
        FROM deployment_attachment_delegations d JOIN deployment_conversations c ON c.key=d.conversation
        WHERE d.id=?1 AND d.origin=?2 AND d.generation=?3 AND d.project=?4 AND d.recipient=?5
        AND d.revoked=0 AND d.expires_at>?6 AND c.expires_at>?6 AND c.cancelled=0 AND c.purged=0
        AND c.origin=d.origin AND c.human=d.human AND c.generation=d.generation
        AND (c.project=d.project OR (c.project IS NULL AND EXISTS
             (SELECT 1 FROM deployment_human_homes h WHERE h.owner=d.human AND h.project=d.project)))",
        &[json!(id),json!(origin),json!(generation),json!(project),json!(op.req.principal),json!(op.req.now)])?
        .pop().ok_or_else(hidden)?;
    let person = field(&row, "human")?;
    let device = field(&row, "device")?;
    if live_login(op.db, field(&row, "login")?, origin, op.req.now)
        .map_err(conceal)?
        .0
        != person
    {
        return Err(hidden());
    }
    require_device(op.db, generation, person, device, op.req.now).map_err(conceal)?;
    let mut caller = op.req.clone();
    caller.principal = device.into();
    if super::is_human_home_project(project) {
        if op.req.principal != person {
            return Err(hidden());
        }
        for actor in [person, device] {
            super::authorize_human_home(op.db, cold, project, actor, op.req.now)
                .map_err(conceal)?;
        }
    }
    conversation_scope(
        &Operation::new(op.db, &caller, "", 0),
        cold,
        person,
        generation,
        field(&row, "agent")?,
        row["scope"].as_str().map(|scope| (project, scope)),
        true,
    )
    .map_err(conceal)?;
    recipient_allowed(op, cold, person, &op.req.principal, field(&row, "agent")?)?;
    Ok(row)
}

fn safe_metadata(metadata: &Value) -> Result<Value, Failure> {
    if metadata["kind"] != "external_url"
        && (metadata["kind"] != "archive_upload"
            || metadata["media"]["sensitive"] != false
            || !matches!(
                metadata["media"]["format"].as_str(),
                Some("image/png" | "image/jpeg" | "audio/wav" | "video/mp4")
            ))
    {
        return Err(hidden());
    }
    let hash = attachments::digest(metadata)?;
    Ok(
        json!({"sha256":hash,"size":metadata["size"],"media_type":metadata["media_type"],"kind":metadata["kind"]}),
    )
}

pub fn phase(
    db: &dyn Db,
    req: &Request,
    cold: &str,
    origin: &str,
    project: &str,
    phase: Phase,
) -> Result<Reply, Failure> {
    if req.method != "POST" || !route(&req.route) || req.body.len() > 4096 {
        return Err(hidden());
    }
    let p: Vec<_> = req.route.split('/').collect();
    let op = Operation::new(db, req, "", 0);
    let grant = authorized(&op, cold, origin, project, p[2])?;
    let conversation = field(&grant, "conversation")?;
    let body = match (&phase, p[3]) {
        (Phase::Check, _) => json!({"conversation":conversation}),
        (Phase::List, "list") => {
            let _: Empty = op.parse()?;
            json!(op.query("SELECT a.id,a.artifact,a.sha256,a.revision FROM deployment_conversation_attachments a
                WHERE a.conversation=?1 AND a.detached=0 AND a.sha256 IS NOT NULL AND (
                    EXISTS (SELECT 1 FROM deployment_delegated_attachments s
                        WHERE s.conversation=a.conversation AND s.attachment=a.id AND s.delegation=?2 AND s.attached_by=?3)
                    OR EXISTS (SELECT 1 FROM deployment_delegation_shared_attachments s
                        WHERE s.delegation=?2 AND s.attachment=a.id AND s.digest=a.sha256 AND s.revision=a.revision))
                ORDER BY a.id LIMIT 64",
                &[json!(conversation),json!(p[2]),json!(req.principal)])?)
        }
        (Phase::Prepare | Phase::Commit(_) | Phase::Abort, "attach")
        | (Phase::Detach, "detach") => {
            let input: Input = op.parse()?;
            validate_id(&input.id)?;
            let row = attachments::load(db, conversation, &input.id)?;
            if row.is_some()
                && op
                    .query(
                        "SELECT 1 FROM deployment_delegated_attachments
                WHERE conversation=?1 AND attachment=?2 AND delegation=?3 AND attached_by=?4",
                        &[
                            json!(conversation),
                            json!(input.id),
                            json!(p[2]),
                            json!(req.principal),
                        ],
                    )?
                    .is_empty()
            {
                return Err(hidden());
            }
            if matches!(phase, Phase::Detach) {
                if input.artifact.is_some() {
                    return Err(hidden());
                }
                let row = row.ok_or_else(hidden)?;
                if row["detached"] == 0 {
                    op.consume_event()?;
                    detach(&op, conversation, &input.id, false)?;
                }
                json!({"id":input.id,"detached":1})
            } else {
                let artifact = input
                    .artifact
                    .as_deref()
                    .filter(|id| crate::workspace_artifacts::id_valid(id))
                    .ok_or_else(hidden)?;
                if row
                    .as_ref()
                    .is_some_and(|row| row["artifact"] != artifact || row["detached"] != 0)
                {
                    return Err(hidden());
                }
                if let Phase::Commit(metadata) = phase {
                    let row = row.ok_or_else(hidden)?;
                    let fields = safe_metadata(&metadata)?;
                    if metadata["id"] != artifact {
                        return Err(hidden());
                    }
                    if row["sha256"].is_null() {
                        if row["prepared_until"]
                            .as_i64()
                            .is_none_or(|end| end <= req.now)
                        {
                            return Err(hidden());
                        }
                        op.consume_event()?;
                        op.query("UPDATE deployment_conversation_attachments SET sha256=?3,prepared_until=NULL,
                         media_type=?4,size_bytes=?5,sensitive=0 WHERE conversation=?1 AND id=?2",
                         &[json!(conversation),json!(input.id),fields["sha256"].clone(),fields["media_type"].clone(),fields["size"].clone()])?;
                    } else if row["sha256"] != fields["sha256"] {
                        return Err(hidden());
                    }
                    minimal(&input.id, artifact, &fields, 1)
                } else if matches!(phase, Phase::Abort) {
                    detach(&op, conversation, &input.id, true)?;
                    json!({})
                } else {
                    if row.is_none() {
                        prepare_row(
                            &op,
                            conversation,
                            project,
                            &input.id,
                            artifact,
                            p[2],
                            &grant,
                        )?;
                    }
                    json!({"conversation":conversation,"id":input.id,"source_project":project,"artifact":artifact})
                }
            }
        }
        _ => return Err(hidden()),
    };
    Ok(Reply { status: 200, body })
}

fn prepare_row(
    op: &Operation<'_>,
    conversation: &str,
    project: &str,
    id: &str,
    artifact: &str,
    delegation: &str,
    grant: &Value,
) -> Result<(), Failure> {
    let inserted=op.query("INSERT INTO deployment_conversation_attachments
                            (conversation,id,source_project,artifact,owner,retained,prepared_until)
                            SELECT ?1,?2,?3,?4,?5,1,?6 WHERE
                            (SELECT count(*) FROM deployment_conversation_attachments WHERE conversation=?1 AND detached=0)<?7
                            AND (SELECT count(*) FROM deployment_conversation_attachments WHERE conversation=?1)<?8
                            AND (SELECT count(*) FROM deployment_delegated_attachments WHERE conversation=?1)<?9
                            AND (SELECT count(*) FROM deployment_delegated_attachments WHERE conversation=?1 AND delegation=?11)<?10
                            RETURNING id",
                            &[json!(conversation),json!(id),json!(project),json!(artifact),grant["human"].clone(),
                              json!((op.req.now+30).min(grant["expires_at"].as_i64().ok_or_else(hidden)?)),json!(MAX_LIVE),json!(MAX_HISTORY),
                              json!(MAX_DELEGATED_HISTORY),json!(MAX_PER_DELEGATION),json!(delegation)])?;
    if inserted.is_empty() {
        return Err(Failure::new(409, "attachment inventory is full"));
    }
    op.query(
        "INSERT INTO deployment_delegated_attachments VALUES (?1,?2,?3,?4)",
        &[
            json!(conversation),
            json!(id),
            json!(delegation),
            json!(op.req.principal),
        ],
    )?;
    Ok(())
}

fn conceal(error: Failure) -> Failure {
    if error.status >= 500 { error } else { hidden() }
}

fn detach(
    op: &Operation<'_>,
    conversation: &str,
    id: &str,
    pending_only: bool,
) -> Result<(), Failure> {
    op.query("UPDATE deployment_conversation_attachments SET detached=1,revision=revision+1,prepared_until=NULL,
        release_at=?3 WHERE conversation=?1 AND id=?2 AND detached=0 AND (?4=0 OR sha256 IS NULL)",
        &[json!(conversation),json!(id),json!(op.req.now),json!(i64::from(pending_only))])?;
    op.query("DELETE FROM deployment_attachment_model_grants WHERE conversation=?1 AND attachment=?2 AND EXISTS
        (SELECT 1 FROM deployment_conversation_attachments WHERE conversation=?1 AND id=?2 AND detached=1)",
        &[json!(conversation),json!(id)])?;
    Ok(())
}

fn minimal(id: &str, artifact: &str, meta: &Value, revision: i64) -> Value {
    json!({"id":id,"artifact":artifact,"sha256":meta["sha256"],"revision":revision,
        "kind":meta["kind"],"media_type":meta["media_type"],"size":meta["size"]})
}

fn project_step(req: &Request, method: &str, path: String, body: Vec<u8>) -> Step {
    let mut request = req.clone();
    request.method = method.into();
    request.route = path;
    request.body = body;
    request.event_id.clear();
    Step::Project(request)
}

pub async fn coordinate<F, Fut>(req: &Request, mut dispatch: F) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: std::future::Future<Output = Result<Reply, Failure>>,
{
    dispatch(Step::Authority(Phase::Check)).await?;
    let action = req.route.rsplit('/').next().ok_or_else(hidden)?;
    let mode = if action == "list" { "read" } else { "write" };
    let gate = || {
        project_step(
            req,
            "GET",
            format!("/_artifact-links/conversation-catalog/{mode}"),
            vec![],
        )
    };
    dispatch(gate()).await.map_err(|error| {
        if matches!(error.status, 403 | 404) {
            hidden()
        } else {
            error
        }
    })?;
    match action {
        "attach" => {
            let input: Input = serde_json::from_slice(&req.body)
                .map_err(|_| Failure::bad_request("invalid attachment"))?;
            let artifact = input
                .artifact
                .as_deref()
                .filter(|id| crate::workspace_artifacts::id_valid(id))
                .ok_or_else(hidden)?;
            let probe = || {
                project_step(
                    req,
                    "GET",
                    format!("/_artifact-links/source/{artifact}/link"),
                    vec![],
                )
            };
            // Reject unusable input before consuming a durable attachment slot.
            safe_metadata(&dispatch(probe()).await?.body)?;
            let record = dispatch(Step::Authority(Phase::Prepare)).await?;
            let item: Release =
                serde_json::from_value(record.body).map_err(|_| Failure::internal())?;
            let result = async {
                let metadata = dispatch(project_step(
                    req,
                    "POST",
                    "/_artifact-links/conversation-hold/reserve".into(),
                    item.body(),
                ))
                .await?
                .body;
                let expected = safe_metadata(&metadata)?;
                if safe_metadata(&dispatch(probe()).await?.body)? != expected {
                    return Err(hidden());
                }
                dispatch(Step::Authority(Phase::Commit(metadata))).await
            }
            .await;
            if result
                .as_ref()
                .is_err_and(|error| matches!(error.status, 403 | 404 | 409 | 410))
            {
                let _ = dispatch(Step::Authority(Phase::Abort)).await;
            }
            result
        }
        "detach" => dispatch(Step::Authority(Phase::Detach)).await,
        "list" => {
            let records = dispatch(Step::Authority(Phase::List)).await?.body;
            let mut visible = Vec::new();
            for row in records.as_array().ok_or_else(Failure::internal)? {
                let artifact = field(row, "artifact")?;
                match dispatch(project_step(
                    req,
                    "GET",
                    format!("/_artifact-links/source/{artifact}/read"),
                    vec![],
                ))
                .await
                {
                    Ok(reply) => {
                        if let Ok(metadata) = safe_metadata(&reply.body) {
                            if metadata["sha256"] == row["sha256"] {
                                visible.push(minimal(
                                    field(row, "id")?,
                                    artifact,
                                    &metadata,
                                    row["revision"].as_i64().ok_or_else(Failure::internal)?,
                                ));
                            }
                        }
                    }
                    Err(error) if matches!(error.status, 403 | 404 | 410) => {}
                    Err(error) => return Err(error),
                }
            }
            dispatch(gate()).await.map_err(|error| {
                if matches!(error.status, 403 | 404) {
                    hidden()
                } else {
                    error
                }
            })?;
            if dispatch(Step::Authority(Phase::List)).await?.body != records {
                return Err(hidden());
            }
            Ok(Reply {
                status: 200,
                body: json!({"attachments":visible}),
            })
        }
        _ => Err(hidden()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_keys_cannot_receive_delegations_with_direct_converse_grants() {
        let db = crate::authority::rdf_validation_tests::Sqlite(
            rusqlite::Connection::open_in_memory().unwrap(),
        );
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        let key = |actor| tixology_identity::public_key(&format!("{actor:064x}")).unwrap();
        let cold = key(1);
        let human = key(2);
        let pairing = key(3);
        let worker = key(4);
        configure(&db, &cold, 100).unwrap();
        db.0.execute(
            "INSERT INTO deployment_agents VALUES (1,'agent','Agent',?1)",
            [&cold],
        )
        .unwrap();
        for recipient in [&pairing, &worker] {
            db.0.execute(
                "INSERT INTO deployment_agent_grants
                 (generation,agent,id,principal,actions,issuer,issued_at)
                 VALUES (1,'agent',?1,?1,2,?2,100)",
                [recipient, &cold],
            )
            .unwrap();
        }
        let req = Request {
            method: "POST".into(),
            route: String::new(),
            body: vec![],
            principal: human.clone(),
            event_id: String::new(),
            valid_until: 160,
            now: 100,
            operator: cold.clone(),
        };
        let op = Operation::new(&db, &req, "", 0);
        for recipient in [&pairing, &worker] {
            recipient_allowed(&op, &cold, &human, recipient, "agent").unwrap();
        }
        db.0.execute(
            "INSERT INTO deployment_listener_pairings
             (id,origin,expires_at,login,human,device,generation,worker)
             VALUES (?1,'https://example.invalid',160,'login',?3,?3,1,?2)",
            [&pairing, &worker, &human],
        )
        .unwrap();
        for recipient in [&pairing, &worker] {
            assert_eq!(
                recipient_allowed(&op, &cold, &human, recipient, "agent")
                    .unwrap_err()
                    .status,
                404
            );
        }
    }

    #[test]
    fn storage_failure_remains_distinct_from_denial() {
        assert_eq!(conceal(Failure::internal()).status, 500);
        assert_eq!(conceal(Failure::forbidden()).status, 404);
    }

    #[test]
    fn detached_rows_still_count_against_delegation_and_history_limits() {
        let db = crate::authority::rdf_validation_tests::Sqlite(
            rusqlite::Connection::open_in_memory().unwrap(),
        );
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        db.0.execute_batch(
            "PRAGMA foreign_keys=OFF;
            WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<16)
            INSERT INTO deployment_conversation_attachments
            (conversation,id,source_project,artifact,owner,detached)
            SELECT 'chat','old-'||i,'source','file','owner',1 FROM n;
            INSERT INTO deployment_delegated_attachments
            SELECT conversation,id,'first','signer' FROM deployment_conversation_attachments;",
        )
        .unwrap();
        let req = Request {
            method: "POST".into(),
            route: String::new(),
            body: vec![],
            principal: "signer".into(),
            event_id: String::new(),
            valid_until: 100,
            now: 1,
            operator: "owner".into(),
        };
        let op = Operation::new(&db, &req, "", 0);
        let grant = json!({"human":"owner","expires_at":100});
        assert_eq!(
            prepare_row(&op, "chat", "source", "extra", "file", "first", &grant)
                .unwrap_err()
                .status,
            409
        );
        db.0.execute_batch("WITH RECURSIVE n(i) AS (SELECT 17 UNION ALL SELECT i+1 FROM n WHERE i<384)
            INSERT INTO deployment_conversation_attachments (conversation,id,source_project,artifact,owner,detached)
            SELECT 'chat','old-'||i,'source','file','owner',1 FROM n;
            INSERT INTO deployment_delegated_attachments
            SELECT conversation,id,'other','signer' FROM deployment_conversation_attachments
            WHERE id NOT IN (SELECT attachment FROM deployment_delegated_attachments);").unwrap();
        assert_eq!(
            prepare_row(&op, "chat", "source", "extra", "file", "fresh", &grant)
                .unwrap_err()
                .status,
            409
        );
        assert_eq!(
            op.query(
                "SELECT count(*) AS n FROM deployment_conversation_attachments",
                &[]
            )
            .unwrap()[0]["n"],
            384
        );
    }

    #[test]
    fn delegation_only_accepts_inert_urls_and_known_nonsensitive_media() {
        let digest = "a".repeat(64);
        let mut metadata = json!({"kind":"archive_upload","sha256":digest,"media":{"format":"image/png","sensitive":false}});
        assert!(safe_metadata(&metadata).is_ok());
        metadata["media"]["sensitive"] = json!(true);
        assert!(safe_metadata(&metadata).is_err());
        metadata["media"] = json!({"format":"unverified","sensitive":false});
        assert!(safe_metadata(&metadata).is_err());
        metadata["media"] = Value::Null;
        assert!(safe_metadata(&metadata).is_err());
        assert!(
            safe_metadata(&json!({"kind":"external_url","url":"https://example.invalid/object"}))
                .is_ok()
        );
    }
}
