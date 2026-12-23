use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::iam_human_runs::{HumanRunRef, HumanRunState, VerifiedHumanRun, require_human_run};
use super::iam_sessions::{conversation_scope, conversation_signer, domain_request, proof};
use crate::{Db, Failure, Operation, PasskeyRequest, PasskeyResponse, validate_id};

const MAX_THREADS: i64 = 64;
const MAX_RETAINED_THREADS: i64 = 128;
const MAX_EVENTS: i64 = 4096;
const MAX_ACTIONS: i64 = 64;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Open {
    id: String,
    agent: String,
    project: Option<String>,
    scope: Option<String>,
    retention_seconds: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    id: String,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    after: i64,
    limit: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Prune {
    through: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionRequest {
    id: String,
    action: Action,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approval {
    digest: String,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    ReadTicket {
        id: String,
    },
    ReadOntology {
        id: String,
    },
    EditTicketTitle {
        id: String,
        expected_version: i64,
        title: String,
    },
    ProposeOntologyPatch {
        destination: String,
        source: String,
        expected_version: i64,
        add: String,
        retract: String,
    },
}

impl Action {
    fn mutation(&self) -> bool {
        matches!(
            self,
            Self::EditTicketTitle { .. } | Self::ProposeOntologyPatch { .. }
        )
    }

    fn validate(&self) -> Result<(), Failure> {
        match self {
            Self::ReadTicket { id } | Self::ReadOntology { id } => validate_id(id),
            Self::EditTicketTitle {
                id,
                expected_version,
                title,
            } => {
                validate_id(id)?;
                if *expected_version < 1
                    || !bounded(title, 512)
                    || title.chars().any(char::is_control)
                {
                    return Err(Failure::bad_request("invalid ticket title action"));
                }
                Ok(())
            }
            Self::ProposeOntologyPatch {
                destination,
                source,
                expected_version,
                add,
                retract,
            } => {
                crate::imports::validate_binding(destination, source)?;
                if !destination.starts_with("/spec/")
                    || *expected_version < 0
                    || add.len() + retract.len() > 8192
                    || (add.is_empty() && retract.is_empty())
                {
                    return Err(Failure::bad_request("invalid ontology proposal action"));
                }
                Ok(())
            }
        }
    }
}

pub(super) struct Human<'a> {
    pub(super) op: Operation<'a>,
    cold: &'a str,
    pub(super) owner: &'a str,
    origin: &'a str,
    generation: i64,
}

fn hidden() -> Failure {
    Failure::new(404, "conversation or record not found")
}

fn conflict(message: &str) -> Failure {
    Failure::new(409, message)
}

fn bounded(value: &str, size: usize) -> bool {
    !value.trim().is_empty()
        && value.len() <= size
        && !value
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
}

fn hash(value: &Value) -> String {
    hex::encode(Sha256::digest(value.to_string()))
}

fn required_string<'a>(row: &'a Value, field: &str) -> Result<&'a str, Failure> {
    row[field].as_str().ok_or_else(Failure::internal)
}

fn number(row: &Value, field: &str) -> Result<i64, Failure> {
    row[field].as_i64().ok_or_else(Failure::internal)
}

fn context(row: &Value) -> Option<(&str, &str)> {
    row["project"].as_str().zip(row["scope"].as_str())
}

fn summary(row: &Value) -> Value {
    json!({"id":row["id"],"agent":row["agent"],"project":row["project"],"scope":row["scope"],
      "expires_at":row["expires_at"],"cancelled":row["cancelled"]==1,"last_sequence":row["last_sequence"],
      "pruned_through":row["pruned_through"]})
}

pub(super) fn thread_key(origin: &str, human: &str, generation: i64, id: &str) -> String {
    hash(&json!(["conversation-v1", origin, human, generation, id]))
}

fn purge_expired(op: &Operation<'_>) -> Result<(), Failure> {
    let expired = op.query(
        "SELECT key FROM deployment_conversations WHERE expires_at<=?1 AND purged=0 ORDER BY expires_at,key LIMIT 8",
        &[json!(op.req.now)],
    )?;
    for entry in expired {
        erase_content(op, &entry["key"])?;
    }
    Ok(())
}

fn erase_content(op: &Operation<'_>, key: &Value) -> Result<(), Failure> {
    super::iam_conversation_attachments::mark_detached(op, key, None)?;
    let args = std::slice::from_ref(key);
    op.query(
        "DELETE FROM deployment_conversation_events WHERE thread=?1",
        args,
    )?;
    op.query(
        "DELETE FROM deployment_conversation_actions WHERE thread=?1",
        args,
    )?;
    op.query(
        "DELETE FROM deployment_conversation_receipts WHERE thread=?1",
        args,
    )?;
    op.query(
        "UPDATE deployment_conversations SET purged=1,cancelled=1,pruned_through=last_sequence WHERE key=?1",
        args,
    )?;
    Ok(())
}

fn open(human: &Human<'_>) -> Result<Value, Failure> {
    let op = &human.op;
    let input: Open = op.parse()?;
    validate_id(&input.id)?;
    validate_id(&input.agent)?;
    if !(60..=30 * 86_400).contains(&input.retention_seconds)
        || input.project.is_some() != input.scope.is_some()
    {
        return Err(Failure::bad_request(
            "invalid conversation context or retention",
        ));
    }
    let context = input.project.as_deref().zip(input.scope.as_deref());
    if let Some((project, scope)) = context {
        validate_id(project)?;
        tixology::validate_path(scope).map_err(|e| Failure::bad_request(e.to_string()))?;
    }
    conversation_scope(
        op,
        human.cold,
        human.owner,
        human.generation,
        &input.agent,
        context,
        false,
    )?;
    purge_expired(op)?;
    let key = thread_key(human.origin, human.owner, human.generation, &input.id);
    if let Some(row) = op
        .query(
            "SELECT * FROM deployment_conversations WHERE key=?1",
            &[json!(key)],
        )?
        .pop()
    {
        if row["human"] != human.owner
            || row["origin"] != human.origin
            || row["generation"] != human.generation
        {
            return Err(hidden());
        }
        retained(&row, op.req.now)?;
        if row["retention_seconds"] != input.retention_seconds
            || row["agent"] != input.agent
            || row["project"] != json!(input.project)
            || row["scope"] != json!(input.scope)
        {
            return Err(conflict(
                "conversation already exists with different context",
            ));
        }
        return Ok(summary(&row));
    }
    op.consume_event()?;
    let row = op.query(
        "INSERT INTO deployment_conversations
          (key,id,origin,generation,human,agent,project,scope,expires_at,retention_seconds)
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8,?9,?10 WHERE (
            SELECT count(*) FROM deployment_conversations WHERE origin=?3 AND generation=?4 AND human=?5
                AND cancelled=0 AND expires_at>?11
         )<?12 AND (
            SELECT count(*) FROM deployment_conversations WHERE origin=?3 AND generation=?4 AND human=?5
                AND purged=0 AND expires_at>?11
         )<?13 RETURNING *",
        &[json!(key),json!(input.id),json!(human.origin),json!(human.generation),json!(human.owner),
          json!(input.agent),json!(input.project),json!(input.scope),json!(op.req.now+input.retention_seconds),
          json!(input.retention_seconds),json!(op.req.now),json!(MAX_THREADS),json!(MAX_RETAINED_THREADS)],
    )?.pop().ok_or_else(|| conflict("conversation inventory is full"))?;
    Ok(summary(&row))
}

fn owned_thread(human: &Human<'_>, id: &str) -> Result<Value, Failure> {
    validate_id(id)?;
    human.op.query(
        "SELECT * FROM deployment_conversations WHERE key=?1 AND origin=?2 AND generation=?3 AND human=?4",
        &[json!(thread_key(human.origin,human.owner,human.generation,id)),json!(human.origin),json!(human.generation),json!(human.owner)],
    )?.pop().ok_or_else(hidden)
}

fn thread_scope(human: &Human<'_>, row: &Value, write: bool) -> Result<(), Failure> {
    conversation_scope(
        &human.op,
        human.cold,
        human.owner,
        human.generation,
        required_string(row, "agent")?,
        context(row),
        write,
    )
}

pub(super) fn thread_for_removal(human: &Human<'_>, id: &str) -> Result<Value, Failure> {
    let row = owned_thread(human, id)?;
    if human.op.req.principal != human.owner {
        thread_scope(human, &row, false)?;
    }
    Ok(row)
}

pub(super) fn thread(human: &Human<'_>, id: &str, write: bool) -> Result<Value, Failure> {
    let row = owned_thread(human, id)?;
    thread_scope(human, &row, write)?;
    Ok(row)
}

pub(super) fn retained(row: &Value, now: i64) -> Result<(), Failure> {
    if row["purged"] == 1 || number(row, "expires_at")? <= now {
        return Err(Failure::new(410, "conversation retention expired"));
    }
    Ok(())
}

fn append(
    op: &Operation<'_>,
    row: &Value,
    id: &str,
    kind: &str,
    actor: &str,
    body: &Value,
) -> Result<Value, Failure> {
    validate_id(id)?;
    retained(row, op.req.now)?;
    let digest = hash(body);
    if let Some(receipt) = op.query(
        "SELECT kind,actor,digest,seq FROM deployment_conversation_receipts WHERE thread=?1 AND id=?2",
        &[row["key"].clone(),json!(id)],
    )?.pop() {
        if receipt["kind"] != kind || receipt["actor"] != actor || receipt["digest"] != digest {
            return Err(conflict("conversation operation ID already used"));
        }
        return Ok(json!({"id":id,"seq":receipt["seq"]}));
    }
    if row["cancelled"] == 1 {
        return Err(conflict("conversation is cancelled"));
    }
    op.consume_event()?;
    let seq = number(
        &op.query(
            "UPDATE deployment_conversations SET last_sequence=last_sequence+1
                   WHERE key=?1 AND last_sequence<?2 RETURNING last_sequence",
            &[row["key"].clone(), json!(MAX_EVENTS)],
        )?
        .pop()
        .ok_or_else(|| conflict("conversation event limit reached"))?,
        "last_sequence",
    )?;
    op.query(
        "INSERT INTO deployment_conversation_events VALUES(?1,?2,?3,?4,?5,?6)",
        &[
            row["key"].clone(),
            json!(seq),
            json!(kind),
            json!(actor),
            json!(body.to_string()),
            json!(op.req.now),
        ],
    )?;
    op.query(
        "INSERT INTO deployment_conversation_receipts VALUES(?1,?2,?3,?4,?5,?6)",
        &[
            row["key"].clone(),
            json!(id),
            json!(actor),
            json!(kind),
            json!(digest),
            json!(seq),
        ],
    )?;
    Ok(json!({"id":id,"seq":seq}))
}

fn page(op: &Operation<'_>, row: &Value) -> Result<Value, Failure> {
    retained(row, op.req.now)?;
    let input: Page = op.parse()?;
    let limit = input.limit.unwrap_or(32);
    if input.after < 0 || input.after > number(row, "last_sequence")? || !(1..=64).contains(&limit)
    {
        return Err(Failure::bad_request("invalid conversation page"));
    }
    if input.after < number(row, "pruned_through")? {
        return Err(Failure {
            status: 410,
            body: json!({"error":"conversation cursor was pruned","resume_after":row["pruned_through"]}),
        });
    }
    let mut events = op.query(
        "SELECT seq,kind,actor,body,created_at FROM deployment_conversation_events
         WHERE thread=?1 AND seq>?2 ORDER BY seq LIMIT ?3",
        &[row["key"].clone(), json!(input.after), json!(limit + 1)],
    )?;
    let more = events.len() > limit as usize;
    events.truncate(limit as usize);
    let next = events
        .last()
        .map(|row| row["seq"].clone())
        .unwrap_or(json!(input.after));
    for event in &mut events {
        event["body"] = serde_json::from_str(required_string(event, "body")?)
            .map_err(|_| Failure::internal())?;
    }
    Ok(json!({"events":events,"after":next,"more":more}))
}

fn prune(human: &Human<'_>, row: &Value) -> Result<Value, Failure> {
    let op = &human.op;
    let input: Prune = op.parse()?;
    let may_read = match thread_scope(human, row, false) {
        Ok(()) => true,
        Err(failure) if matches!(failure.status, 403 | 404) => false,
        Err(failure) => return Err(failure),
    };
    let latest = number(row, "last_sequence")?;
    if input.through < 0 || (may_read && input.through > latest) {
        return Err(Failure::bad_request("invalid conversation prune cursor"));
    }
    let through = input
        .through
        .min(latest)
        .max(number(row, "pruned_through")?);
    op.consume_event()?;
    super::iam_conversation_attachments::mark_detached(op, &row["key"], Some(through))?;
    op.query(
        "DELETE FROM deployment_conversation_events WHERE thread=?1 AND seq<=?2",
        &[row["key"].clone(), json!(through)],
    )?;
    if through == number(row, "last_sequence")? && row["cancelled"] == 1 {
        op.query(
            "DELETE FROM deployment_conversation_actions WHERE thread=?1",
            &[row["key"].clone()],
        )?;
    }
    op.query(
        "UPDATE deployment_conversations SET pruned_through=?2 WHERE key=?1",
        &[row["key"].clone(), json!(through)],
    )?;
    Ok(if may_read {
        json!({"pruned_through":through})
    } else {
        json!({"pruned":true})
    })
}

fn action(human: &Human<'_>, row: &Value) -> Result<Value, Failure> {
    let op = &human.op;
    retained(row, op.req.now)?;
    if row["cancelled"] == 1 {
        return Err(conflict("conversation is cancelled"));
    }
    let input: ActionRequest = op.parse()?;
    validate_id(&input.id)?;
    input.action.validate()?;
    let (project, scope) = context(row)
        .ok_or_else(|| Failure::bad_request("project action requires project context"))?;
    let intent = serde_json::to_value(&input.action).map_err(|_| Failure::internal())?;
    if let Action::ProposeOntologyPatch { destination, .. } = &input.action
        && !destination.starts_with(scope)
    {
        return Err(hidden());
    }
    if matches!(input.action, Action::EditTicketTitle { .. }) && !scope.starts_with("/task/") {
        return Err(hidden());
    }
    if input.action.mutation() {
        conversation_scope(
            op,
            human.cold,
            human.owner,
            human.generation,
            required_string(row, "agent")?,
            Some((project, scope)),
            true,
        )?;
    }
    let digest = hash(&json!([
        "conversation-action-v1",
        row["key"],
        input.id,
        project,
        scope,
        intent
    ]));
    let old = op.query("SELECT id,digest,state,expires_at FROM deployment_conversation_actions WHERE thread=?1 AND id=?2",
        &[row["key"].clone(),json!(input.id)])?.pop();
    if let Some(old) = old {
        return if old["digest"] == digest {
            Ok(old)
        } else {
            Err(conflict("action ID already used"))
        };
    }
    op.consume_event()?;
    let state = if input.action.mutation() {
        "pending"
    } else {
        "ready"
    };
    op.query(
        "INSERT INTO deployment_conversation_actions(thread,id,digest,intent,requested_by,expires_at,state)
         SELECT ?1,?2,?3,?4,?5,?6,?7 WHERE
          (SELECT count(*) FROM deployment_conversation_actions WHERE thread=?1)<?8
         RETURNING id,digest,state,expires_at",
        &[row["key"].clone(),json!(input.id),json!(digest),json!(intent.to_string()),json!(op.req.principal),
          json!((op.req.now+600).min(number(row,"expires_at")?)),json!(state),json!(MAX_ACTIONS)],
    )?.pop().ok_or_else(|| conflict("conversation action inventory is full"))
}

fn approve(op: &Operation<'_>, row: &Value, id: &str) -> Result<Value, Failure> {
    retained(row, op.req.now)?;
    if row["cancelled"] == 1 {
        return Err(conflict("conversation is cancelled"));
    }
    validate_id(id)?;
    let input: Approval = op.parse()?;
    let action = op
        .query(
            "SELECT id,digest,state,expires_at,approved_by FROM deployment_conversation_actions
                           WHERE thread=?1 AND id=?2",
            &[row["key"].clone(), json!(id)],
        )?
        .pop()
        .ok_or_else(hidden)?;
    if action["digest"] != input.digest || number(&action, "expires_at")? <= op.req.now {
        return Err(conflict("action approval does not match current intent"));
    }
    if action["state"] == "ready" && action["approved_by"] == op.req.principal {
        return Ok(json!({"id":id,"digest":action["digest"],"state":"ready"}));
    }
    if action["state"] != "pending" {
        return Err(conflict("action is not eligible for approval"));
    }
    op.consume_event()?;
    op.query("UPDATE deployment_conversation_actions SET state='ready',approved_by=?3 WHERE thread=?1 AND id=?2",
        &[row["key"].clone(),json!(id),json!(op.req.principal)])?;
    Ok(json!({"id":id,"digest":action["digest"],"state":"ready"}))
}

pub(super) fn human<'a>(
    db: &'a dyn Db,
    request: &'a crate::Request,
    cold: &'a str,
    owner: &'a str,
    origin: &'a str,
    generation: i64,
) -> Human<'a> {
    Human {
        op: Operation::new(db, request, "", 0),
        cold,
        owner,
        origin,
        generation,
    }
}

pub(crate) fn control(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<PasskeyResponse, Failure> {
    if req.body.len() > 16 * 1024 {
        return Err(Failure::new(413, "conversation request too large"));
    }
    let parts: Vec<_> = req.route.split('/').collect();
    if let [
        "",
        "conversations",
        thread,
        action @ ("deliver" | "agent-events"),
    ] = parts.as_slice()
    {
        if req.method != "POST" {
            return Err(hidden());
        }
        let header = req
            .session_authorization
            .as_deref()
            .ok_or_else(Failure::forbidden)?;
        let verified = proof(req, header, &req.route, &req.body)?;
        let request = domain_request(req, verified);
        let op = Operation::new(db, &request, "", 0);
        let body = worker_control(&op, cold, &req.origin, thread, action)?;
        return Ok(PasskeyResponse { body, cookie: None });
    }
    let (request, owner, generation) = conversation_signer(db, req, cold)?;
    let human = Human {
        op: Operation::new(db, &request, "", 0),
        cold,
        owner: &owner,
        origin: &req.origin,
        generation,
    };
    let op = &human.op;
    let body = match parts.as_slice() {
        ["", "conversations", "open"] => open(&human)?,
        ["", "conversations", id, "info"] => {
            let _: Empty = op.parse()?;
            let row = thread(&human, id, false)?;
            retained(&row, op.req.now)?;
            summary(&row)
        }
        ["", "conversations", id, "messages"] => {
            let input: Message = op.parse()?;
            if !bounded(&input.text, 8192) {
                return Err(Failure::bad_request("invalid conversation message"));
            }
            let row = thread(&human, id, false)?;
            append(
                op,
                &row,
                &input.id,
                "human_message",
                human.owner,
                &json!({"text":input.text}),
            )?
        }
        ["", "conversations", id, "events"] => page(op, &thread(&human, id, false)?)?,
        ["", "conversations", id, "prune"] => prune(&human, &thread_for_removal(&human, id)?)?,
        ["", "conversations", id, "delete"] => {
            let _: Empty = op.parse()?;
            let row = thread_for_removal(&human, id)?;
            if row["purged"] != 1 {
                op.consume_event()?;
                erase_content(op, &row["key"])?;
            }
            json!({"deleted":true})
        }
        ["", "conversations", id, "cancel"] => {
            let _: Empty = op.parse()?;
            let row = thread_for_removal(&human, id)?;
            if row["cancelled"] != 1 {
                op.consume_event()?;
                op.query(
                    "UPDATE deployment_conversations SET cancelled=1 WHERE key=?1",
                    &[row["key"].clone()],
                )?;
            }
            json!({"cancelled":true})
        }
        ["", "conversations", id, "actions"] => action(&human, &thread(&human, id, false)?)?,
        ["", "conversations", id, "actions", action_id, "approve"] => {
            approve(op, &thread(&human, id, true)?, action_id)?
        }
        _ => return Err(hidden()),
    };
    Ok(PasskeyResponse { body, cookie: None })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Delivery {
    pub(super) binding: HumanRunRef,
    pub(super) request: String,
    pub(super) message: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentEvent {
    delivery: Delivery,
    id: String,
    text: String,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn require_run_message(
    db: &dyn Db,
    cold: &str,
    origin: &str,
    generation: i64,
    human: &str,
    agent: &str,
    project: &str,
    scopes: &[String],
    thread: &str,
    message: &str,
    req: &crate::Request,
) -> Result<(), Failure> {
    let key = thread_key(origin, human, generation, thread);
    let row = super::query(
        db,
        "SELECT project FROM deployment_conversations WHERE key=?1",
        &[json!(key)],
    )?
    .pop()
    .ok_or_else(hidden)?;
    let project = if row["project"].is_null() {
        super::authorize_human_home(db, cold, project, human, req.now)?;
        let mut request = req.clone();
        request.principal = human.into();
        super::require_agent_conversation(db, &request, cold, agent, None)?;
        None
    } else {
        Some(project)
    };
    require_queued_message(
        db, thread, message, origin, human, agent, project, scopes, generation, req.now,
    )
}

pub(super) fn running_delivery(
    op: &Operation<'_>,
    cold: &str,
    origin: &str,
    thread: &str,
    delivery: &Delivery,
) -> Result<(VerifiedHumanRun, Value), Failure> {
    let binding = &delivery.binding;
    let run = require_human_run(op.db, cold, op.req, origin, binding, HumanRunState::Running)?;
    if run.request != delivery.request
        || op
            .query(
                "SELECT 1 FROM deployment_human_agent_run_requests q
         JOIN deployment_human_run_conversation_messages m USING (run,request)
         WHERE q.run=?1 AND q.request=?2 AND q.epoch=?3 AND q.dispatched_event IS NOT NULL
           AND q.result_event IS NULL AND m.conversation=?4 AND m.message=?5",
                &[
                    json!(binding.run),
                    json!(run.request),
                    json!(binding.epoch),
                    json!(thread),
                    json!(delivery.message),
                ],
            )?
            .is_empty()
    {
        return Err(hidden());
    }
    require_run_message(
        op.db,
        cold,
        origin,
        run.generation,
        &run.human,
        &run.agent,
        &binding.project,
        &run.scopes,
        thread,
        &delivery.message,
        op.req,
    )?;
    let row = op
        .query(
            "SELECT * FROM deployment_conversations WHERE key=?1",
            &[json!(thread_key(
                origin,
                &run.human,
                run.generation,
                thread
            ))],
        )?
        .pop()
        .ok_or_else(hidden)?;
    Ok((run, row))
}

fn worker_control(
    op: &Operation<'_>,
    cold: &str,
    origin: &str,
    thread: &str,
    action: &str,
) -> Result<Value, Failure> {
    if action == "deliver" {
        let delivery: Delivery = op.parse()?;
        let (_, row) = running_delivery(op, cold, origin, thread, &delivery)?;
        let prompt = op
            .query(
                "SELECT e.body FROM deployment_conversation_receipts r
             JOIN deployment_conversation_events e ON e.thread=r.thread AND e.seq=r.seq
             WHERE r.thread=?1 AND r.id=?2",
                &[row["key"].clone(), json!(delivery.message)],
            )?
            .pop()
            .ok_or_else(hidden)?;
        let body: Value = serde_json::from_str(required_string(&prompt, "body")?)
            .map_err(|_| Failure::internal())?;
        return Ok(
            json!({"conversation":thread,"message":delivery.message,"text":body["text"],"attachment_model_version":1}),
        );
    }

    let event: AgentEvent = op.parse()?;
    let (run, row) = running_delivery(op, cold, origin, thread, &event.delivery)?;
    if !bounded(&event.text, 8192) {
        return Err(Failure::bad_request("invalid agent reply"));
    }
    append(
        op,
        &row,
        &event.id,
        "agent_message",
        &run.worker,
        &json!({
            "text":event.text,"run":run.binding.run,"epoch":run.binding.epoch,"message":event.delivery.message
        }),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Execution {
    delivery: Delivery,
    digest: String,
}

pub(super) fn action_route(route: &str) -> Option<(&str, &str)> {
    let mut parts = route.split('/');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (Some("conversations"), Some(thread), Some("actions"), Some(id), None)
            if validate_id(thread).is_ok() && validate_id(id).is_ok() =>
        {
            Some((thread, id))
        }
        _ => None,
    }
}

pub(super) fn authorize_action(
    op: &Operation<'_>,
    cold: &str,
    origin: &str,
    project: &str,
    session: &str,
    thread: &str,
    id: &str,
) -> Result<(ProjectAction, bool), Failure> {
    let input: Execution = op.parse()?;
    if input.delivery.binding.project != project || input.delivery.binding.session != session {
        return Err(hidden());
    }
    let (run, row) = running_delivery(op, cold, origin, thread, &input.delivery)?;
    let scope = row["scope"].as_str().ok_or_else(hidden)?;
    let action = op
        .query(
            "SELECT * FROM deployment_conversation_actions
         WHERE thread=?1 AND id=?2 AND digest=?3 AND state='ready' AND expires_at>?4",
            &[
                row["key"].clone(),
                json!(id),
                json!(input.digest),
                json!(op.req.now),
            ],
        )?
        .pop()
        .ok_or_else(hidden)?;
    let intent: Action = serde_json::from_str(required_string(&action, "intent")?)
        .map_err(|_| Failure::internal())?;
    let write = intent.mutation();
    if write {
        if !run.writable {
            return Err(Failure::forbidden());
        }
        let approver = action["approved_by"]
            .as_str()
            .ok_or_else(Failure::forbidden)?;
        super::iam_sessions::require_device(
            op.db,
            run.generation,
            &run.human,
            approver,
            op.req.now,
        )?;
        let mut approval_request = op.req.clone();
        approval_request.principal = approver.into();
        let approval = Operation::new(op.db, &approval_request, "", 0);
        conversation_scope(
            &approval,
            cold,
            &run.human,
            run.generation,
            &run.agent,
            Some((project, scope)),
            true,
        )?;
    }
    Ok((
        ProjectAction {
            thread: required_string(&row, "key")?.into(),
            public_thread: thread.into(),
            id: id.into(),
            digest: input.digest,
            scope: scope.into(),
            run: run.binding.run,
            epoch: run.binding.epoch,
            authorized_until: run
                .idle_until
                .min(run.expires_at)
                .min(number(&action, "expires_at")?),
            intent,
        },
        write,
    ))
}

/// Check a queued message after the host has independently authenticated the
/// worker run. The guard never reads or returns prompt text.
#[allow(clippy::too_many_arguments)]
pub fn require_queued_message(
    db: &dyn Db,
    conversation: &str,
    message: &str,
    origin: &str,
    human: &str,
    agent: &str,
    project: Option<&str>,
    scopes: &[String],
    generation: i64,
    now: i64,
) -> Result<(), Failure> {
    validate_id(conversation)?;
    validate_id(message)?;
    let matches = db
        .query(
            "SELECT 1 FROM deployment_conversations t
         JOIN deployment_conversation_receipts r ON r.thread=t.key
         WHERE t.key=?1 AND r.id=?2 AND t.origin=?3 AND t.human=?4 AND t.agent=?5
           AND t.project IS ?6 AND t.generation=?7 AND t.expires_at>?8 AND t.cancelled=0
           AND r.actor=t.human AND r.kind='human_message' AND r.seq>t.pruned_through
           AND (t.scope IS NULL OR EXISTS (
             SELECT 1 FROM json_each(?9) branches
             WHERE substr(t.scope,1,length(branches.value))=branches.value
           ))",
            &[
                json!(thread_key(origin, human, generation, conversation)),
                json!(message),
                json!(origin),
                json!(human),
                json!(agent),
                json!(project),
                json!(generation),
                json!(now),
                json!(json!(scopes).to_string()),
            ],
        )
        .map_err(|_| Failure::internal())?;
    if matches.is_empty() {
        Err(hidden())
    } else {
        Ok(())
    }
}

/// Trusted deployment-to-project envelope. The client's body cannot choose the
/// intent, target scope, or approval used for execution.
#[derive(Deserialize, Serialize)]
pub(super) struct ProjectAction {
    pub(super) thread: String,
    public_thread: String,
    pub(super) id: String,
    pub(super) digest: String,
    pub(super) scope: String,
    pub(super) run: String,
    pub(super) epoch: i64,
    pub(super) authorized_until: i64,
    intent: Action,
}

#[derive(Deserialize, Serialize)]
struct RequiredPath {
    path: String,
    action: u8,
}

fn require_path(
    op: &Operation<'_>,
    access: &super::iam_sessions::AgentSessionAccess,
    permit: &ProjectAction,
    path: &str,
    actions: u8,
) -> Result<(), Failure> {
    if !path.starts_with(&permit.scope) {
        return Err(hidden());
    }
    super::iam_sessions::check_project_scope(op, access, path, actions).map_err(hide_action_denial)
}

fn hide_action_denial(failure: Failure) -> Failure {
    if matches!(failure.status, 403 | 404) {
        hidden()
    } else {
        failure
    }
}

fn require_action_node(op: &Operation<'_>, id: &str) -> Result<crate::forest::StoredNode, Failure> {
    op.load_node(id).map_err(hide_action_denial)
}

pub(super) fn execute(
    op: &Operation<'_>,
    access: &super::iam_sessions::AgentSessionAccess,
    permit: &ProjectAction,
) -> Result<crate::Reply, Failure> {
    use crate::authority::{READ, SUGGEST, WRITE};

    if op.req.now >= permit.authorized_until {
        return Err(Failure::forbidden());
    }
    let keys = [json!(permit.thread), json!(permit.id)];
    if let Some(row) = op
        .query(
            "SELECT digest,human,required_paths,response FROM conversation_action_receipts
         WHERE thread=?1 AND action_id=?2",
            &keys,
        )?
        .pop()
    {
        if row["digest"] != permit.digest || row["human"] != access.human {
            return Err(conflict("conversation action receipt conflicts"));
        }
        let paths: Vec<RequiredPath> =
            serde_json::from_str(required_string(&row, "required_paths")?)
                .map_err(|_| Failure::internal())?;
        for path in paths {
            require_path(op, access, permit, &path.path, path.action)?;
        }
        match &permit.intent {
            Action::ReadTicket { id } | Action::ReadOntology { id } => {
                require_path(op, access, permit, &require_action_node(op, id)?.path, READ)?;
            }
            Action::EditTicketTitle { id, .. } => {
                require_path(
                    op,
                    access,
                    permit,
                    &require_action_node(op, id)?.path,
                    READ | WRITE,
                )?;
            }
            Action::ProposeOntologyPatch { .. } => {}
        }
        let body = serde_json::from_str(required_string(&row, "response")?)
            .map_err(|_| Failure::internal())?;
        return Ok(crate::Reply { status: 200, body });
    }
    let mut required_paths = Vec::new();
    let mut authorize = |path: &str, action: u8| {
        require_path(op, access, permit, path, action)?;
        required_paths.push(RequiredPath {
            path: path.into(),
            action,
        });
        Ok::<(), Failure>(())
    };
    let result = match &permit.intent {
        Action::ReadTicket { id } | Action::ReadOntology { id } => {
            let node = require_action_node(op, id)?;
            let tree = if matches!(permit.intent, Action::ReadTicket { .. }) {
                "task"
            } else {
                "spec"
            };
            if crate::forest::tree(&node.path) != tree {
                return Err(hidden());
            }
            authorize(&node.path, READ)?;
            json!({"id":node.id,"path":node.path,"version":node.version,"title":node.title,"tree":tree})
        }
        Action::EditTicketTitle {
            id,
            expected_version,
            title,
        } => {
            let node = require_action_node(op, id)?;
            if crate::forest::tree(&node.path) != "task" {
                return Err(hidden());
            }
            authorize(&node.path, READ | WRITE)?;
            let mut request = op.req.clone();
            request.body = json!({"expected_version":expected_version,"title":title})
                .to_string()
                .into_bytes();
            let changed =
                Operation::new(op.db, &request, op.project, op.now_micros).update_node(id)?;
            json!({"id":changed["id"],"path":changed["path"],"version":changed["version"],"title":changed["title"]})
        }
        Action::ProposeOntologyPatch {
            destination,
            source,
            expected_version,
            add,
            retract,
        } => {
            let mut edit = crate::imports::RdfEdit {
                destination: destination.clone(),
                source: source.clone(),
                expected_version: *expected_version,
                content: String::new(),
            };
            authorize(destination, READ | SUGGEST)?;
            edit.content = op
                .patch_content(&edit, add, retract)
                .map_err(hide_action_denial)?;
            let prepared = op.prepare_rdf_edit(&edit).map_err(hide_action_denial)?;
            for path in &prepared.read_paths {
                authorize(path, READ)?;
            }
            for path in &prepared.review_paths {
                authorize(path, SUGGEST)?;
            }
            let mut request = op.req.clone();
            request.body = serde_json::to_vec(&permit.intent).map_err(|_| Failure::internal())?;
            // Keep the existing ontology proposal and approval workflow. A
            // conversation approval permits submission, never application.
            let mut body: Value =
                serde_json::from_slice(&request.body).map_err(|_| Failure::internal())?;
            body["kind"] = json!("ontology_patch");
            request.body = body.to_string().into_bytes();
            let proposal = Operation::new(op.db, &request, op.project, op.now_micros)
                .propose()
                .map_err(hide_action_denial)?;
            json!({"proposal":proposal["id"],"destination":destination,"source":source,"expected_version":expected_version})
        }
    };
    let body = json!({"thread":permit.public_thread,"id":permit.id,"digest":permit.digest,
        "project":op.project,"result":result});
    op.query(
        "INSERT INTO conversation_action_receipts
            (thread,action_id,digest,human,worker,run,epoch,required_paths,response,completed_at)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",
        &[
            keys[0].clone(),
            keys[1].clone(),
            json!(permit.digest),
            json!(access.human),
            json!(access.worker),
            json!(permit.run),
            json!(permit.epoch),
            json!(serde_json::to_string(&required_paths).map_err(|_| Failure::internal())?),
            json!(body.to_string()),
            json!(op.req.now),
        ],
    )?;
    Ok(crate::Reply { status: 200, body })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEPLOYMENT_MIGRATION, Request, authority::rdf_validation_tests::Sqlite};
    use rusqlite::Connection;

    #[test]
    fn retention_purges_children_and_queue_uses_exact_live_branch() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
        let origin = "http://localhost:8787";
        let owner = "owner";
        let key = thread_key(origin, owner, 1, "thread");
        db.0.execute(
            "INSERT INTO deployment_conversations
             (key,id,origin,generation,human,agent,project,scope,expires_at,retention_seconds,last_sequence)
             VALUES (?1,'thread',?2,1,?3,'agent','project','/task/allowed/',10,60,1)",
            [&key,origin,owner],
        ).unwrap();
        db.0.execute("INSERT INTO deployment_conversation_events VALUES (?1,1,'human_message','owner','{}',1)",[&key]).unwrap();
        db.0.execute("INSERT INTO deployment_conversation_receipts VALUES (?1,'input','owner','human_message','digest',1)",[&key]).unwrap();
        db.0.execute("INSERT INTO deployment_conversation_actions VALUES (?1,'action','digest','{}','owner',NULL,9,'ready')",[&key]).unwrap();
        let check = |scope: &str, now| {
            require_queued_message(
                &db,
                "thread",
                "input",
                origin,
                owner,
                "agent",
                Some("project"),
                &[scope.to_owned()],
                1,
                now,
            )
        };
        assert_eq!(check("/task/allowed-sibling/", 8).unwrap_err().status, 404);
        check("/task/", 8).unwrap();
        assert_eq!(check("/task/", 10).unwrap_err().status, 404);
        let request = Request {
            principal: owner.into(),
            event_id: "fixture".into(),
            method: "POST".into(),
            route: "/conversation".into(),
            body: Vec::new(),
            now: 10,
            valid_until: 20,
            operator: owner.into(),
        };
        let op = Operation::new(&db, &request, "", 0);
        purge_expired(&op).unwrap();
        for table in [
            "deployment_conversation_events",
            "deployment_conversation_actions",
            "deployment_conversation_receipts",
        ] {
            assert!(
                op.query(&format!("SELECT 1 FROM {table}"), &[])
                    .unwrap()
                    .is_empty()
            );
        }
        let tombstone = op
            .query(
                "SELECT pruned_through,purged FROM deployment_conversations WHERE key=?1",
                &[json!(key)],
            )
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(tombstone, json!({"pruned_through":1,"purged":1}));
    }
}
