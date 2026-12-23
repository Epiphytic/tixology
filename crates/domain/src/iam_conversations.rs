use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::iam_sessions::{conversation_scope, conversation_signer};
use crate::{Db, Failure, Operation, PasskeyRequest, PasskeyResponse, validate_id};

const MAX_THREADS: i64 = 64;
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
                if *expected_version < 1 || !bounded(title, 512) {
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

struct Human<'a> {
    op: Operation<'a>,
    cold: &'a str,
    owner: &'a str,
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
    if let Some(row) = op
        .query(
            "SELECT * FROM deployment_conversations WHERE id=?1",
            &[json!(input.id)],
        )?
        .pop()
    {
        if row["human"] != human.owner
            || row["origin"] != human.origin
            || row["generation"] != human.generation
        {
            return Err(hidden());
        }
        if row["agent"] != input.agent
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
        "INSERT INTO deployment_conversations (id,origin,generation,human,agent,project,scope,expires_at)
         SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE (
            SELECT count(*) FROM deployment_conversations WHERE origin=?2 AND generation=?3 AND human=?4
         )<?9 RETURNING *",
        &[json!(input.id),json!(human.origin),json!(human.generation),json!(human.owner),json!(input.agent),
          json!(input.project),json!(input.scope),json!(op.req.now+input.retention_seconds),json!(MAX_THREADS)],
    )?.pop().ok_or_else(|| conflict("conversation inventory is full"))?;
    Ok(summary(&row))
}

fn thread(human: &Human<'_>, id: &str, write: bool) -> Result<Value, Failure> {
    validate_id(id)?;
    let row = human.op.query(
        "SELECT * FROM deployment_conversations WHERE id=?1 AND origin=?2 AND generation=?3 AND human=?4",
        &[json!(id),json!(human.origin),json!(human.generation),json!(human.owner)],
    )?.pop().ok_or_else(hidden)?;
    conversation_scope(
        &human.op,
        human.cold,
        human.owner,
        human.generation,
        required_string(&row, "agent")?,
        context(&row),
        write,
    )?;
    Ok(row)
}

fn retained(row: &Value, now: i64) -> Result<(), Failure> {
    if number(row, "expires_at")? <= now {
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
        &[row["id"].clone(),json!(id)],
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
                   WHERE id=?1 AND last_sequence<?2 RETURNING last_sequence",
            &[row["id"].clone(), json!(MAX_EVENTS)],
        )?
        .pop()
        .ok_or_else(|| conflict("conversation event limit reached"))?,
        "last_sequence",
    )?;
    op.query(
        "INSERT INTO deployment_conversation_events VALUES(?1,?2,?3,?4,?5,?6)",
        &[
            row["id"].clone(),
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
            row["id"].clone(),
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
        &[row["id"].clone(), json!(input.after), json!(limit + 1)],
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

fn prune(op: &Operation<'_>, row: &Value) -> Result<Value, Failure> {
    let input: Prune = op.parse()?;
    if input.through < 0 || input.through > number(row, "last_sequence")? {
        return Err(Failure::bad_request("invalid conversation prune cursor"));
    }
    let through = input.through.max(number(row, "pruned_through")?);
    op.consume_event()?;
    op.query(
        "DELETE FROM deployment_conversation_events WHERE thread=?1 AND seq<=?2",
        &[row["id"].clone(), json!(through)],
    )?;
    if through == number(row, "last_sequence")? && row["cancelled"] == 1 {
        op.query(
            "DELETE FROM deployment_conversation_actions WHERE thread=?1",
            &[row["id"].clone()],
        )?;
    }
    op.query(
        "UPDATE deployment_conversations SET pruned_through=?2 WHERE id=?1",
        &[row["id"].clone(), json!(through)],
    )?;
    Ok(json!({"pruned_through":through}))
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
        row["id"],
        input.id,
        project,
        scope,
        intent
    ]));
    let old = op.query("SELECT id,digest,state,expires_at FROM deployment_conversation_actions WHERE thread=?1 AND id=?2",
        &[row["id"].clone(),json!(input.id)])?.pop();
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
        &[row["id"].clone(),json!(input.id),json!(digest),json!(intent.to_string()),json!(op.req.principal),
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
            &[row["id"].clone(), json!(id)],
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
        &[row["id"].clone(),json!(id),json!(op.req.principal)])?;
    Ok(json!({"id":id,"digest":action["digest"],"state":"ready"}))
}

pub(crate) fn control(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<PasskeyResponse, Failure> {
    if req.body.len() > 16 * 1024 {
        return Err(Failure::new(413, "conversation request too large"));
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
    let parts: Vec<_> = req.route.split('/').collect();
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
        ["", "conversations", id, "prune"] => prune(op, &thread(&human, id, false)?)?,
        ["", "conversations", id, "cancel"] => {
            let _: Empty = op.parse()?;
            let row = thread(&human, id, false)?;
            if row["cancelled"] != 1 {
                op.consume_event()?;
                op.query(
                    "UPDATE deployment_conversations SET cancelled=1 WHERE id=?1",
                    &[json!(id)],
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
    generation: i64,
    now: i64,
) -> Result<(), Failure> {
    validate_id(conversation)?;
    validate_id(message)?;
    let matches = db
        .query(
            "SELECT 1 FROM deployment_conversations t
         JOIN deployment_conversation_receipts r ON r.thread=t.id
         WHERE t.id=?1 AND r.id=?2 AND t.origin=?3 AND t.human=?4 AND t.agent=?5
           AND t.project IS ?6 AND t.generation=?7 AND t.expires_at>?8 AND t.cancelled=0
           AND r.actor=t.human AND r.kind='human_message' AND r.seq>t.pruned_through",
            &[
                json!(conversation),
                json!(message),
                json!(origin),
                json!(human),
                json!(agent),
                json!(project),
                json!(generation),
                json!(now),
            ],
        )
        .map_err(|_| Failure::internal())?;
    if matches.is_empty() {
        Err(hidden())
    } else {
        Ok(())
    }
}
