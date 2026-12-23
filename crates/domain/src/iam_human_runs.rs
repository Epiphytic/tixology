use super::*;
use iam_sessions::{AgentSessionAccess, live_session_access};

const IDLE_SECONDS: i64 = 90;

pub fn is_human_run_route(route: &str) -> bool {
    route == "/agent-runs" || route.starts_with("/agent-runs/")
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct HumanRunRef {
    pub run: String,
    pub epoch: i64,
    pub session: String,
    pub project: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HumanRunState {
    Queued,
    Running,
    Held,
    Finished,
    Cancelled,
}

#[derive(Deserialize, Serialize)]
pub struct VerifiedHumanRun {
    #[serde(flatten)]
    pub binding: HumanRunRef,
    pub state: HumanRunState,
    pub human: String,
    pub worker: String,
    pub agent: String,
    pub generation: i64,
    pub scopes: Vec<String>,
    pub expires_at: i64,
    pub idle_until: i64,
    pub writable: bool,
    pub outcome: Option<String>,
    pub request: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reserve {
    session: String,
    project: String,
    listener: String,
    request: String,
    #[serde(default)]
    write: bool,
    conversation: Option<String>,
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Control {
    binding: HumanRunRef,
    listener: String,
    request: String,
    outcome: Option<String>,
}

fn stale() -> Failure {
    Failure::new(409, "run lease or state changed")
}

fn row(db: &dyn Db, id: &str) -> Result<Value, Failure> {
    query(
        db,
        "SELECT r.*, q.outcome, m.conversation, m.message FROM deployment_human_agent_runs r
         LEFT JOIN deployment_human_agent_run_requests q ON q.run=r.run AND q.request=r.current_request
         LEFT JOIN deployment_human_run_conversation_messages m ON m.run=q.run AND m.request=q.request
         WHERE r.run=?1",
        &[json!(id)],
    )?
    .pop()
    .ok_or_else(Failure::forbidden)
}

fn verified(record: &Value) -> Result<VerifiedHumanRun, Failure> {
    let mut record = record.clone();
    let scopes = record["scopes"].as_str().ok_or_else(Failure::internal)?;
    record["scopes"] = serde_json::from_str(scopes).map_err(|_| Failure::internal())?;
    record["request"] = record["current_request"].clone();
    record["writable"] = json!(record["writable"].as_i64() == Some(1));
    decode(record)
}

fn live_record(
    db: &dyn Db,
    cold: &str,
    req: &Request,
    origin: &str,
    binding: &HumanRunRef,
) -> Result<(Value, AgentSessionAccess), Failure> {
    let record = row(db, &binding.run)?;
    if record["worker"] != req.principal
        || record["session"] != binding.session
        || record["project"] != binding.project
    {
        return Err(Failure::forbidden());
    }
    let access = live_session_access(
        db,
        cold,
        origin,
        &binding.project,
        req,
        &binding.session,
        Some(record["writable"].as_i64() == Some(1)),
    )?;
    if record["scopes"] != serde_json::to_string(&access.scopes).map_err(|_| Failure::internal())?
        || record["generation"] != access.generation
        || record["human"] != access.human
        || record["agent"] != access.agent
    {
        return Err(Failure::forbidden());
    }
    Ok((record, access))
}

/// Recheck the live session and exact run epoch before an integration effect.
/// Invoke inside the same serialized deployment transaction as the effect.
pub fn require_human_run(
    db: &dyn Db,
    cold: &str,
    req: &Request,
    origin: &str,
    binding: &HumanRunRef,
    expected: HumanRunState,
) -> Result<VerifiedHumanRun, Failure> {
    let (record, _) = live_record(db, cold, req, origin, binding)?;
    let result = verified(&record)?;
    if result.binding.epoch != binding.epoch
        || result.state != expected
        || number(&record, "idle_until")? <= req.now
    {
        return Err(stale());
    }
    Ok(result)
}

fn reserve(
    db: &dyn Db,
    cold: &str,
    request: &Request,
    origin: &str,
    op: &Operation<'_>,
) -> Result<Value, Failure> {
    let input: Reserve = op.parse()?;
    for value in [
        &input.session,
        &input.project,
        &input.listener,
        &input.request,
    ] {
        validate_id(value)?;
    }
    let access = live_session_access(
        db,
        cold,
        origin,
        &input.project,
        request,
        &input.session,
        Some(input.write),
    )?;
    match (&input.conversation, &input.message) {
        (Some(thread), Some(message)) => super::iam_conversations::require_run_message(
            db,
            cold,
            origin,
            access.generation,
            &access.human,
            &access.agent,
            &input.project,
            &access.scopes,
            thread,
            message,
            request,
        )?,
        (None, None) => {}
        _ => {
            return Err(Failure::bad_request(
                "conversation and message are required together",
            ));
        }
    }
    let scope = [
        json!(access.generation),
        json!(access.human),
        json!(access.agent),
        json!(input.project),
    ];
    op.consume_event()?;
    // Expired epochs stay in history and can never be resumed.
    query(
        db,
        "UPDATE deployment_human_agent_runs SET state='cancelled', epoch=epoch+1
        WHERE generation=?1 AND human=?2 AND agent=?3 AND project=?4 AND idle_until<=?5
          AND state='queued'",
        &[
            scope[0].clone(),
            scope[1].clone(),
            scope[2].clone(),
            scope[3].clone(),
            json!(request.now),
        ],
    )?;
    if let Some(expired) = query(
        db,
        "SELECT run,current_request FROM deployment_human_agent_runs
         WHERE generation=?1 AND human=?2 AND agent=?3 AND project=?4
           AND state='running' AND idle_until<=?5",
        &[
            scope[0].clone(),
            scope[1].clone(),
            scope[2].clone(),
            scope[3].clone(),
            json!(request.now),
        ],
    )?
    .pop()
    {
        mark_uncertain(
            db,
            &expired["run"],
            &expired["current_request"],
            &request.event_id,
        )?;
        query(
            db,
            "UPDATE deployment_human_agent_runs SET state='held',epoch=epoch+1 WHERE run=?1",
            &[expired["run"].clone()],
        )?;
    }
    let active = query(
        db,
        "SELECT * FROM deployment_human_agent_runs WHERE generation=?1 AND human=?2
          AND agent=?3 AND project=?4 AND state IN ('queued','running','held')",
        &scope,
    )?
    .pop();
    if let Some(record) = active {
        if record["session"] != input.session
            || record["worker"] != access.worker
            || record["listener"] != input.listener
            || record["writable"] != i64::from(input.write)
            || record["scopes"]
                != serde_json::to_string(&access.scopes).map_err(|_| Failure::internal())?
        {
            return Err(stale());
        }
        if record["current_request"] == input.request {
            let record = row(db, record["run"].as_str().ok_or_else(Failure::internal)?)?;
            require_same_message(&record, &input)?;
            return Ok(json!(verified(&record)?));
        }
        return Err(stale());
    }
    // A delayed retry receives its terminal receipt without creating another run.
    if let Some(record) = query(
        db,
        "SELECT r.* FROM deployment_human_agent_runs r
        JOIN deployment_human_agent_run_requests q ON q.run=r.run
        WHERE r.generation=?1 AND r.human=?2 AND r.agent=?3 AND r.project=?4 AND q.request=?5",
        &[
            scope[0].clone(),
            scope[1].clone(),
            scope[2].clone(),
            scope[3].clone(),
            json!(input.request),
        ],
    )?
    .pop()
    {
        if record["session"] != input.session
            || record["worker"] != access.worker
            || record["listener"] != input.listener
            || record["writable"] != i64::from(input.write)
            || record["scopes"]
                != serde_json::to_string(&access.scopes).map_err(|_| Failure::internal())?
        {
            return Err(stale());
        }
        let record = row(db, record["run"].as_str().ok_or_else(Failure::internal)?)?;
        require_same_message(&record, &input)?;
        return Ok(json!(verified(&record)?));
    }
    if let (Some(thread), Some(message)) = (&input.conversation, &input.message) {
        let delivered = query(
            db,
            "SELECT 1 FROM deployment_human_run_conversation_messages m
             JOIN deployment_human_agent_run_requests q USING (run,request)
             JOIN deployment_human_agent_runs r USING (run)
             JOIN deployment_agent_sessions s ON s.id=r.session
             WHERE m.conversation=?1 AND m.message=?2 AND r.generation=?3 AND r.human=?4
               AND r.agent=?5 AND r.project=?6 AND s.origin=?7
               AND q.outcome IN ('succeeded','uncertain') LIMIT 1",
            &[
                json!(thread),
                json!(message),
                scope[0].clone(),
                scope[1].clone(),
                scope[2].clone(),
                scope[3].clone(),
                json!(origin),
            ],
        )?;
        if !delivered.is_empty() {
            return Err(stale());
        }
    }
    let record = query(
        db,
        "INSERT INTO deployment_human_agent_runs VALUES
          (lower(hex(randomblob(16))),?1,?2,?3,?4,?5,?6,?7,?8,?9,1,'queued',?10,?11,?12)
         RETURNING *",
        &[
            json!(access.generation),
            json!(access.human),
            json!(access.agent),
            json!(access.worker),
            json!(input.session),
            json!(input.project),
            json!(input.listener),
            json!(serde_json::to_string(&access.scopes).map_err(|_| Failure::internal())?),
            json!(i64::from(input.write)),
            json!(input.request),
            json!(access.expires_at),
            json!(access.expires_at.min(request.now + IDLE_SECONDS)),
        ],
    )?
    .pop()
    .ok_or_else(Failure::internal)?;
    insert_request(db, &record["run"], &input, &request.event_id)?;
    Ok(json!(verified(&record)?))
}

fn require_same_message(record: &Value, input: &Reserve) -> Result<(), Failure> {
    if record["conversation"] != json!(input.conversation)
        || record["message"] != json!(input.message)
    {
        return Err(stale());
    }
    Ok(())
}

fn insert_request(db: &dyn Db, run: &Value, input: &Reserve, event: &str) -> Result<(), Failure> {
    query(
        db,
        "INSERT INTO deployment_human_agent_run_requests
           (run,request,epoch,enqueued_event) VALUES (?1,?2,1,?3)",
        &[run.clone(), json!(input.request), json!(event)],
    )?;
    if let (Some(thread), Some(message)) = (&input.conversation, &input.message) {
        query(
            db,
            "INSERT INTO deployment_human_run_conversation_messages VALUES (?1,?2,?3,?4)",
            &[
                run.clone(),
                json!(input.request),
                json!(thread),
                json!(message),
            ],
        )?;
    }
    Ok(())
}

fn mark_uncertain(db: &dyn Db, run: &Value, request: &Value, event: &str) -> Result<(), Failure> {
    query(
        db,
        "UPDATE deployment_human_agent_run_requests SET outcome='uncertain',result_event=?3
        WHERE run=?1 AND request=?2 AND dispatched_event IS NOT NULL AND result_event IS NULL",
        &[run.clone(), request.clone(), json!(event)],
    )?;
    Ok(())
}

fn reply(db: &dyn Db, run: &str) -> Result<Reply, Failure> {
    Ok(Reply {
        status: 200,
        body: json!(verified(&row(db, run)?)?),
    })
}

pub fn dispatch_human_run(
    db: &dyn Db,
    cold: &str,
    req: &Request,
    origin: &str,
) -> Result<Reply, Failure> {
    if req.method != "POST" || req.body.len() > 4096 {
        return Err(crate::forest::not_found());
    }
    let op = Operation::new(db, req, "", 0);
    if req.route == "/agent-runs/reserve" {
        return match reserve(db, cold, req, origin, &op) {
            Ok(body) => Ok(Reply { status: 200, body }),
            Err(failure) if failure.status == 409 => Ok(Reply {
                status: 409,
                body: failure.body,
            }),
            Err(failure) => Err(failure),
        };
    }
    let input: Control = op.parse()?;
    let record = row(db, &input.binding.run)?;
    let current = verified(&record)?;
    if record["worker"] != req.principal
        || record["session"] != input.binding.session
        || record["project"] != input.binding.project
        || record["listener"] != input.listener
        || input.request != current.request
    {
        return Err(Failure::forbidden());
    }
    let exact_epoch = current.binding.epoch == input.binding.epoch;
    let key = json!(input.binding.run);
    if req.route == "/agent-runs/retire"
        && matches!(
            current.state,
            HumanRunState::Finished | HumanRunState::Cancelled
        )
        && input.binding.epoch >= 1
        && input.binding.epoch <= current.binding.epoch
    {
        return reply(db, &input.binding.run);
    }
    if req.route == "/agent-runs/retire"
        && matches!(
            current.state,
            HumanRunState::Queued | HumanRunState::Running | HumanRunState::Held
        )
        && (exact_epoch
            || (current.state == HumanRunState::Held
                && current.binding.epoch == input.binding.epoch.saturating_add(1)))
    {
        // The worker controller has finished cleaning its sandbox. This path
        // grants no project effects and remains usable after login revocation.
        op.consume_event()?;
        mark_uncertain(db, &key, &json!(input.request), &req.event_id)?;
        query(
            db,
            "UPDATE deployment_human_agent_runs SET state='cancelled',epoch=epoch+1 WHERE run=?1",
            &[key],
        )?;
        return reply(db, &input.binding.run);
    }
    let checked = live_record(db, cold, req, origin, &input.binding);
    if req.route == "/agent-runs/status" {
        checked?;
        if exact_epoch
            || (matches!(
                current.state,
                HumanRunState::Held | HumanRunState::Finished | HumanRunState::Cancelled
            ) && input.binding.epoch >= 1
                && input.binding.epoch < current.binding.epoch)
        {
            return reply(db, &input.binding.run);
        }
        return Err(stale());
    }
    if !exact_epoch {
        return Err(stale());
    }
    let expired = current.idle_until <= req.now;
    let access = match checked {
        Ok((_, access)) if !expired => access,
        failure
            if current.state == HumanRunState::Running
                && (expired
                    || failure
                        .as_ref()
                        .err()
                        .is_some_and(|error| matches!(error.status, 403 | 404))) =>
        {
            op.consume_event()?;
            mark_uncertain(db, &key, &json!(input.request), &req.event_id)?;
            query(
                db,
                "UPDATE deployment_human_agent_runs SET state='held',epoch=epoch+1 WHERE run=?1",
                &[key],
            )?;
            return Ok(Reply {
                status: 403,
                body: Failure::forbidden().body,
            });
        }
        Ok(_) => return Err(stale()),
        Err(failure) => return Err(failure),
    };
    if matches!(
        req.route.as_str(),
        "/agent-runs/dispatch" | "/agent-runs/guard"
    ) {
        if let (Some(thread), Some(message)) =
            (record["conversation"].as_str(), record["message"].as_str())
        {
            super::iam_conversations::require_run_message(
                db,
                cold,
                origin,
                access.generation,
                &access.human,
                &access.agent,
                &current.binding.project,
                &access.scopes,
                thread,
                message,
                req,
            )?;
        }
    }
    let exact = true;
    if req.route == "/agent-runs/guard" && current.state == HumanRunState::Running {
        op.consume_event()?;
        query(
            db,
            "UPDATE deployment_human_agent_runs SET idle_until=?2 WHERE run=?1",
            &[key, json!(access.expires_at.min(req.now + IDLE_SECONDS))],
        )?;
        return reply(db, &input.binding.run);
    }
    op.consume_event()?;
    let (state, epoch, request) = match (req.route.as_str(), current.state, exact) {
        ("/agent-runs/dispatch", HumanRunState::Queued, true) => {
            query(
                db,
                "UPDATE deployment_human_agent_run_requests SET dispatched_event=?3
                WHERE run=?1 AND request=?2 AND dispatched_event IS NULL",
                &[key.clone(), json!(input.request), json!(req.event_id)],
            )?;
            ("running", current.binding.epoch, current.request)
        }
        ("/agent-runs/result", HumanRunState::Running, true) => {
            let (state, outcome) = match input.outcome.as_deref() {
                Some("succeeded") => ("finished", "succeeded"),
                Some("failed") => ("finished", "failed"),
                Some("uncertain") => ("held", "uncertain"),
                _ => return Err(Failure::bad_request("invalid run outcome")),
            };
            query(
                db,
                "UPDATE deployment_human_agent_run_requests SET outcome=?3,result_event=?4
                WHERE run=?1 AND request=?2 AND result_event IS NULL",
                &[
                    key.clone(),
                    json!(input.request),
                    json!(outcome),
                    json!(req.event_id),
                ],
            )?;
            (state, current.binding.epoch, current.request)
        }
        (
            "/agent-runs/recover" | "/agent-runs/cancel" | "/agent-runs/drain",
            HumanRunState::Running,
            true,
        ) => {
            mark_uncertain(db, &key, &json!(input.request), &req.event_id)?;
            ("held", current.binding.epoch + 1, current.request)
        }
        ("/agent-runs/cancel" | "/agent-runs/drain", HumanRunState::Queued, true) => {
            ("cancelled", current.binding.epoch + 1, current.request)
        }
        _ => return Err(stale()),
    };
    query(
        db,
        "UPDATE deployment_human_agent_runs SET state=?2,epoch=?3,current_request=?4,idle_until=?5 WHERE run=?1",
        &[
            key,
            json!(state),
            json!(epoch),
            json!(request),
            json!(access.expires_at.min(req.now + IDLE_SECONDS)),
        ],
    )?;
    Ok(Reply {
        status: 200,
        body: json!(verified(&row(db, &input.binding.run)?)?),
    })
}
