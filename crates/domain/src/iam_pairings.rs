use super::iam_sessions::{conversation_signer, domain_request, live_login, proof, require_device};
use super::*;
use crate::{PasskeyRequest, PasskeyResponse, passkeys::digest};

const PREFIX: &str = "/listener-pairings/";
const PAIRING_SECONDS: i64 = 600;

fn text<'a>(value: &'a Value, field: &str) -> Result<&'a str, Failure> {
    value[field]
        .as_str()
        .ok_or_else(|| Failure::bad_request("missing pairing field"))
}

fn parsed(value: &Value, field: &str) -> Result<Value, Failure> {
    value[field]
        .as_str()
        .map(serde_json::from_str)
        .transpose()
        .map(|value| value.unwrap_or(Value::Null))
        .map_err(|_| Failure::internal())
}

pub(crate) fn control(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<PasskeyResponse, Failure> {
    let verb = req
        .route
        .strip_prefix(PREFIX)
        .ok_or_else(crate::forest::not_found)?;
    if req.method != "POST" || req.body.len() > 16 * 1024 || revoked(db, cold)? {
        return Err(Failure::forbidden());
    }
    let local = matches!(
        verb,
        "register" | "poll" | "offer" | "proof" | "pickup" | "complete" | "reject"
    );
    let (request, human, generation) = if local {
        let header = req
            .session_authorization
            .as_deref()
            .ok_or_else(Failure::forbidden)?;
        let verified = proof(req, header, &req.route, &req.body)?;
        (
            domain_request(req, verified),
            String::new(),
            configure(db, cold, req.now)?,
        )
    } else {
        conversation_signer(db, req, cold)?
    };
    let operation = Operation::new(db, &request, "", 0);
    let input: Value = operation.parse()?;
    let pairing = text(&input, "pairing")?;
    if !crate::is_nostr_principal(pairing) || (local && request.principal != pairing) {
        return Err(Failure::forbidden());
    }
    let reply = |body| Ok(PasskeyResponse { body, cookie: None });
    if verb == "register" {
        let compare = text(&input, "compare_digest")?;
        if compare.len() != 64 || !compare.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(Failure::bad_request("invalid comparison digest"));
        }
        operation.consume_event()?;
        query(
            db,
            "DELETE FROM deployment_listener_pairings WHERE expires_at<=?1",
            &[json!(req.now)],
        )?;
        if query(
            db,
            "INSERT INTO deployment_listener_pairings(id,origin,compare_digest,expires_at)
            SELECT ?1,?2,?3,?4 WHERE (SELECT count(*) FROM deployment_listener_pairings)<1024
            ON CONFLICT DO NOTHING RETURNING id",
            &[
                json!(pairing),
                json!(req.origin),
                json!(compare),
                json!(req.now + PAIRING_SECONDS),
            ],
        )?
        .is_empty()
        {
            return Err(Failure::new(409, "listener pairing unavailable"));
        }
        return reply(json!({"state":"waiting"}));
    }
    let row = query(
        db,
        "SELECT * FROM deployment_listener_pairings WHERE id=?1 AND origin=?2 AND expires_at>?3",
        &[json!(pairing), json!(req.origin), json!(req.now)],
    )?
    .pop()
    .ok_or_else(crate::forest::not_found)?;
    let login = req.session.as_deref().map(digest);
    if verb == "claim" && row["login"].is_null() && row["stopped"] == 0 {
        let code = text(&input, "code")?;
        if code.len() != 32 || row["compare_digest"] != digest(code) {
            return Err(crate::forest::not_found());
        }
        operation.consume_event()?;
        query(
            db,
            "UPDATE deployment_listener_pairings SET login=?2,human=?3,device=?4,generation=?5,
            compare_digest='' WHERE id=?1 AND login IS NULL",
            &[
                json!(pairing),
                json!(login),
                json!(human),
                json!(request.principal),
                json!(generation),
            ],
        )?;
        return reply(json!({"state":"paired","placement":"local","expires_at":row["expires_at"]}));
    }
    if local {
        if row["login"].is_null() && verb == "poll" {
            return reply(json!({"state":"waiting"}));
        }
        let (account, _) = live_login(db, text(&row, "login")?, &req.origin, req.now)?;
        if row["human"] != account || row["generation"] != generation {
            return Err(Failure::forbidden());
        }
        require_device(db, generation, &account, text(&row, "device")?, req.now)?;
    } else if row["login"] != json!(login)
        || row["human"] != human
        || row["device"] != request.principal
        || row["generation"] != generation
    {
        return Err(crate::forest::not_found());
    }
    if row["stopped"] == 1 {
        return reply(json!({"state":"stopped"}));
    }
    match verb {
        "claim" | "poll" | "status" => (),
        "stop" | "reject" => {
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET stopped=1 WHERE id=?1",
                &[json!(pairing)],
            )?;
            if let Some(session) = row["review"].as_str() {
                query(
                    db,
                    "INSERT INTO deployment_agent_session_cancellations
                  SELECT id,?2,?3,?4 FROM deployment_agent_sessions WHERE id=?1
                  ON CONFLICT DO NOTHING",
                    &[
                        json!(session),
                        json!(request.event_id),
                        json!(req.session_authorization),
                        json!(req.now),
                    ],
                )?;
            }
            return reply(json!({"state":"stopped"}));
        }
        "intent" if row["intent"].is_null() => {
            if input
                .get("placement")
                .is_some_and(|placement| placement != "local")
            {
                return Err(Failure::forbidden());
            }
            let intent = json!({"agent":text(&input,"agent")?,"mode":text(&input,"mode")?,"projects":input["projects"]});
            if !intent["projects"].is_object()
                || !matches!(
                    intent["mode"].as_str(),
                    Some("read-only" | "read-write" | "admin")
                )
            {
                return Err(Failure::bad_request("invalid listener scope"));
            }
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET intent=?2 WHERE id=?1",
                &[json!(pairing), json!(intent.to_string())],
            )?;
            return reply(json!({"state":"pending","placement":"local"}));
        }
        "options" => {
            let project = input["project"].as_str();
            let mut actor = request.clone();
            actor.principal = human.clone();
            let mut agents = Vec::new();
            for agent in query(
                db,
                "SELECT id,name FROM deployment_agents WHERE generation=?1 ORDER BY id",
                &[json!(generation)],
            )? {
                match super::require_agent_conversation(
                    db,
                    &actor,
                    cold,
                    text(&agent, "id")?,
                    project,
                ) {
                    Ok(()) => agents.push(agent),
                    Err(failure) if matches!(failure.status, 403 | 404) => {}
                    Err(failure) => return Err(failure),
                }
            }
            return reply(json!({"agents":agents}));
        }
        "enqueue" if row["worker_proof"].is_string() => {
            let session = text(&input, "session")?;
            let project = text(&input, "project")?;
            let conversation = text(&input, "conversation")?;
            let message = text(&input, "message")?;
            if row["review"] != session
                || query(
                    db,
                    "SELECT 1 FROM deployment_agent_sessions s
                WHERE id=?1 AND expires_at>?2 AND NOT EXISTS (
                SELECT 1 FROM deployment_agent_session_cancellations c WHERE c.session=s.id)",
                    &[json!(session), json!(req.now)],
                )?
                .is_empty()
            {
                return Err(Failure::forbidden());
            }
            let manifest = parsed(&row, "manifest")?;
            let scopes: Vec<String> = serde_json::from_value(manifest["projects"][project].clone())
                .map_err(|_| Failure::forbidden())?;
            super::iam_conversations::require_queued_message(
                db,
                conversation,
                message,
                &req.origin,
                &human,
                text(&manifest, "agent")?,
                Some(project),
                &scopes,
                generation,
                req.now,
            )?;
            operation.consume_event()?;
            if let Some(job) = query(
                db,
                "SELECT request,state FROM deployment_listener_jobs
                WHERE pairing=?1 AND conversation=?2 AND message=?3",
                &[json!(pairing), json!(conversation), json!(message)],
            )?
            .pop()
            {
                return reply(job);
            }
            let job = query(
                db,
                "INSERT INTO deployment_listener_jobs
                SELECT ?1,lower(hex(randomblob(16))),?2,?3,?4,?5,'queued'
                WHERE NOT EXISTS (SELECT 1 FROM deployment_listener_jobs WHERE pairing=?1
                    AND state IN ('queued','picked'))
                AND (SELECT count(*) FROM deployment_listener_jobs WHERE pairing=?1)<256
                RETURNING request,state",
                &[
                    json!(pairing),
                    json!(session),
                    json!(project),
                    json!(conversation),
                    json!(message),
                ],
            )?
            .pop()
            .ok_or_else(|| Failure::new(409, "listener queue unavailable"))?;
            return reply(job);
        }
        "pickup" => {
            operation.consume_event()?;
            let job = query(db,"UPDATE deployment_listener_jobs SET state='picked'
              WHERE pairing=?1 AND state='queued' RETURNING request,session,project,conversation,message",
              &[json!(pairing)])?.pop();
            return reply(json!({"job":job}));
        }
        "complete" => {
            let request = text(&input, "request")?;
            let state = text(&input, "state")?;
            if !matches!(state, "done" | "held") {
                return Err(Failure::bad_request("invalid disposition"));
            }
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_jobs SET state=?3 WHERE pairing=?1 AND request=?2 AND state='picked'",
                &[json!(pairing), json!(request), json!(state)],
            )?;
            return reply(json!({"state":state}));
        }
        "offer" if row["manifest"].is_null() && row["intent"].is_string() => {
            let manifest = &input["manifest"];
            let intent = parsed(&row, "intent")?;
            let expires = manifest["expires_at"]
                .as_i64()
                .ok_or_else(Failure::forbidden)?;
            if manifest["origin"] != req.origin
                || manifest["human"] != row["human"]
                || manifest["device"] != row["device"]
                || manifest["worker"] == pairing
                || !crate::is_nostr_principal(text(manifest, "worker")?)
                || expires <= req.now
                || expires > row["expires_at"].as_i64().ok_or_else(Failure::internal)?
                || ["agent", "mode", "projects"]
                    .iter()
                    .any(|field| manifest[*field] != intent[*field])
            {
                return Err(Failure::forbidden());
            }
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET manifest=?2,worker=?3 WHERE id=?1",
                &[
                    json!(pairing),
                    json!(manifest.to_string()),
                    manifest["worker"].clone(),
                ],
            )?;
            return reply(json!({"state":"review"}));
        }
        "confirm" if row["manifest"].is_string() && row["review"].is_null() => {
            let review = text(&input, "review")?;
            let reviewed = query(
                db,
                "SELECT manifest FROM deployment_agent_session_reviews
                WHERE id=?1 AND login=?2 AND device=?3 AND expires_at>?4",
                &[
                    json!(review),
                    json!(login),
                    json!(request.principal),
                    json!(req.now),
                ],
            )?
            .pop()
            .ok_or_else(crate::forest::not_found)?;
            let manifest = parsed(&row, "manifest")?;
            if parsed(&reviewed, "manifest")? != manifest
                || (manifest["mode"] == "admin" && input["acknowledge_admin"] != true)
            {
                return Err(Failure::forbidden());
            }
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET review=?2 WHERE id=?1",
                &[json!(pairing), json!(review)],
            )?;
            return reply(json!({"state":"review"}));
        }
        "proof" if row["review"].is_string() && row["worker_proof"].is_null() => {
            let review = query(
                db,
                "SELECT manifest FROM deployment_agent_session_reviews
                WHERE id=?1 AND expires_at>?2",
                &[row["review"].clone(), json!(req.now)],
            )?
            .pop()
            .ok_or_else(crate::forest::not_found)?;
            let raw = text(&review, "manifest")?;
            let worker_proof = text(&input, "worker_proof")?;
            let worker = proof(req, worker_proof, "/agent-sessions/proof", raw.as_bytes())?;
            if parsed(&review, "manifest")?["worker"] != worker.principal {
                return Err(Failure::forbidden());
            }
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET worker_proof=?2 WHERE id=?1",
                &[json!(pairing), json!(worker_proof)],
            )?;
            return reply(json!({"state":"ready"}));
        }
        _ => return Err(Failure::new(409, "listener pairing state changed")),
    }
    let state = if row["worker_proof"].is_string() {
        "ready"
    } else if row["manifest"].is_string() {
        "review"
    } else if row["intent"].is_string() {
        "pending"
    } else {
        "paired"
    };
    let mut body = json!({"state":state,"placement":"local","expires_at":row["expires_at"]});
    if let Some(review) = row["review"].as_str() {
        body["review"] = json!(review);
        if let Some(session) = query(
            db,
            "SELECT id,expires_at FROM deployment_agent_sessions s
          WHERE id=?1 AND expires_at>?2 AND NOT EXISTS (
             SELECT 1 FROM deployment_agent_session_cancellations c WHERE c.session=s.id)",
            &[json!(review), json!(req.now)],
        )?
        .pop()
        {
            body["session"] = session["id"].clone();
            body["session_expires_at"] = session["expires_at"].clone();
        } else if local {
            if let Some(reviewed) = query(
                db,
                "SELECT manifest FROM deployment_agent_session_reviews
                WHERE id=?1 AND expires_at>?2",
                &[json!(review), json!(req.now)],
            )?
            .pop()
            {
                body["canonical_manifest"] = reviewed["manifest"].clone();
            }
        }
    }
    if !local {
        let job = query(
            db,
            "SELECT request,state FROM deployment_listener_jobs WHERE pairing=?1
            ORDER BY rowid DESC LIMIT 1",
            &[json!(pairing)],
        )?
        .pop();
        body["job"] = json!(job);
    }
    if local {
        body["intent"] = parsed(&row, "intent")?;
        body["human"] = row["human"].clone();
        body["device"] = row["device"].clone();
    } else {
        body["manifest"] = parsed(&row, "manifest")?;
        body["worker_proof"] = row["worker_proof"].clone();
    }
    reply(body)
}
