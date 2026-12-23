use super::iam_sessions::{conversation_signer, domain_request, live_login, proof, require_device};
use super::*;
use crate::{PasskeyRequest, PasskeyResponse, passkeys::digest};

const PREFIX: &str = "/listener-pairings/";
const PAIRING_SECONDS: i64 = 600;
const READINESS_SECONDS: i64 = 6;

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

fn simulator_ready(db: &dyn Db, pairing: &str, now: i64) -> Result<Value, Failure> {
    let row = query(
        db,
        "SELECT cold,warm FROM deployment_listener_readiness WHERE pairing=?1 AND observed_at>?2",
        &[json!(pairing), json!(now - READINESS_SECONDS)],
    )?
    .pop()
    .unwrap_or_default();
    Ok(json!({"cold":row["cold"] == 1,"warm":row["warm"] == 1}))
}

fn require_placement(ready: &Value, placement: &Value) -> Result<(), Failure> {
    if let Some(mode) = placement["simulated"]["mode"].as_str()
        && ready[mode] != true
    {
        return Err(Failure::new(
            409,
            "selected simulator placement is unavailable",
        ));
    }
    Ok(())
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
        "poll" | "offer" | "proof" | "pickup" | "complete" | "reject"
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
    let login = req.session.as_deref().map(digest);
    if verb == "claim" {
        let code = text(&input, "code")?;
        let bytes = passkey_verify::from_base64url(text(&input, "ticket")?)
            .map_err(|_| Failure::forbidden())?;
        let ticket: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::forbidden())?;
        let offer = &ticket["offer"];
        let canonical = serde_json::to_vec(offer).map_err(|_| Failure::internal())?;
        let signed = proof(
            req,
            text(&ticket, "proof")?,
            "/listener-pairings/ticket",
            &canonical,
        )?;
        if signed.principal != pairing
            || offer["pairing"] != pairing
            || code.len() != 32
            || offer["compare_digest"] != digest(code)
            || revoked(db, pairing)?
            || !query(
                db,
                "SELECT 1 FROM deployment_grants WHERE issuer=?1 OR recipient=?1
                UNION SELECT 1 FROM deployment_devices WHERE owner=?1 OR device=?1 LIMIT 1",
                &[json!(pairing)],
            )?
            .is_empty()
        {
            return Err(crate::forest::not_found());
        }
        let (_, login_expiry) = live_login(
            db,
            login.as_deref().ok_or_else(Failure::forbidden)?,
            &req.origin,
            req.now,
        )?;
        let claim_deadline = offer["claim_expires_at"]
            .as_i64()
            .ok_or_else(Failure::forbidden)?;
        if claim_deadline <= req.now {
            return Err(Failure::new(410, "listener claim expired"));
        }
        if claim_deadline > req.now + 60 || claim_deadline > signed.valid_until {
            return Err(Failure::forbidden());
        }
        let deadline = offer["expires_at"]
            .as_i64()
            .ok_or_else(Failure::forbidden)?;
        if deadline < claim_deadline || deadline > req.now + PAIRING_SECONDS {
            return Err(Failure::forbidden());
        }
        let simulator_project = offer["simulator_project"].as_str();
        if let Some(project) = simulator_project {
            validate_id(project)?;
        } else if !offer["simulator_project"].is_null() {
            return Err(Failure::forbidden());
        }
        let expires = deadline.min(login_expiry);
        operation.consume_event()?;
        let expired = query(
            db,
            "SELECT id FROM deployment_listener_pairings WHERE expires_at<=?1
          ORDER BY expires_at,id LIMIT 32",
            &[json!(req.now)],
        )?;
        if !expired.is_empty() {
            let ids = Value::Array(expired.into_iter().map(|row| row["id"].clone()).collect());
            let ids = json!(ids.to_string());
            query(
                db,
                "DELETE FROM deployment_listener_jobs WHERE pairing IN (SELECT value FROM json_each(?1))",
                std::slice::from_ref(&ids),
            )?;
            query(
                db,
                "DELETE FROM deployment_listener_pairings WHERE id IN (SELECT value FROM json_each(?1))",
                &[ids],
            )?;
        }
        let claimed = query(
            db,
            "INSERT INTO deployment_listener_pairings
            (id,origin,expires_at,login,human,device,generation,simulator_project)
            SELECT ?1,?2,?3,?4,?5,?6,?7,?9
            WHERE (SELECT count(*) FROM deployment_listener_pairings WHERE expires_at>?8)<1024
            AND (SELECT count(*) FROM deployment_listener_pairings
                WHERE human=?5 AND expires_at>?8 AND stopped=0)<4
            AND (SELECT count(*) FROM deployment_listener_pairings
                WHERE human=?5 AND expires_at>?8)<16
            ON CONFLICT DO NOTHING RETURNING id",
            &[
                json!(pairing),
                json!(req.origin),
                json!(expires),
                json!(login),
                json!(human),
                json!(request.principal),
                json!(generation),
                json!(req.now),
                json!(simulator_project),
            ],
        )?;
        if claimed.is_empty() {
            let existing = query(db,"SELECT stopped,expires_at,simulator_project FROM deployment_listener_pairings
                WHERE id=?1 AND origin=?2 AND login=?3 AND device=?4 AND generation=?5 AND expires_at>?6",
                &[json!(pairing),json!(req.origin),json!(login),json!(request.principal),json!(generation),json!(req.now)])?
                .pop().ok_or_else(|| Failure::new(409,"listener pairing unavailable"))?;
            return reply(
                json!({"state":if existing["stopped"] == 0 {"paired"} else {"stopped"},
                "placement":"local","expires_at":existing["expires_at"],"simulator_project":existing["simulator_project"]}),
            );
        }
        let ticket_request = domain_request(req, signed);
        Operation::new(db, &ticket_request, "", 0).consume_event()?;
        return reply(
            json!({"state":"paired","placement":"local","expires_at":expires,"simulator_project":simulator_project}),
        );
    }
    let selected = query(
        db,
        "SELECT * FROM deployment_listener_pairings WHERE id=?1 AND origin=?2",
        &[json!(pairing), json!(req.origin)],
    )?
    .pop();
    let Some(row) = selected else {
        return if verb == "poll" {
            reply(json!({"state":"waiting"}))
        } else {
            Err(crate::forest::not_found())
        };
    };
    if row["expires_at"]
        .as_i64()
        .is_none_or(|expires| expires <= req.now)
    {
        return Err(Failure::new(410, "listener pairing expired"));
    }
    if local {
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
        "poll" => {
            if row["simulator_project"].is_string()
                && let Some(report) = input.get("simulator_ready")
            {
                let (Some(observed), Some(cold), Some(warm)) = (
                    report["observed_at"].as_i64(),
                    report["cold"].as_bool(),
                    report["warm"].as_bool(),
                ) else {
                    return Err(Failure::bad_request("invalid listener readiness"));
                };
                if observed > req.now - READINESS_SECONDS && observed <= req.now + 1 {
                    query(
                        db,
                        "INSERT INTO deployment_listener_readiness(pairing,observed_at,cold,warm)
                        VALUES (?1,?2,?3,?4) ON CONFLICT(pairing) DO UPDATE SET
                        observed_at=excluded.observed_at,cold=excluded.cold,warm=excluded.warm
                        WHERE excluded.observed_at>deployment_listener_readiness.observed_at",
                        &[
                            json!(pairing),
                            json!(observed),
                            json!(i64::from(cold)),
                            json!(i64::from(warm)),
                        ],
                    )?;
                }
            }
        }
        "status" => (),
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
        "intent" => {
            let placement = input
                .get("placement")
                .cloned()
                .unwrap_or_else(|| json!("local"));
            if placement != "local" {
                let project = row["simulator_project"]
                    .as_str()
                    .ok_or_else(Failure::forbidden)?;
                let mode = placement["simulated"]["mode"]
                    .as_str()
                    .ok_or_else(Failure::forbidden)?;
                if !matches!(mode, "cold" | "warm")
                    || placement != json!({"simulated":{"mode":mode}})
                    || input["projects"].as_object().is_none_or(|projects| {
                        projects.len() != 1 || !projects.contains_key(project)
                    })
                {
                    return Err(Failure::forbidden());
                }
            }
            let intent = json!({"agent":text(&input,"agent")?,"mode":text(&input,"mode")?,
                "projects":input["projects"],"placement":placement});
            if !intent["projects"].is_object()
                || !matches!(
                    intent["mode"].as_str(),
                    Some("read-only" | "read-write" | "admin")
                )
            {
                return Err(Failure::bad_request("invalid listener scope"));
            }
            if row["intent"].is_string() {
                if parsed(&row, "intent")? == intent {
                    return reply(json!({"state":"pending","placement":placement}));
                }
                return Err(Failure::new(409, "listener intent already bound"));
            }
            require_placement(&simulator_ready(db, pairing, req.now)?, &placement)?;
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET intent=?2 WHERE id=?1",
                &[json!(pairing), json!(intent.to_string())],
            )?;
            return reply(json!({"state":"pending","placement":placement}));
        }
        "options" => {
            let mut actor = request.clone();
            actor.principal = human.clone();
            let mut projects = vec![input["project"].as_str().map(str::to_owned)];
            if projects[0].is_none() {
                projects.extend(
                    query(
                        db,
                        &format!(
                            "{LIVE_DEPLOYMENT}
                    SELECT project FROM live WHERE project IS NOT NULL AND recipient IN (?4,?5)
                    UNION SELECT project FROM deployment_human_homes WHERE owner=?4
                    ORDER BY project LIMIT 64"
                        ),
                        &[
                            json!(generation),
                            Value::Null,
                            json!(req.now),
                            json!(human),
                            json!(request.principal),
                        ],
                    )?
                    .into_iter()
                    .map(|row| row["project"].as_str().map(str::to_owned)),
                );
            }
            let mut agents = Vec::new();
            for agent in query(
                db,
                "SELECT id,name FROM deployment_agents WHERE generation=?1 ORDER BY id",
                &[json!(generation)],
            )? {
                for project in &projects {
                    match super::require_agent_conversation(
                        db,
                        &actor,
                        cold,
                        text(&agent, "id")?,
                        project.as_deref(),
                    ) {
                        Ok(()) => {
                            agents.push(agent);
                            break;
                        }
                        Err(failure) if matches!(failure.status, 403 | 404) => {}
                        Err(failure) => return Err(failure),
                    }
                }
            }
            return reply(json!({"agents":agents,"simulator_project":row["simulator_project"]}));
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
            super::iam_conversations::require_run_message(
                db,
                cold,
                &req.origin,
                generation,
                &human,
                text(&manifest, "agent")?,
                project,
                &scopes,
                conversation,
                message,
                &request,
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
            require_placement(
                &simulator_ready(db, pairing, req.now)?,
                &parsed(&row, "intent")?["placement"],
            )?;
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
            if let Some(job) = query(
                db,
                "SELECT request,session,project,conversation,message
                FROM deployment_listener_jobs WHERE pairing=?1 AND state='picked'",
                &[json!(pairing)],
            )?
            .pop()
            {
                return reply(json!({"job":job}));
            }
            let job = query(db,"UPDATE deployment_listener_jobs SET state='picked'
              WHERE pairing=?1 AND state='queued' AND EXISTS (
                SELECT 1 FROM deployment_agent_sessions s WHERE s.id=deployment_listener_jobs.session
                  AND s.expires_at>?2 AND NOT EXISTS (
                    SELECT 1 FROM deployment_agent_session_cancellations c WHERE c.session=s.id))
              RETURNING request,session,project,conversation,message",
              &[json!(pairing),json!(req.now)])?.pop();
            if job.is_some() {
                operation.consume_event()?;
            }
            return reply(json!({"job":job}));
        }
        "complete" => {
            let request = text(&input, "request")?;
            let state = text(&input, "state")?;
            if !matches!(state, "done" | "held" | "declined") {
                return Err(Failure::bad_request("invalid disposition"));
            }
            operation.consume_event()?;
            let completed = query(
                db,
                "UPDATE deployment_listener_jobs SET state=?3 WHERE pairing=?1 AND request=?2 AND state='picked' RETURNING request",
                &[
                    json!(pairing),
                    json!(request),
                    json!(if state == "declined" { "done" } else { state }),
                ],
            )?;
            if state == "declined" && !completed.is_empty() {
                query(
                    db,
                    "UPDATE deployment_listener_readiness SET declined_request=?2 WHERE pairing=?1",
                    &[json!(pairing), json!(request)],
                )?;
            }
            return reply(json!({"state":state}));
        }
        "offer" if row["intent"].is_string() => {
            let manifest = &input["manifest"];
            let intent = parsed(&row, "intent")?;
            if row["manifest"].is_string() {
                if parsed(&row, "manifest")? == *manifest {
                    return reply(json!({"state":"review"}));
                }
                return Err(Failure::forbidden());
            }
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
        "confirm" if row["manifest"].is_string() => {
            let review = text(&input, "review")?;
            let manifest = parsed(&row, "manifest")?;
            if manifest["mode"] == "admin" && input["acknowledge_admin"] != true {
                return Err(Failure::forbidden());
            }
            if let Some(previous) = row["review"].as_str() {
                let mut status = Value::Null;
                if apply_review_status(db, previous, req.now, false, &mut status)? {
                    if previous == review {
                        return reply(json!({"state":"review"}));
                    }
                    return Err(Failure::new(409, "listener review already bound"));
                }
                if review_admitted(db, previous)? {
                    return Err(Failure::new(410, "listener session ended"));
                }
            }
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
            if parsed(&reviewed, "manifest")? != manifest {
                return Err(Failure::forbidden());
            }
            operation.consume_event()?;
            query(
                db,
                "UPDATE deployment_listener_pairings SET review=?2,worker_proof=NULL WHERE id=?1",
                &[json!(pairing), json!(review)],
            )?;
            return reply(json!({"state":"review"}));
        }
        "proof" if row["review"].is_string() => {
            let review_id = text(&input, "review")?;
            if row["review"] != review_id {
                return Err(Failure::forbidden());
            }
            if row["worker_proof"].is_string() {
                return reply(json!({"state":"ready"}));
            }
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
            let worker = proof(
                req,
                worker_proof,
                &format!("/agent-sessions/proof/{review_id}"),
                raw.as_bytes(),
            )?;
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
    let intent = parsed(&row, "intent")?;
    let placement = intent
        .get("placement")
        .cloned()
        .unwrap_or_else(|| json!("local"));
    let mut body = json!({"state":state,"placement":placement,"expires_at":row["expires_at"],
        "simulator_project":row["simulator_project"]});
    if let Some(review) = row["review"].as_str() {
        body["review"] = json!(review);
        if !apply_review_status(db, review, req.now, local, &mut body)? {
            if review_admitted(db, review)? {
                return reply(json!({"state":"expired","placement":"local"}));
            }
            body["state"] = json!("review");
            body["review_required"] = json!(true);
            body["review"] = Value::Null;
        }
    }
    if !local {
        body["simulator_ready"] = simulator_ready(db, pairing, req.now)?;
        let mut job = query(
            db,
            "SELECT request,state FROM deployment_listener_jobs WHERE pairing=?1
            ORDER BY rowid DESC LIMIT 1",
            &[json!(pairing)],
        )?
        .pop();
        if let Some(job) = &mut job
            && !query(db,"SELECT 1 FROM deployment_listener_readiness WHERE pairing=?1 AND declined_request=?2",
                &[json!(pairing),job["request"].clone()])?.is_empty()
        {
            job["state"] = json!("declined");
        }
        body["job"] = json!(job);
    }
    if local {
        body["intent"] = parsed(&row, "intent")?;
        body["human"] = row["human"].clone();
        body["device"] = row["device"].clone();
    } else {
        body["manifest"] = parsed(&row, "manifest")?;
        if body["review_required"] != true {
            body["worker_proof"] = row["worker_proof"].clone();
        }
    }
    reply(body)
}

fn review_admitted(db: &dyn Db, review: &str) -> Result<bool, Failure> {
    Ok(!query(
        db,
        "SELECT 1 FROM deployment_agent_sessions WHERE id=?1",
        &[json!(review)],
    )?
    .is_empty())
}

/// Project the reviewed manifest or admitted session. Once a review is
/// consumed or expires, only a still-live admitted session can keep it ready.
fn apply_review_status(
    db: &dyn Db,
    review: &str,
    now: i64,
    local: bool,
    body: &mut Value,
) -> Result<bool, Failure> {
    if let Some(session) = query(
        db,
        "SELECT id,expires_at FROM deployment_agent_sessions s
        WHERE id=?1 AND expires_at>?2 AND NOT EXISTS (
            SELECT 1 FROM deployment_agent_session_cancellations c WHERE c.session=s.id)",
        &[json!(review), json!(now)],
    )?
    .pop()
    {
        body["session"] = session["id"].clone();
        body["session_expires_at"] = session["expires_at"].clone();
    } else if let Some(reviewed) = query(
        db,
        "SELECT manifest FROM deployment_agent_session_reviews
        WHERE id=?1 AND expires_at>?2",
        &[json!(review), json!(now)],
    )?
    .pop()
    {
        if local {
            body["canonical_manifest"] = reviewed["manifest"].clone();
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;

    #[test]
    fn expired_review_never_reports_ready() {
        let db = Sqlite(rusqlite::Connection::open_in_memory().unwrap());
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        db.0.execute("INSERT INTO deployment_agent_session_reviews VALUES ('review','login','device','{}',100)", []).unwrap();
        let mut state = json!({"state":"ready"});
        assert!(apply_review_status(&db, "review", 99, false, &mut state).unwrap());
        assert!(!apply_review_status(&db, "review", 100, false, &mut state).unwrap());
        assert!(!apply_review_status(&db, "review", 100, true, &mut state).unwrap());
        assert!(state["canonical_manifest"].is_null());
    }
}
