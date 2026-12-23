//! Signed, explicit attachment access for one dispatched conversation turn.
use super::iam_conversations::{Delivery, require_run_message, running_delivery, thread_key};
use super::iam_sessions::{conversation_signer, domain_request, live_session_access, proof};
use super::*;
use crate::{PasskeyRequest, PasskeyResponse};

pub const MAX_MODEL_ATTACHMENT_BYTES: usize = 4096;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ModelRead {
    pub source_project: String,
    pub artifact: String,
    pub sha256: String,
    pub revision: i64,
    pub human: String,
    pub device: String,
    pub scopes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Permission {
    attachment: String,
    session: String,
    message: String,
    digest: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Read {
    attachment: String,
    delivery: Delivery,
}

fn hidden() -> Failure {
    crate::forest::not_found()
}

fn route(req: &PasskeyRequest) -> Result<(&str, &str), Failure> {
    let rest = req
        .route
        .strip_prefix("/conversations/")
        .ok_or_else(hidden)?;
    let (thread, action) = rest.split_once("/attachment-model/").ok_or_else(hidden)?;
    validate_id(thread)?;
    if req.method != "POST" || req.body.len() > 4096 {
        return Err(hidden());
    }
    Ok((thread, action))
}

fn string<'a>(row: &'a Value, key: &str) -> Result<&'a str, Failure> {
    row[key].as_str().ok_or_else(Failure::internal)
}

fn attached(db: &dyn Db, key: &Value, id: &str, message: &str) -> Result<Value, Failure> {
    validate_id(id)?;
    query(
        db,
        "SELECT * FROM deployment_conversation_attachments WHERE conversation=?1 AND id=?2
              AND detached=0 AND message=?3",
        &[key.clone(), json!(id), json!(message)],
    )?
    .pop()
    .ok_or_else(hidden)
}

fn eligible(row: &Value) -> bool {
    row["sensitive"] == 0
        && row["media_type"] == "text/plain"
        && row["size_bytes"]
            .as_u64()
            .is_some_and(|size| size > 0 && size <= MAX_MODEL_ATTACHMENT_BYTES as u64)
}

fn verified_worker(req: &PasskeyRequest) -> Result<Request, Failure> {
    let header = req
        .session_authorization
        .as_deref()
        .ok_or_else(Failure::forbidden)?;
    let verified = proof(req, header, &req.route, &req.body)?;
    Ok(domain_request(req, verified))
}

/// Check immediately before and after the host's bounded artifact read. A grant
/// has no project authority and cannot be consumed as an archive credential.
pub fn authorize_model_read(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<ModelRead, Failure> {
    let (thread, action) = route(req)?;
    if action != "read" {
        return Err(hidden());
    }
    let request = verified_worker(req)?;
    let op = Operation::new(db, &request, "", 0);
    let input: Read = op.parse()?;
    let (run, row) = running_delivery(&op, cold, &req.origin, thread, &input.delivery)?;
    let attachment = attached(db, &row["key"], &input.attachment, &input.delivery.message)?;
    if !eligible(&attachment)
        || !run.scopes.iter().any(|scope| scope == "/task/")
        || attachment["source_project"] != run.binding.project
        || attachment["owner"] != run.human
        || query(
            db,
            "SELECT 1 FROM deployment_attachment_model_grants
           WHERE conversation=?1 AND attachment=?2 AND session=?3 AND message=?4
           AND digest=?5 AND revision=?6",
            &[
                row["key"].clone(),
                json!(input.attachment),
                json!(run.binding.session),
                json!(input.delivery.message),
                attachment["sha256"].clone(),
                attachment["revision"].clone(),
            ],
        )?
        .is_empty()
    {
        return Err(hidden());
    }
    let session = query(
        db,
        "SELECT device FROM deployment_agent_sessions WHERE id=?1 AND worker=?2",
        &[json!(run.binding.session), json!(run.worker)],
    )?
    .pop()
    .ok_or_else(hidden)?;
    Ok(ModelRead {
        source_project: string(&attachment, "source_project")?.into(),
        artifact: string(&attachment, "artifact")?.into(),
        sha256: string(&attachment, "sha256")?.into(),
        revision: attachment["revision"]
            .as_i64()
            .ok_or_else(Failure::internal)?,
        human: run.human,
        device: string(&session, "device")?.into(),
        scopes: run.scopes,
    })
}

/// Admit a single signed read. Consume the event only in deployment storage.
/// Finishing the same read uses `authorize_model_read` without a second receipt.
pub fn begin_model_read(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<ModelRead, Failure> {
    let authorized = authorize_model_read(db, req, cold)?;
    let request = verified_worker(req)?;
    Operation::new(db, &request, "", 0).consume_event()?;
    Ok(authorized)
}

pub(crate) fn control(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
) -> Result<PasskeyResponse, Failure> {
    let (thread, action) = route(req)?;
    let reply = |body| Ok(PasskeyResponse { body, cookie: None });
    if action == "list" {
        let request = verified_worker(req)?;
        let op = Operation::new(db, &request, "", 0);
        let delivery: Delivery = op.parse()?;
        let (run, row) = running_delivery(&op, cold, &req.origin, thread, &delivery)?;
        let attachments = query(
            db,
            "SELECT a.id AS attachment,a.sha256 AS digest
             FROM deployment_attachment_model_grants g JOIN deployment_conversation_attachments a
               ON a.conversation=g.conversation AND a.id=g.attachment
             WHERE g.conversation=?1 AND g.session=?2 AND g.message=?3 AND a.message=g.message
               AND a.detached=0 AND a.sha256=g.digest AND a.revision=g.revision
               AND a.owner=?4 AND a.source_project=?5 AND a.sensitive=0 AND a.media_type='text/plain'
               AND a.size_bytes BETWEEN 1 AND ?6 ORDER BY a.id LIMIT 4",
            &[
                row["key"].clone(),
                json!(run.binding.session),
                json!(delivery.message),
                json!(run.human),
                json!(run.binding.project),
                json!(MAX_MODEL_ATTACHMENT_BYTES),
            ],
        )?;
        return reply(json!({"attachments":attachments}));
    }
    if !matches!(action, "grant" | "revoke") {
        return Err(hidden());
    }
    let (request, human, generation) = conversation_signer(db, req, cold)?;
    let op = Operation::new(db, &request, "", 0);
    let input: Permission = op.parse()?;
    let key = json!(thread_key(&req.origin, &human, generation, thread));
    if action == "revoke" {
        op.consume_event()?;
        query(
            db,
            "DELETE FROM deployment_attachment_model_grants
          WHERE conversation=?1 AND attachment=?2 AND session=?3 AND message=?4 AND digest=?5",
            &[
                key,
                json!(input.attachment),
                json!(input.session),
                json!(input.message),
                json!(input.digest),
            ],
        )?;
        return reply(
            json!({"attachment":input.attachment,"session":input.session,"message":input.message,
                   "digest":input.digest,"model_access":false}),
        );
    }
    let attachment = attached(db, &key, &input.attachment, &input.message)?;
    let project = string(&attachment, "source_project")?;
    if attachment["owner"] != human || attachment["sha256"] != input.digest {
        return Err(hidden());
    }
    let login = crate::passkeys::digest(req.session.as_deref().ok_or_else(Failure::forbidden)?);
    let session = query(
        db,
        "SELECT worker FROM deployment_agent_sessions
        WHERE id=?1 AND human=?2 AND device=?3 AND login=?4 AND origin=?5 AND generation=?6",
        &[
            json!(input.session),
            json!(human),
            json!(request.principal),
            json!(login),
            json!(req.origin),
            json!(generation),
        ],
    )?
    .pop()
    .ok_or_else(hidden)?;
    let mut worker_request = request.clone();
    worker_request.principal = string(&session, "worker")?.into();
    let access = live_session_access(
        db,
        cold,
        &req.origin,
        project,
        &worker_request,
        &input.session,
        Some(false),
    )?;
    if !access.scopes.iter().any(|scope| scope == "/task/") {
        return Err(Failure::forbidden());
    }
    require_run_message(
        db,
        cold,
        &req.origin,
        generation,
        &human,
        &access.agent,
        project,
        &access.scopes,
        thread,
        &input.message,
        &request,
    )?;
    op.consume_event()?;
    if !eligible(&attachment) {
        return Err(Failure::forbidden());
    }
    if query(db,"INSERT INTO deployment_attachment_model_grants
       SELECT ?1,?2,?3,?4,?5,?6 WHERE
       (SELECT count(*) FROM deployment_attachment_model_grants g
         JOIN deployment_conversation_attachments a ON a.conversation=g.conversation AND a.id=g.attachment
         WHERE g.conversation=?1 AND g.session=?3 AND g.message=?4 AND g.attachment<>?2
           AND a.detached=0 AND a.message=g.message AND a.sha256=g.digest AND a.revision=g.revision)<4
       ON CONFLICT DO UPDATE SET digest=excluded.digest,revision=excluded.revision
       RETURNING attachment",
       &[key,json!(input.attachment),json!(input.session),json!(input.message),
         json!(input.digest),attachment["revision"].clone()])?.is_empty() {
        return Err(Failure::new(409,"attachment model limit reached"));
    }
    reply(
        json!({"attachment":input.attachment,"session":input.session,"message":input.message,
                "digest":input.digest,"model_access":true}),
    )
}
