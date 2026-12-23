use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    iam_conversations::{human, retained, thread, thread_for_removal},
    iam_sessions::conversation_signer,
};
use crate::{Db, Failure, Operation, PasskeyRequest, Reply, Request, validate_id};

const MAX_ATTACHMENTS: i64 = 64;
const MAX_HISTORY: i64 = 512;
const PREPARE_SECONDS: i64 = 30;
const DESTINATION: &str = "conversations";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    id: Option<String>,
    source_project: String,
    artifact: String,
    message: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Clone, Serialize, Deserialize)]
pub enum Phase {
    Prepare,
    BeginHold,
    Abort,
    Commit { metadata: Value, retained: bool },
    List,
    Inspect,
    Detach,
    Reconcile,
}

pub enum Step {
    Deployment(Phase),
    Project { project: String, request: Request },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Release {
    pub source_project: String,
    pub conversation: String,
    pub id: String,
    pub artifact: String,
}

impl Release {
    fn key(&self) -> String {
        hex::encode(Sha256::digest(
            json!(["chat-attachment-v1", self.conversation, self.id]).to_string(),
        ))
    }

    pub(super) fn body(&self) -> Vec<u8> {
        json!({"artifact":self.artifact,"destination":DESTINATION,"key":self.key()})
            .to_string()
            .into_bytes()
    }
}

fn hidden() -> Failure {
    Failure::new(404, "conversation attachment not found")
}

pub fn route(path: &str) -> bool {
    matches!(
        path.split('/').collect::<Vec<_>>().as_slice(),
        ["", "conversations", _, "attachments", "attach" | "list"]
            | [
                "",
                "conversations",
                _,
                "attachments",
                _,
                "inspect" | "detach" | "reconcile"
            ]
    )
}

fn query(db: &dyn Db, sql: &str, args: &[Value]) -> Result<Vec<Value>, Failure> {
    db.query(sql, args).map_err(|_| Failure::internal())
}

pub fn load(db: &dyn Db, conversation: &str, id: &str) -> Result<Option<Value>, Failure> {
    Ok(query(
        db,
        "SELECT conversation,id,source_project,artifact,sha256,owner,revision,detached,message,retained,prepared_until
                  FROM deployment_conversation_attachments WHERE conversation=?1 AND id=?2",
        &[json!(conversation), json!(id)],
    )?
    .pop())
}

pub(super) fn mark_detached(
    op: &Operation<'_>,
    conversation: &Value,
    through: Option<i64>,
) -> Result<(), Failure> {
    op.query(
        "UPDATE deployment_conversation_attachments
              SET detached=1,revision=revision+1,prepared_until=NULL,release_at=CASE retained WHEN 1 THEN ?2 END
              WHERE conversation=?1 AND detached=0 AND (?3 IS NULL OR sequence<=?3)",
        &[conversation.clone(), json!(op.req.now), json!(through)],
    )?;
    op.query(
        "DELETE FROM deployment_attachment_model_grants WHERE conversation=?1 AND attachment IN
        (SELECT id FROM deployment_conversation_attachments WHERE conversation=?1 AND detached=1)",
        std::slice::from_ref(conversation),
    )?;
    Ok(())
}

pub(super) fn digest(artifact: &Value) -> Result<String, Failure> {
    if let Some(digest) = artifact["sha256"]
        .as_str()
        .filter(|v| v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Ok(digest.into());
    }
    if artifact["kind"] == "external_url" {
        let url = artifact["url"].as_str().ok_or_else(hidden)?;
        return Ok(hex::encode(Sha256::digest(url)));
    }
    Err(hidden())
}

pub fn phase(
    db: &dyn Db,
    req: &PasskeyRequest,
    cold: &str,
    phase: Phase,
) -> Result<Reply, Failure> {
    if req.method != "POST" || !route(&req.route) {
        return Err(hidden());
    }
    let (request, owner, generation) = conversation_signer(db, req, cold)?;
    let human = human(db, &request, cold, &owner, &req.origin, generation);
    let op = &human.op;
    let parts: Vec<_> = req.route.split('/').collect();
    let thread_id = parts[2];
    let removing = matches!(
        (&phase, parts.as_slice()),
        (
            Phase::Detach,
            [_, "conversations", _, "attachments", _, "detach"]
        ) | (
            Phase::Reconcile,
            [_, "conversations", _, "attachments", _, "reconcile"]
        )
    );
    let conversation = if removing {
        thread_for_removal(&human, thread_id)?
    } else {
        thread(&human, thread_id, false)?
    };
    if !removing {
        retained(&conversation, req.now)?;
    }
    let key = conversation["key"].as_str().ok_or_else(Failure::internal)?;
    let body = match (&phase, parts.as_slice()) {
        (
            Phase::Prepare | Phase::BeginHold | Phase::Abort | Phase::Commit { .. },
            [_, "conversations", _, "attachments", "attach"],
        ) => {
            if conversation["cancelled"] != 0 {
                return Err(hidden());
            }
            let input: Input = op.parse()?;
            let id = input
                .id
                .as_deref()
                .ok_or_else(|| Failure::bad_request("missing attachment id"))?;
            validate_id(id)?;
            validate_id(&input.source_project)?;
            if !crate::workspace_artifacts::id_valid(&input.artifact) {
                return Err(hidden());
            }
            let sequence = if let Some(message) = &input.message {
                validate_id(message)?;
                let event = op.query("SELECT r.seq FROM deployment_conversation_receipts r JOIN deployment_conversation_events e ON e.thread=r.thread AND e.seq=r.seq WHERE r.thread=?1 AND r.id=?2",
                    &[json!(key),json!(message)])?.pop().ok_or_else(hidden)?;
                Some(event["seq"].as_i64().ok_or_else(Failure::internal)?)
            } else {
                None
            };
            let existing = load(db, key, id)?;
            if let Some(row) = &existing
                && (row["detached"] != 0
                    || row["source_project"] != input.source_project
                    || row["artifact"] != input.artifact
                    || row["message"] != json!(input.message))
            {
                return Err(Failure::new(409, "attachment id already used"));
            }
            if matches!(phase, Phase::Abort) {
                op.query("UPDATE deployment_conversation_attachments SET detached=1,revision=revision+1,prepared_until=NULL,
                    release_at=CASE retained WHEN 1 THEN ?3 END WHERE conversation=?1 AND id=?2 AND sha256 IS NULL AND detached=0",
                    &[json!(key),json!(id),json!(req.now)])?;
                return Ok(Reply {
                    status: 200,
                    body: json!({}),
                });
            }
            if existing.as_ref().is_some_and(|row| {
                row["sha256"].is_null()
                    && row["prepared_until"]
                        .as_i64()
                        .is_none_or(|deadline| deadline <= req.now)
            }) {
                return Err(Failure::new(
                    409,
                    "attachment preparation expired; use a new id",
                ));
            }
            if matches!(phase, Phase::BeginHold) {
                let row = existing.ok_or_else(hidden)?;
                if row["sha256"].is_null() {
                    op.query("UPDATE deployment_conversation_attachments SET retained=1 WHERE conversation=?1 AND id=?2",
                        &[json!(key),json!(id)])?;
                }
                return Ok(Reply {
                    status: 200,
                    body: json!({"committed":!row["sha256"].is_null()}),
                });
            }
            if let Phase::Commit { metadata, retained } = &phase {
                let hash = digest(metadata)?;
                if metadata["id"] != input.artifact {
                    return Err(hidden());
                }
                let row = existing.ok_or_else(hidden)?;
                if row["sha256"].is_null() {
                    if row["retained"] != i64::from(*retained) {
                        return Err(Failure::new(409, "attachment preparation changed; retry"));
                    }
                    op.consume_event()?;
                    let sensitive = metadata["media"]["sensitive"].as_bool().map(i64::from);
                    op.query("UPDATE deployment_conversation_attachments SET sha256=?3,media_type=?4,size_bytes=?5,sensitive=?6,prepared_until=NULL WHERE conversation=?1 AND id=?2",
                        &[json!(key),json!(id),json!(hash),metadata["media_type"].clone(),metadata["size"].clone(),json!(sensitive)])?;
                } else if row["sha256"] != hash {
                    return Err(hidden());
                }
                json!({"id":id,"source_project":input.source_project,"artifact":input.artifact,
                    "sha256":hash,"revision":row["revision"],"model_access":"none","message":input.message})
            } else {
                if existing.is_none() {
                    let rows = op.query("INSERT INTO deployment_conversation_attachments
                        (conversation,id,source_project,artifact,owner,message,sequence,prepared_until)
                        SELECT ?1,?2,?3,?4,?5,?6,?7,?8 WHERE
                        (SELECT count(*) FROM deployment_conversation_attachments WHERE conversation=?1 AND detached=0)<?9
                        AND (SELECT count(*) FROM deployment_conversation_attachments WHERE conversation=?1)<?10
                        RETURNING id", &[json!(key),json!(id),json!(input.source_project),json!(input.artifact),
                            json!(owner),json!(input.message),json!(sequence),json!(req.now+PREPARE_SECONDS),json!(MAX_ATTACHMENTS),json!(MAX_HISTORY)])?;
                    if rows.is_empty() {
                        return Err(Failure::new(409, "attachment inventory is full"));
                    }
                }
                json!({"conversation":key,"id":id,"source_project":input.source_project,
                    "artifact":input.artifact,"principal":request.principal,"valid_until":request.valid_until,
                    "operator":request.operator,"human":owner,"committed":existing.as_ref().is_some_and(|row|!row["sha256"].is_null()),
                    "retained":existing.as_ref().is_some_and(|row|row["retained"]==1)})
            }
        }
        (Phase::List, [_, "conversations", _, "attachments", "list"]) => {
            let _: Empty = op.parse()?;
            let rows = op.query(
                "SELECT id,source_project,artifact,sha256,revision,message
                FROM deployment_conversation_attachments WHERE conversation=?1 AND detached=0
                AND sha256 IS NOT NULL ORDER BY id",
                &[json!(key)],
            )?;
            json!({"attachments":rows,"principal":request.principal,"valid_until":request.valid_until,
                "operator":request.operator,"human":owner})
        }
        (Phase::Inspect, [_, "conversations", _, "attachments", id, "inspect"]) => {
            let _: Empty = op.parse()?;
            let row = load(db, key, id)?
                .filter(|row| row["detached"] == 0 && !row["sha256"].is_null())
                .ok_or_else(hidden)?;
            json!({"attachments":[row],"principal":request.principal,"valid_until":request.valid_until,
                "operator":request.operator,"human":owner})
        }
        (Phase::Detach | Phase::Reconcile, [_, "conversations", _, "attachments", id, _])
            if removing =>
        {
            validate_id(id)?;
            let existing = load(db, key, id)?;
            if matches!(phase, Phase::Reconcile) {
                let input: Input = op.parse()?;
                validate_id(&input.source_project)?;
                if !crate::workspace_artifacts::id_valid(&input.artifact)
                    || input
                        .id
                        .as_deref()
                        .is_some_and(|candidate| candidate != *id)
                {
                    return Err(hidden());
                }
                if let Some(row) = &existing {
                    if row["source_project"] != input.source_project
                        || row["artifact"] != input.artifact
                    {
                        return Err(hidden());
                    }
                    if !row["sha256"].is_null() && row["detached"] == 0 {
                        return Ok(Reply {
                            status: 200,
                            body: json!({"id":id,"detached":0}),
                        });
                    }
                } else {
                    op.consume_event()?;
                    let count = op.query("INSERT INTO deployment_conversation_attachments
                        (conversation,id,source_project,artifact,owner,detached)
                        SELECT ?1,?2,?3,?4,?5,1 WHERE
                        (SELECT count(*) FROM deployment_conversation_attachments WHERE conversation=?1)<?6
                         RETURNING id",
                        &[json!(key),json!(id),json!(input.source_project),json!(input.artifact),json!(owner),json!(MAX_HISTORY)])?;
                    if count.is_empty() {
                        return Err(Failure::new(409, "attachment inventory is full"));
                    }
                }
            } else {
                let _: Empty = op.parse()?;
                if existing.is_none() {
                    return Err(hidden());
                }
            }
            if existing.is_some_and(|row| row["detached"] == 0) {
                op.consume_event()?;
                op.query("UPDATE deployment_conversation_attachments SET detached=1,revision=revision+1,prepared_until=NULL,release_at=CASE retained WHEN 1 THEN ?3 END
                    WHERE conversation=?1 AND id=?2", &[json!(key),json!(id),json!(req.now)])?;
            }
            op.query("DELETE FROM deployment_attachment_model_grants WHERE conversation=?1 AND attachment=?2",
                &[json!(key),json!(id)])?;
            json!({"id":id,"detached":1})
        }
        _ => return Err(hidden()),
    };
    Ok(Reply { status: 200, body })
}

/// Checks deployment retention state independently of the caller's read permissions.
pub fn protects_source(
    db: &dyn Db,
    source_project: &str,
    artifact: &str,
    now: i64,
) -> Result<bool, Failure> {
    validate_id(source_project)?;
    if !crate::workspace_artifacts::id_valid(artifact) {
        return Err(Failure::bad_request("invalid artifact id"));
    }
    Ok(!query(
        db,
        "SELECT 1 FROM deployment_conversation_attachments a
         JOIN deployment_conversations c ON c.key=a.conversation
         WHERE a.source_project=?1 AND a.artifact=?2 AND a.detached=0
           AND c.purged=0 AND c.expires_at>?3
           AND (a.sha256 IS NOT NULL OR a.prepared_until>?3)
         LIMIT 1",
        &[json!(source_project), json!(artifact), json!(now)],
    )?
    .is_empty())
}

#[derive(Serialize, Deserialize)]
pub struct SourceObservation {
    pub protected: bool,
    pub revision: i64,
}

pub fn observe_source(
    db: &dyn Db,
    project: &str,
    artifact: &str,
    now: i64,
) -> Result<SourceObservation, Failure> {
    let protected = protects_source(db, project, artifact, now)?;
    let revision = query(
        db,
        "SELECT revision FROM deployment_attachment_source_epochs WHERE project=?1 AND artifact=?2",
        &[json!(project), json!(artifact)],
    )?
    .pop()
    .and_then(|row| row["revision"].as_i64())
    .unwrap_or(0);
    Ok(SourceObservation {
        protected,
        revision,
    })
}

pub fn due(db: &dyn Db, now: i64) -> Result<Vec<Release>, Failure> {
    query(db, "UPDATE deployment_conversation_attachments SET detached=1,revision=revision+1,prepared_until=NULL,
         release_at=CASE retained WHEN 1 THEN ?1 END WHERE (conversation,id) IN
         (SELECT conversation,id FROM deployment_conversation_attachments WHERE detached=0 AND
         (prepared_until<=?1 OR conversation IN
            (SELECT key FROM deployment_conversations WHERE expires_at<=?1 OR purged=1))
          ORDER BY conversation,id LIMIT 64)",
         &[json!(now)])?;
    query(db,"DELETE FROM deployment_attachment_model_grants WHERE EXISTS
        (SELECT 1 FROM deployment_conversation_attachments a WHERE a.conversation=deployment_attachment_model_grants.conversation
         AND a.id=deployment_attachment_model_grants.attachment AND a.detached=1)", &[])?;
    query(
        db,
        "UPDATE deployment_conversation_attachments SET release_at=?2 WHERE (conversation,id) IN
        (SELECT conversation,id FROM deployment_conversation_attachments WHERE release_at<=?1
         ORDER BY release_at,conversation,id LIMIT 16)
        RETURNING conversation,id,source_project,artifact",
        &[json!(now), json!(now + 60)],
    )?
    .into_iter()
    .map(|row| serde_json::from_value(row).map_err(|_| Failure::internal()))
    .collect()
}

pub fn acknowledge(db: &dyn Db, item: &Release) -> Result<(), Failure> {
    query(
        db,
        "UPDATE deployment_conversation_attachments SET release_at=NULL
        WHERE conversation=?1 AND id=?2 AND source_project=?3 AND artifact=?4 AND detached=1",
        &[
            json!(item.conversation),
            json!(item.id),
            json!(item.source_project),
            json!(item.artifact),
        ],
    )?;
    Ok(())
}

pub fn deadline(db: &dyn Db) -> Result<Option<i64>, Failure> {
    Ok(query(
        db,
        "SELECT min(deadline) AS deadline FROM
        (SELECT min(release_at) AS deadline FROM deployment_conversation_attachments
         UNION ALL SELECT min(prepared_until) FROM deployment_conversation_attachments WHERE detached=0
         UNION ALL SELECT min(c.expires_at) AS deadline FROM deployment_conversations c
           WHERE EXISTS (SELECT 1 FROM deployment_conversation_attachments a
                         WHERE a.conversation=c.key AND a.detached=0))",
        &[],
    )?
    .first()
    .and_then(|row| row["deadline"].as_i64()))
}

pub fn release_source(db: &dyn Db, item: &Release) -> Result<(), Failure> {
    query(db,"INSERT INTO artifact_source_holds(artifact,destination,key,state)
        VALUES (?1,?2,?3,'released') ON CONFLICT(artifact,destination,key) DO UPDATE SET state='released'",
        &[json!(item.artifact),json!(DESTINATION),json!(item.key())])?;
    Ok(())
}

fn text(row: &Value, field: &str) -> Result<String, Failure> {
    row[field]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(Failure::internal)
}

fn source_request(
    auth: &Value,
    method: &str,
    route: String,
    body: Vec<u8>,
    now: i64,
) -> Result<Request, Failure> {
    Ok(Request {
        method: method.into(),
        route,
        body,
        principal: text(auth, "principal")?,
        event_id: String::new(),
        valid_until: auth["valid_until"].as_i64().ok_or_else(Failure::internal)?,
        now,
        operator: text(auth, "operator")?,
    })
}

async fn catalog<F, Fut>(
    dispatch: &mut F,
    auth: &Value,
    project: &str,
    artifact: &str,
    permission: &str,
    now: i64,
) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: std::future::Future<Output = Result<Reply, Failure>>,
{
    let request = source_request(
        auth,
        "GET",
        format!("/_artifact-links/source/{artifact}/{permission}"),
        vec![],
        now,
    )?;
    let human = text(auth, "human")?;
    if human != request.principal {
        let mut checked = request.clone();
        checked.principal = human;
        dispatch(Step::Project {
            project: project.into(),
            request: checked,
        })
        .await?;
    }
    dispatch(Step::Project {
        project: project.into(),
        request,
    })
    .await
}

pub async fn coordinate<F, Fut>(req: &PasskeyRequest, mut dispatch: F) -> Result<Reply, Failure>
where
    F: FnMut(Step) -> Fut,
    Fut: std::future::Future<Output = Result<Reply, Failure>>,
{
    let action = req.route.rsplit('/').next().ok_or_else(hidden)?;
    match action {
        "attach" => {
            let auth = dispatch(Step::Deployment(Phase::Prepare)).await?.body;
            let item: Release =
                serde_json::from_value(auth.clone()).map_err(|_| Failure::internal())?;
            let result = async {
                let mut metadata = catalog(
                    &mut dispatch,
                    &auth,
                    &item.source_project,
                    &item.artifact,
                    "read",
                    req.now,
                )
                .await?
                .body;
                let mut retained = auth["retained"] == true;
                if auth["committed"] != true {
                    match catalog(
                        &mut dispatch,
                        &auth,
                        &item.source_project,
                        &item.artifact,
                        "link",
                        req.now,
                    )
                    .await
                    {
                        Ok(_) => {
                            let begin = dispatch(Step::Deployment(Phase::BeginHold)).await?;
                            if begin.body["committed"] != true {
                                let request = source_request(
                                    &auth,
                                    "POST",
                                    "/_artifact-links/conversation-hold/reserve".into(),
                                    item.body(),
                                    req.now,
                                )?;
                                metadata = dispatch(Step::Project {
                                    project: item.source_project,
                                    request,
                                })
                                .await?
                                .body;
                                retained = true;
                            }
                        }
                        Err(error) if matches!(error.status, 403 | 404) && !retained => {}
                        Err(error) => return Err(error),
                    }
                }
                dispatch(Step::Deployment(Phase::Commit { metadata, retained })).await
            }
            .await;
            if result
                .as_ref()
                .is_err_and(|error| matches!(error.status, 403 | 404 | 409 | 410))
            {
                let _ = dispatch(Step::Deployment(Phase::Abort)).await;
            }
            result
        }

        "list" | "inspect" => {
            let phase = if action == "list" {
                Phase::List
            } else {
                Phase::Inspect
            };
            let auth = dispatch(Step::Deployment(phase.clone())).await?.body;
            let rows = auth["attachments"]
                .as_array()
                .ok_or_else(Failure::internal)?;
            let mut visible = Vec::new();
            for row in rows {
                let artifact = text(row, "artifact")?;
                match catalog(
                    &mut dispatch,
                    &auth,
                    &text(row, "source_project")?,
                    &artifact,
                    "read",
                    req.now,
                )
                .await
                {
                    Ok(metadata)
                        if digest(&metadata.body).ok().as_deref() == row["sha256"].as_str() =>
                    {
                        visible.push(json!({"id":row["id"],"source_project":row["source_project"],
                            "artifact":artifact,"sha256":row["sha256"],"revision":row["revision"],
                            "message":row["message"],"model_access":"none","media_type":metadata.body["media_type"],
                            "size":metadata.body["size"],"url":metadata.body["url"],"metadata":metadata.body}));
                    }
                    Ok(_) => {}
                    Err(failure) if matches!(failure.status, 403 | 404 | 410) => {}
                    Err(failure) => return Err(failure),
                }
            }
            if !visible.is_empty()
                && dispatch(Step::Deployment(phase)).await?.body["attachments"]
                    != auth["attachments"]
            {
                return Err(Failure::new(409, "attachment list changed; retry"));
            }
            let body = if action == "inspect" {
                visible.pop().ok_or_else(hidden)?
            } else {
                json!({"attachments":visible})
            };
            Ok(Reply { status: 200, body })
        }
        "detach" => dispatch(Step::Deployment(Phase::Detach)).await,
        "reconcile" => dispatch(Step::Deployment(Phase::Reconcile)).await,
        _ => Err(hidden()),
    }
}

pub fn model_bytes_policy(
    metadata: &Value,
    binding: &super::iam_attachment_models::ModelRead,
) -> Result<usize, Failure> {
    let size = metadata["size"].as_u64().ok_or_else(hidden)?;
    if metadata["media_type"] != "text/plain"
        || metadata["sha256"] != binding.sha256
        || metadata["kind"] != "archive_upload"
        || size == 0
        || size > super::iam_attachment_models::MAX_MODEL_ATTACHMENT_BYTES as u64
        || metadata["media"]["sensitive"] != false
    {
        return Err(hidden());
    }
    Ok(size as usize)
}

pub fn model_reply(
    req: &PasskeyRequest,
    binding: &super::iam_attachment_models::ModelRead,
    bytes: Vec<u8>,
    size: usize,
) -> Result<Value, Failure> {
    if bytes.len() != size || hex::encode(Sha256::digest(&bytes)) != binding.sha256 {
        return Err(hidden());
    }
    let text = String::from_utf8(bytes).map_err(|_| hidden())?;
    if text
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\n' | '\r' | '\t'))
    {
        return Err(hidden());
    }
    let input: Value = serde_json::from_slice(&req.body).map_err(|_| hidden())?;
    Ok(json!({"attachment":input["attachment"],"digest":binding.sha256,"text":text}))
}

pub fn decode_model_bytes(value: &Value) -> Result<Vec<u8>, Failure> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let encoded = value["data"].as_str().ok_or_else(hidden)?;
    if encoded.len() > super::iam_attachment_models::MAX_MODEL_ATTACHMENT_BYTES.div_ceil(3) * 4 {
        return Err(hidden());
    }
    STANDARD.decode(encoded).map_err(|_| hidden())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::rdf_validation_tests::Sqlite;
    use rusqlite::Connection;

    #[test]
    fn maintenance_fences_only_authorized_source_attempts_and_retries_exact_release() {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch(crate::DEPLOYMENT_MIGRATION).unwrap();
        db.0.execute_batch(
            "PRAGMA foreign_keys=OFF;
             INSERT INTO deployment_conversations
               (key,id,origin,generation,human,agent,expires_at,retention_seconds)
             VALUES ('thread','thread','fixture',1,'human','agent',100,60);
             INSERT INTO deployment_conversation_attachments
               (conversation,id,source_project,artifact,owner,retained,prepared_until)
             VALUES
               ('thread','read-only','unrelated','a','human',0,20),
               ('thread','reserved','source','b','human',1,20),
               ('thread','fresh','source','c','human',1,100);",
        )
        .unwrap();
        assert_eq!(deadline(&db).unwrap(), Some(20));
        let release = due(&db, 20).unwrap();
        assert_eq!(release.len(), 1);
        assert_eq!(release[0].artifact, "b");
        assert_eq!(
            load(&db, "thread", "read-only").unwrap().unwrap()["detached"],
            1
        );
        assert_eq!(
            load(&db, "thread", "reserved").unwrap().unwrap()["detached"],
            1
        );
        assert_eq!(
            load(&db, "thread", "fresh").unwrap().unwrap()["detached"],
            0
        );
        assert!(due(&db, 79).unwrap().is_empty());
        let repeated = due(&db, 80).unwrap();
        assert_eq!(repeated[0].key(), release[0].key());
        acknowledge(&db, &repeated[0]).unwrap();
        assert_eq!(deadline(&db).unwrap(), Some(100));
        assert_eq!(due(&db, 100).unwrap()[0].artifact, "c");
    }
}

pub fn retirement_fence(
    db: &dyn Db,
    project: &str,
    artifacts: &[String],
    operation: &str,
    action: &str,
) -> Result<(), Failure> {
    validate_id(project)?;
    if !crate::workspace_artifacts::id_valid(operation)
        || artifacts.is_empty()
        || artifacts.len() > 128
        || artifacts
            .iter()
            .any(|id| !crate::workspace_artifacts::id_valid(id))
    {
        return Err(Failure::bad_request("invalid chat retirement fence"));
    }
    let ids = json!(json!(artifacts).to_string());
    let args = [json!(project), json!(operation), ids];
    match action {
        "seal" => {
            let row=query(db,
                "INSERT INTO deployment_attachment_retirement_fences(project,artifact,operation,expires_at)
                 SELECT ?1,value,?2,NULL FROM json_each(?3)
                 WHERE NOT EXISTS (SELECT 1 FROM deployment_attachment_retirement_closed
                    WHERE project=?1 AND operation=?2)
                   AND NOT EXISTS (SELECT 1 FROM deployment_attachment_retirement_fences
                    WHERE project=?1 AND artifact IN (SELECT value FROM json_each(?3)) AND operation<>?2)
                 ON CONFLICT(project,artifact) DO UPDATE SET expires_at=NULL
                 RETURNING artifact",&args)?;
            if row.len() != artifacts.len() {
                return Err(Failure::new(409, "chat retirement fence changed"));
            }
        }
        "release" => {
            query(
                db,
                "INSERT INTO deployment_attachment_retirement_closed VALUES(?1,?2) ON CONFLICT DO NOTHING",
                &args[..2],
            )?;
            query(db,"DELETE FROM deployment_attachment_retirement_fences
                WHERE project=?1 AND operation=?2 AND artifact IN (SELECT value FROM json_each(?3))",&args)?;
        }
        _ => return Err(Failure::bad_request("invalid chat retirement fence action")),
    }
    Ok(())
}
