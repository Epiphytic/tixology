use super::*;
use tixology_domain::iam_attachment_delegations as delegation;
use tixology_domain::{
    PasskeyRequest, Reply, iam_attachment_models as model, iam_conversation_attachments as core,
};

#[derive(Serialize, Deserialize)]
pub(super) enum Command {
    Attachment(core::Phase),
    BeginModel,
    CheckModel,
}

fn request(path: &str, body: &impl Serialize) -> Result<Request> {
    Request::new_with_init(
        &format!("https://project.internal{path}"),
        RequestInit::new()
            .with_method(Method::Post)
            .with_body(Some(serde_json::to_string(body)?.into())),
    )
}

fn unavailable() -> Failure {
    Failure {
        status: 503,
        body: serde_json::json!({"error":"attachment storage unavailable"}),
    }
}

fn hidden() -> Failure {
    Failure {
        status: 404,
        body: serde_json::json!({"error":"attachment not found"}),
    }
}

async fn reply(mut response: Response) -> std::result::Result<Reply, Failure> {
    let status = response.status_code();
    let body = response.json().await.map_err(|_| unavailable())?;
    if status < 400 {
        Ok(Reply { status, body })
    } else {
        Err(Failure { status, body })
    }
}

pub(super) async fn retirement_fence(
    env: &Env,
    project: &str,
    artifacts: &[String],
    operation: &str,
    action: &str,
) -> std::result::Result<Reply, Failure> {
    let internal = request(
        "/attachment-retirement-fence",
        &(project, artifacts, operation, action),
    )
    .map_err(|_| unavailable())?;
    reply(
        deployment_fetch(env, internal)
            .await
            .map_err(|_| unavailable())?,
    )
    .await
}

pub(super) async fn observe_source(
    env: &Env,
    project: &str,
    artifact: &str,
    now: i64,
) -> std::result::Result<core::SourceObservation, Failure> {
    let internal = request("/attachment-source-protection", &(project, artifact, now))
        .map_err(|_| unavailable())?;
    let response = deployment_fetch(env, internal)
        .await
        .map_err(|_| unavailable())?;
    serde_json::from_value(reply(response).await?.body).map_err(|_| unavailable())
}

async fn command(
    env: &Env,
    caller: &PasskeyRequest,
    action: Command,
) -> std::result::Result<Reply, Failure> {
    let internal =
        request("/attachment-operation", &(caller, action)).map_err(|_| unavailable())?;
    reply(
        deployment_fetch(env, internal)
            .await
            .map_err(|_| unavailable())?,
    )
    .await
}

async fn source(
    env: &Env,
    origin: &str,
    project: &str,
    req: tixology_domain::Request,
) -> std::result::Result<Response, Failure> {
    if tixology_domain::is_human_home_project(project) {
        let access = deployment::HomeAccess {
            project: project.into(),
            principal: req.principal.clone(),
        };
        let check = request("/home-access", &access).map_err(|_| unavailable())?;
        let response = deployment_fetch(env, check)
            .await
            .map_err(|_| unavailable())?;
        if response.status_code() != 200 {
            reply(response).await?;
            return Err(unavailable());
        }
    }
    let envelope = AuthenticatedRequest {
        project: project.into(),
        project_url: format!("{origin}/projects/{project}"),
        method: req.method,
        route: req.route,
        body: req.body,
        principal: req.principal,
        event_id: req.event_id,
        valid_until: req.valid_until,
        session_signature: None,
        mechanism: Some(CredentialMechanism::Nostr),
        evidence: None,
        credential_expires_at: None,
        operator: req.operator,
        upgrade: false,
        iam_source: None,
        #[cfg(feature = "storage-probe")]
        probe: false,
        #[cfg(feature = "storage-probe")]
        fail_alarm: false,
    };
    let result: Result<Response> = async {
        env.durable_object("PROJECTS")?
            .id_from_name(project)?
            .get_stub()?
            .fetch_with_request(request("/", &envelope)?)
            .await
    }
    .await;
    result.map_err(|_| unavailable())
}

async fn model_read(
    env: &Env,
    caller: &PasskeyRequest,
    operator: &str,
) -> std::result::Result<Reply, Failure> {
    let binding: model::ModelRead =
        serde_json::from_value(command(env, caller, Command::BeginModel).await?.body)
            .map_err(|_| unavailable())?;
    let request = |route| tixology_domain::Request {
        method: "GET".into(),
        route,
        body: vec![],
        principal: binding.human.clone(),
        event_id: String::new(),
        valid_until: caller.now + 5,
        now: caller.now,
        operator: operator.into(),
    };
    let read_metadata = |principal: String| {
        let mut request = request(format!(
            "/_artifact-links/source/{}/model",
            binding.artifact
        ));
        request.principal = principal;
        let binding = &binding;
        async move {
            let metadata =
                reply(source(env, &caller.origin, &binding.source_project, request).await?)
                    .await?
                    .body;
            Ok((
                core::model_bytes_policy(&metadata, binding)?,
                metadata["streamed"].as_bool().unwrap_or(false),
            ))
        }
    };
    let storage = read_metadata(binding.human.clone()).await?;
    if binding.device != binding.human && read_metadata(binding.device.clone()).await? != storage {
        return Err(hidden());
    }
    let bytes = if storage.1 {
        let mut response = source(
            env,
            &caller.origin,
            &binding.source_project,
            request(format!("/artifacts/{}/chunks/0", binding.artifact)),
        )
        .await?;
        if response.status_code() != 200 {
            return reply(response).await;
        }
        response.bytes().await.map_err(|_| unavailable())?
    } else {
        let value = reply(
            source(
                env,
                &caller.origin,
                &binding.source_project,
                request(format!("/artifacts/{}/bytes", binding.artifact)),
            )
            .await?,
        )
        .await?
        .body;
        core::decode_model_bytes(&value)?
    };
    if read_metadata(binding.human.clone()).await? != storage
        || (binding.device != binding.human
            && read_metadata(binding.device.clone()).await? != storage)
    {
        return Err(hidden());
    }
    let current: model::ModelRead =
        serde_json::from_value(command(env, caller, Command::CheckModel).await?.body)
            .map_err(|_| unavailable())?;
    if current != binding {
        return Err(hidden());
    }
    Ok(Reply {
        status: 200,
        body: core::model_reply(caller, &binding, bytes, storage.0)?,
    })
}

pub(super) async fn dispatch(
    env: &Env,
    caller: &PasskeyRequest,
    operator: &str,
) -> Result<Response> {
    let result = if caller.route.ends_with("/attachment-model/read") {
        model_read(env, caller, operator).await
    } else {
        core::coordinate(caller, |step| async move {
            match step {
                core::Step::Deployment(phase) => {
                    command(env, caller, Command::Attachment(phase)).await
                }
                core::Step::Project { project, request } => {
                    reply(source(env, &caller.origin, &project, request).await?).await
                }
            }
        })
        .await
    };
    let mut response = match result {
        Ok(reply) => Response::from_json(&reply.body)?.with_status(reply.status),
        Err(error) => failure_response(error)?,
    };
    response
        .headers_mut()
        .set("cache-control", "private, no-store")?;
    Ok(response)
}

impl Project {
    pub(super) async fn attachment_retirement_fence(&self, mut req: Request) -> Result<Response> {
        if req.method() != Method::Post
            || cold_root(&self.env)?.is_none()
            || self.state.id()
                != self
                    .env
                    .durable_object("PROJECTS")?
                    .id_from_name(DEPLOYMENT_OBJECT)?
        {
            return error_response("route not found", 404);
        }
        let (project, artifacts, operation, action): (String, Vec<String>, String, String) =
            req.json().await?;
        let _order = self.transaction_order.lock().await;
        let sql = self.storage.sql();
        sql.exec(tixology_domain::DEPLOYMENT_MIGRATION, None)?;
        match core::retirement_fence(&Sqlite(&sql), &project, &artifacts, &operation, &action) {
            Ok(()) => Response::from_json(&serde_json::json!({})),
            Err(error) => Ok(Response::from_json(&error.body)?.with_status(error.status)),
        }
    }

    pub(super) async fn attachment_source_protection(&self, mut req: Request) -> Result<Response> {
        if req.method() != Method::Post
            || self.state.id()
                != self
                    .env
                    .durable_object("PROJECTS")?
                    .id_from_name(DEPLOYMENT_OBJECT)?
        {
            return error_response("route not found", 404);
        }
        if cold_root(&self.env)?.is_none() {
            return error_response("deployment authority unavailable", 503);
        }
        let (project, artifact, now): (String, String, i64) = req.json().await?;
        let _order = self.transaction_order.lock().await;
        let sql = self.storage.sql();
        sql.exec(tixology_domain::DEPLOYMENT_MIGRATION, None)?;
        match core::observe_source(&Sqlite(&sql), &project, &artifact, now.min(unix_seconds())) {
            Ok(protected) => Response::from_json(&protected),
            Err(error) => Ok(Response::from_json(&error.body)?.with_status(error.status)),
        }
    }

    pub(super) async fn attachment_operation(&self, mut req: Request) -> Result<Response> {
        let Some(root) = cold_root(&self.env)? else {
            return error_response("route not found", 404);
        };
        if self.state.id()
            != self
                .env
                .durable_object("PROJECTS")?
                .id_from_name(DEPLOYMENT_OBJECT)?
        {
            return error_response("route not found", 404);
        }
        let (mut caller, action): (PasskeyRequest, Command) = req.json().await?;
        let _order = self.transaction_order.lock().await;
        caller.now = unix_seconds();
        let sql = self.storage.sql();
        let outcome = std::cell::RefCell::new(None);
        let deadline = std::cell::Cell::new(None);
        let transaction = transaction_sync(&self.storage, || {
            sql.exec(tixology_domain::DEPLOYMENT_MIGRATION, None)?;
            sql.exec(tixology_domain::PASSKEY_MIGRATION, None)?;
            let db = Sqlite(&sql);
            let result = match &action {
                Command::Attachment(phase) => {
                    core::phase(&db, &caller, &root, phase.clone()).map(|v| v.body)
                }
                Command::BeginModel => {
                    model::begin_model_read(&db, &caller, &root).map(|v| serde_json::json!(v))
                }
                Command::CheckModel => {
                    model::authorize_model_read(&db, &caller, &root).map(|v| serde_json::json!(v))
                }
            };
            let accepted = result.is_ok();
            outcome.replace(Some(result));
            if !accepted {
                return Err(Error::from("attachment operation denied"));
            }
            deadline.set(core::deadline(&db).map_err(database_error)?);
            Ok(())
        });
        match outcome.into_inner() {
            Some(Ok(body)) => {
                transaction?;
                rearm(&self.storage, deadline.get(), None, None).await?;
                Response::from_json(&body)
            }
            Some(Err(failure)) => failure_response(failure),
            None => {
                transaction?;
                error_response("attachment storage unavailable", 503)
            }
        }
    }

    pub(super) async fn attachment_release_source(&self, mut req: Request) -> Result<Response> {
        let item: core::Release = req.json().await?;
        if self.state.id()
            != self
                .env
                .durable_object("PROJECTS")?
                .id_from_name(&item.source_project)?
        {
            return error_response("route not found", 404);
        }
        let _order = self.transaction_order.lock().await;
        let sql = self.storage.sql();
        self.initialize(&sql)?;
        let db = Sqlite(&sql);
        transaction_sync(&self.storage, || {
            core::release_source(&db, &item).map_err(database_error)
        })?;
        rearm(
            &self.storage,
            project_deadline(&db, self.compaction_wake_floor())?,
            self.next_watch_deadline(),
            self.mirror_interval(),
        )
        .await?;
        Response::from_json(&serde_json::json!({}))
    }

    pub(super) async fn attachment_alarm(&self) -> Result<Response> {
        let sql = self.storage.sql();
        let db = Sqlite(&sql);
        let items = std::cell::RefCell::new(Vec::new());
        {
            let _order = self.transaction_order.lock().await;
            transaction_sync(&self.storage, || {
                sql.exec(tixology_domain::DEPLOYMENT_MIGRATION, None)?;
                items.replace(core::due(&db, unix_seconds()).map_err(database_error)?);
                Ok(())
            })?;
            rearm(
                &self.storage,
                core::deadline(&db).map_err(database_error)?,
                None,
                None,
            )
            .await?;
        }
        for item in items.into_inner() {
            let outcome: Result<Response> = async {
                self.env
                    .durable_object("PROJECTS")?
                    .id_from_name(&item.source_project)?
                    .get_stub()?
                    .fetch_with_request(request("/attachment-release-source", &item)?)
                    .await
            }
            .await;
            if outcome.is_ok_and(|response| response.status_code() == 200) {
                let _order = self.transaction_order.lock().await;
                transaction_sync(&self.storage, || {
                    core::acknowledge(&db, &item).map_err(database_error)
                })?;
            } else {
                console_error!(
                    "conversation attachment release deferred for project {}",
                    item.source_project
                );
            }
        }
        let _order = self.transaction_order.lock().await;
        rearm(
            &self.storage,
            core::deadline(&db).map_err(database_error)?,
            None,
            None,
        )
        .await?;
        Response::from_json(&serde_json::json!({}))
    }
}

pub(super) async fn dispatch_delegation(
    env: &Env,
    origin: &str,
    payload: &AuthenticatedRequest,
) -> Result<Response> {
    let req = payload.to_domain(unix_seconds());
    let result = delegation::coordinate(&req, |step| async move {
        match step {
            delegation::Step::Authority(phase) => {
                let internal = request(
                    "/attachment-delegation-operation",
                    &(origin, payload, phase),
                )
                .map_err(|_| unavailable())?;
                reply(
                    deployment_fetch(env, internal)
                        .await
                        .map_err(|_| unavailable())?,
                )
                .await
            }
            delegation::Step::Project(request) => {
                reply(source(env, origin, &payload.project, request).await?).await
            }
        }
    })
    .await;
    let mut response = match result {
        Ok(reply) => Response::from_json(&reply.body)?.with_status(reply.status),
        Err(failure) => failure_response(failure)?,
    };
    response
        .headers_mut()
        .set("cache-control", "private, no-store")?;
    Ok(response)
}

impl Project {
    pub(super) async fn attachment_delegation_operation(
        &self,
        mut req: Request,
    ) -> Result<Response> {
        let Some(root) = cold_root(&self.env)? else {
            return error_response("route not found", 404);
        };
        if self.state.id()
            != self
                .env
                .durable_object("PROJECTS")?
                .id_from_name(DEPLOYMENT_OBJECT)?
        {
            return error_response("route not found", 404);
        }
        let (origin, input, phase): (String, AuthenticatedRequest, delegation::Phase) =
            req.json().await?;
        if input.mechanism() != CredentialMechanism::Nostr {
            return error_response("permission denied", 403);
        }
        let _order = self.transaction_order.lock().await;
        let sql = self.storage.sql();
        let outcome = std::cell::RefCell::new(None);
        let deadline = std::cell::Cell::new(None);
        let transaction = transaction_sync(&self.storage, || {
            sql.exec(tixology_domain::DEPLOYMENT_MIGRATION, None)?;
            let db = Sqlite(&sql);
            let result = delegation::phase(
                &db,
                &input.to_domain(unix_seconds()),
                &root,
                &origin,
                &input.project,
                phase.clone(),
            );
            let accepted = result.is_ok();
            outcome.replace(Some(result));
            if !accepted {
                return Err(Error::from("attachment delegation denied"));
            }
            deadline.set(core::deadline(&db).map_err(database_error)?);
            Ok(())
        });
        match outcome.into_inner() {
            Some(Ok(reply)) => {
                transaction?;
                rearm(&self.storage, deadline.get(), None, None).await?;
                Response::from_json(&reply.body)
            }
            Some(Err(failure)) => failure_response(failure),
            None => {
                transaction?;
                error_response("attachment storage unavailable", 503)
            }
        }
    }
}
