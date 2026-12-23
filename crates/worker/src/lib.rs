use std::{
    cell::{Cell, OnceCell, RefCell},
    rc::Rc,
};

use futures_util::{StreamExt, lock::Mutex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tixology::validate_id;
use tixology_domain::{
    Db, Failure, MIGRATIONS, PoolEvidence, SecretTransport, WatchEvent, WatchFilter,
    apply_deployment_page, authorize_deployment_bootstrap, dispatch_authenticated_project,
    drain_watch_events, is_nostr_principal, is_read_only, next_action_deadline, next_deadline,
    next_memory_deadline, next_rdf_stage_deadline, parse_root_recipient,
    pending_project_migrations, reap_action_evidence, reap_expired, reap_memory, reap_rdf_stages,
};
use tixology_identity::{CredentialMechanism, FederatedEvidence, JwtConfig, verify_http};
use wasm_bindgen::prelude::*;
use worker::*;

mod archive;
mod ci_read;
mod ci_upload;
mod conversation_attachments;
mod workspace_artifacts;
mod workspace_uploads;
use tixology_domain::{
    deployment_projection_pending,
    ticket_archive_compaction::{self, CompactionAttempt, CompactionBatch, UploadFailure},
};
use tixology_domain::{workspace_retirement as retirement, workspace_uploads as uploads};

mod deployment;
mod federation;
mod mirror;
mod relay;
use deployment::{AuthoritySnapshot, DEPLOYMENT_OBJECT, cold_root, deployment_fetch};

#[cfg(feature = "storage-probe")]
mod probe;

#[derive(Clone, Serialize, Deserialize)]
struct AuthenticatedRequest {
    project: String,
    project_url: String,
    method: String,
    route: String,
    body: Vec<u8>,
    principal: String,
    event_id: String,
    valid_until: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_signature: Option<String>,
    #[serde(default)]
    mechanism: Option<CredentialMechanism>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<PoolEvidence>,
    #[serde(default, rename = "jwt_expires_at", alias = "credential_expires_at")]
    credential_expires_at: Option<i64>,
    operator: String,
    upgrade: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    iam_source: Option<u32>,
    #[cfg(feature = "storage-probe")]
    probe: bool,
    #[cfg(feature = "storage-probe")]
    fail_alarm: bool,
}

impl AuthenticatedRequest {
    fn mechanism(&self) -> CredentialMechanism {
        self.mechanism.unwrap_or_else(|| {
            if self.principal.starts_with("jwt:") && self.credential_expires_at.is_some() {
                if is_read_only(&self.method, &self.route) {
                    CredentialMechanism::JwtBearer
                } else {
                    CredentialMechanism::JwtDpop
                }
            } else {
                CredentialMechanism::Nostr
            }
        })
    }

    fn to_domain(&self, now: i64) -> tixology_domain::Request {
        self.clone().into_domain(now)
    }

    fn into_domain(self, now: i64) -> tixology_domain::Request {
        tixology_domain::Request {
            method: self.method,
            route: self.route,
            body: self.body,
            principal: self.principal,
            event_id: self.event_id,
            valid_until: self.valid_until,
            now,
            operator: self.operator,
        }
    }
}

thread_local! {
    static JWT_CONFIG: OnceCell<std::result::Result<Option<JwtConfig>, ()>> =
        const { OnceCell::new() };
}

fn configured_jwt(env: &Env) -> std::result::Result<Option<JwtConfig>, ()> {
    federation::binding(env, "TIXOLOGY_JWT_CONFIG")?
        .as_deref()
        .map(JwtConfig::from_json)
        .transpose()
        .map_err(|_| ())
}

#[event(fetch)]
async fn fetch(request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let url = request.url()?;
    let path = url.path();
    let private_project = path
        .strip_prefix("/projects/")
        .and_then(|suffix| suffix.split_once('/'))
        .is_some_and(|(project, route)| {
            tixology_domain::is_human_home_project(project)
                || route.starts_with("workspace/mount/")
                || route.starts_with("agent-session/")
                || route == "artifact-retention"
                || route.starts_with("artifact-retention/")
        });
    if private_project
        || path
            .strip_prefix("/v1/deployment")
            .is_some_and(tixology_domain::iam_requests::is_private_route)
    {
        let response = match fetch_request(request, env).await {
            Ok(response) => response,
            Err(_) => error_response("private workspace unavailable", 503)?,
        };
        let headers = response.headers().clone();
        headers.set("Cache-Control", "private, no-store")?;
        return Ok(response.with_headers(headers));
    }
    if !tixology_domain::is_dashboard_web_target(path) {
        return fetch_request(request, env).await;
    }
    let response = if request.method() != Method::Post || url.query().is_some() {
        error_response("route not found", 404)?
    } else {
        match fetch_request(request, env).await {
            Ok(response) => response,
            Err(_) => error_response("dashboard service unavailable", 503)?,
        }
    };
    let headers = response.headers().clone();
    headers.set("Cache-Control", "no-store")?;
    headers.set("Referrer-Policy", "no-referrer")?;
    Ok(response.with_headers(headers))
}

async fn fetch_request(mut request: Request, env: Env) -> Result<Response> {
    let config = |key| {
        env.var(key)
            .ok()
            .map(|value| value.to_string())
            .filter(|value| !value.is_empty())
    };
    let root = match cold_root(&env) {
        Ok(root) => root,
        Err(_) => return error_response("invalid deployment authority configuration", 503),
    };
    let Some(origin) = config("TIXOLOGY_ORIGIN") else {
        return error_response("unauthorized", 401);
    };
    let operator = if root.is_some() {
        String::new()
    } else {
        let Some(operator) =
            config("TIXOLOGY_OPERATOR").filter(|operator| is_nostr_principal(operator))
        else {
            return error_response("unauthorized", 401);
        };
        operator
    };

    let parsed_origin = Url::parse(&origin).ok();
    if !parsed_origin.is_some_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !origin.ends_with('/')
    }) {
        return error_response("unauthorized", 401);
    }

    let request_url = request.inner().url();
    let target = request_url
        .split_once("://")
        .and_then(|(_, authority_and_target)| authority_and_target.split_once('/'))
        .map(|(_, target)| format!("/{target}"))
        .ok_or_else(|| Error::from("Missing request target"))?;
    let method = request.method().to_string();
    let limit = tixology_domain::request_body_limit(&method, &target);
    let body =
        match bounded_request_body(&mut request, limit, uploads::chunk_target(&method, &target))
            .await?
        {
            Ok(bytes) => bytes,
            Err(status) => return request_body_error(status),
        };
    if (root.is_some() || tixology_domain::iam_browser::artifact_target(&target))
        && method == "GET"
        && let Some((content_type, asset)) = tixology_domain::iam_browser::asset(&target)
    {
        let mut response = Response::ok(asset)?;
        let headers = response.headers_mut();
        headers.set("content-type", content_type)?;
        headers.set("content-security-policy", tixology_domain::iam_browser::CSP)?;
        headers.set("cache-control", "private, no-store")?;
        headers.set("referrer-policy", "no-referrer")?;
        headers.set("x-content-type-options", "nosniff")?;
        return Ok(response);
    }
    if target == "/passkeys" && method == "GET" {
        let mut response = Response::ok(tixology_domain::PASSKEY_ASSET)?;
        response
            .headers_mut()
            .set("content-type", "text/html; charset=utf-8")?;
        response
            .headers_mut()
            .set("content-security-policy", tixology_domain::PASSKEY_CSP)?;
        response.headers_mut().set("cache-control", "no-store")?;
        return Ok(response);
    }
    if let Some(route) = target.strip_prefix("/v1/passkeys/") {
        if request
            .headers()
            .get("origin")?
            .is_some_and(|value| value != origin)
        {
            return error_response("permission denied", 403);
        }
        if root.is_none() {
            let mode = Request::new("https://project.internal/authority-mode", Method::Get)?;
            let mut response = deployment_fetch(&env, mode).await?;
            if response.status_code() != 200 || response.json::<bool>().await? {
                return error_response("deployment authority unavailable", 503);
            }
        }
        let mut command = tixology_domain::PasskeyRequest {
            method,
            route: format!("/{route}"),
            body,
            origin,
            now: unix_seconds(),
            signed_account: None,
            session_authorization: None,
            session: None,
            client: request
                .cf()
                .and_then(|edge| edge.asn().map(|asn| format!("edge:{asn}:{}", edge.colo()))),
        };
        command.verified_account(request.headers().get("authorization")?.as_deref());
        command.read_cookie(request.headers().get("cookie")?.as_deref());
        if tixology_domain::iam_conversation_attachments::route(&command.route)
            || (command.route.starts_with("/conversations/")
                && command.route.ends_with("/attachment-model/read"))
        {
            let Some(root) = root.as_deref() else {
                return error_response("route not found", 404);
            };
            return conversation_attachments::dispatch(&env, &command, root).await;
        }
        let stub = env
            .durable_object("PROJECTS")?
            .id_from_name(if root.is_some() {
                DEPLOYMENT_OBJECT
            } else {
                "/v1/passkeys"
            })?
            .get_stub()?;
        let internal = Request::new_with_init(
            "https://project.internal/passkey-operation",
            RequestInit::new()
                .with_method(Method::Post)
                .with_body(Some(serde_json::to_string(&command)?.into())),
        )?;
        return stub.fetch_with_request(internal).await;
    }
    let now = unix_seconds();
    let selection = target
        .strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'));
    let (project, route) = selection.unwrap_or_default();
    let deployment = target == "/v1/deployment" || target.starts_with("/v1/deployment/");
    if deployment && root.is_none() {
        return error_response("route not found", 404);
    }
    let relative_route = if deployment {
        target["/v1/deployment".len()..].to_owned()
    } else {
        format!("/{route}")
    };
    let proof = request.headers().get("dpop")?;
    let selected_profile = request.headers().get("tixology-auth-profile")?;
    if deployment && selected_profile.is_some() {
        return error_response("unauthorized", 401);
    }
    let (principal, event_id, valid_until, mechanism, credential_expires_at, evidence) = if method
        == "GET"
        && target == "/v1/deployment"
        && body.is_empty()
    {
        (
            String::new(),
            String::new(),
            now + 60,
            CredentialMechanism::Nostr,
            None,
            None,
        )
    } else {
        let Some(header) = request.headers().get("authorization")? else {
            return error_response("unauthorized", 401);
        };
        let url = format!("{origin}{target}");
        let read_only = is_read_only(&method, &relative_route);
        let verified = if let Some(name) = selected_profile {
            let profile = match federation::profile(&env, &name) {
                Ok(Some(profile)) => profile,
                Ok(None) => return error_response("unauthorized", 401),
                Err(_) => {
                    return error_response("invalid federated authentication configuration", 500);
                }
            };
            let Ok(keys) = federation::keys(&env, &name, &profile, &header).await else {
                return error_response("unauthorized", 401);
            };
            profile.verify_http(
                keys.as_ref(),
                &header,
                proof.as_deref(),
                project,
                &url,
                &method,
                &body,
                unix_seconds(),
                read_only,
            )
        } else {
            let verify = |jwt: Option<&JwtConfig>| {
                verify_http(
                    &header,
                    proof.as_deref(),
                    jwt,
                    project,
                    &url,
                    &method,
                    &body,
                    now,
                    read_only,
                )
            };
            if deployment {
                verify(None)
            } else {
                match JWT_CONFIG.with(|cached| {
                    cached
                        .get_or_init(|| configured_jwt(&env))
                        .as_ref()
                        .map_err(|_| ())
                        .map(|jwt| verify(jwt.as_ref()))
                }) {
                    Ok(verified) => verified,
                    Err(_) => return error_response("invalid JWT configuration", 500),
                }
            }
        };
        let Ok(verified) = verified else {
            return error_response("unauthorized", 401);
        };
        (
            verified.principal,
            verified.event_id,
            verified.valid_until,
            verified.mechanism,
            verified.credential_expires_at,
            verified.evidence.map(|evidence| match evidence {
                FederatedEvidence::Spiffe { id } => PoolEvidence::Spiffe { id },
                FederatedEvidence::Oidc {
                    issuer,
                    audience,
                    claims,
                } => PoolEvidence::Oidc {
                    issuer,
                    audience,
                    groups: claims,
                },
            }),
        )
    };

    if !deployment {
        if selection.is_none() {
            return Response::error("Not found", 404);
        }
        if validate_id(project).is_err() {
            return Response::error("Invalid project ID", 400);
        }
    }

    if !deployment
        && tixology_domain::agent_session_route(&relative_route).is_none()
        && tixology_domain::is_human_home_project(project)
    {
        if root.is_none() {
            return error_response("route not found", 404);
        }
        let access = deployment::HomeAccess {
            project: project.into(),
            principal: principal.clone(),
        };
        let check = Request::new_with_init(
            "https://project.internal/home-access",
            RequestInit::new()
                .with_method(Method::Post)
                .with_body(Some(serde_json::to_string(&access)?.into())),
        )?;
        let response = deployment_fetch(&env, check).await?;
        if response.status_code() != 200 {
            return Ok(response);
        }
    }

    // This envelope is sent only through the private PROJECTS binding.
    #[cfg(feature = "storage-probe")]
    let probe = config("TIXOLOGY_LOCAL_SPIKE").as_deref() == Some("1")
        && matches!(
            request.url()?.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]")
        )
        && principal == operator;
    let upgrade = method == "GET"
        && (WatchFilter::is_route(&relative_route)
            || route.split('?').next() == Some("secrets/relay"))
        && request
            .headers()
            .get("upgrade")?
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"));
    let iam_source = if deployment {
        request.cf().and_then(|metadata| metadata.asn())
    } else {
        None
    };
    let raw_chunk = matches!(
        uploads::route(&method, &relative_route),
        Some(uploads::Route::Chunk(..))
    );
    let (body, raw_body) = if raw_chunk {
        (Vec::new(), Some(body))
    } else {
        (body, None)
    };
    let session_signature = if tixology_domain::agent_session_route(&relative_route).is_some() {
        request.headers().get("authorization")?
    } else {
        None
    };
    let payload = AuthenticatedRequest {
        session_signature,
        iam_source,
        project: project.to_owned(),
        project_url: format!("{origin}/projects/{project}"),
        method,
        route: relative_route,
        body,
        #[cfg(feature = "storage-probe")]
        probe,
        #[cfg(feature = "storage-probe")]
        fail_alarm: probe
            && request
                .headers()
                .get("x-tixology-test-fail-alarm")?
                .as_deref()
                == Some("1"),
        principal,
        event_id,
        valid_until,
        mechanism: Some(mechanism),
        credential_expires_at,
        evidence,
        operator,
        upgrade,
    };
    if !deployment && tixology_domain::iam_attachment_delegations::route(&payload.route) {
        if mechanism != CredentialMechanism::Nostr {
            return error_response("permission denied", 403);
        }
        return conversation_attachments::dispatch_delegation(&env, &origin, &payload).await;
    }
    use tixology_domain::{
        artifact_links,
        artifact_retention_audit::{self, AuditStep},
    };
    let retention_audit =
        artifact_retention_audit::route(&payload.method, &payload.route).is_some();
    if !deployment && artifact_links::private_route(&payload.route) {
        return error_response("route not found", 404);
    }
    if !deployment
        && (retention_audit
            || artifact_links::route(&payload.route)
            || (mechanism == CredentialMechanism::Nostr
                && artifact_links::retention_read(&payload.method, &payload.route)))
    {
        if mechanism != CredentialMechanism::Nostr {
            return error_response("permission denied", 403);
        }
        let request = payload.to_domain(now);
        let dispatch = |step: AuditStep| {
            let mut envelope = payload.clone();
            let env = &env;
            let origin = &origin;
            async move {
                let step = match step {
                    AuditStep::Project(step) => step,
                    AuditStep::ChatFence {
                        project,
                        artifacts,
                        operation,
                        action,
                    } => {
                        return conversation_attachments::retirement_fence(
                            env, &project, &artifacts, &operation, &action,
                        )
                        .await;
                    }
                    AuditStep::Chat { project, artifact } => {
                        return conversation_attachments::observe_source(
                            env, &project, &artifact, now,
                        )
                        .await
                        .map(|observation| tixology_domain::Reply {
                            status: 200,
                            body: serde_json::json!(observation),
                        });
                    }
                };
                envelope.project = step.project;
                envelope.project_url = format!("{origin}/projects/{}", envelope.project);
                envelope.method = step.method.into();
                envelope.route = step.route;
                envelope.body = step.body;
                let result: Result<(u16, serde_json::Value)> = async {
                    let mut init = RequestInit::new();
                    init.with_method(Method::Post)
                        .with_body(Some(JsValue::from_str(&serde_json::to_string(&envelope)?)));
                    let internal = Request::new_with_init("https://project.internal/", &init)?;
                    let mut response = env
                        .durable_object("PROJECTS")?
                        .id_from_name(&envelope.project)?
                        .get_stub()?
                        .fetch_with_request(internal)
                        .await?;
                    Ok((response.status_code(), response.json().await?))
                }
                .await;
                match result {
                    Ok((status, body)) if status < 400 => {
                        Ok(tixology_domain::Reply { status, body })
                    }
                    Ok((status, body)) => Err(Failure { status, body }),
                    Err(_) => Err(Failure {
                        status: 503,
                        body: serde_json::json!({"error": "artifact link project unavailable"}),
                    }),
                }
            }
        };
        let result = if retention_audit {
            artifact_retention_audit::coordinate(&request, project, dispatch).await
        } else {
            artifact_links::coordinate(&request, project, |step| dispatch(AuditStep::Project(step)))
                .await
        };
        let (status, body) = match result {
            Ok(reply) => (reply.status, reply.body),
            Err(failure) => (failure.status, failure.body),
        };
        let response = Response::from_json(&body)?.with_status(status);
        response
            .headers()
            .set("Cache-Control", "private, no-store")?;
        return Ok(response);
    }
    let mut init = RequestInit::new();
    let payload = serde_json::to_string(&payload)?;
    if let Some(bytes) = raw_body {
        let headers = Headers::new();
        headers.set("x-tixology-authenticated-request", &payload)?;
        let bytes = js_sys::Uint8Array::from(bytes.as_slice());
        init.with_method(Method::Put)
            .with_headers(headers)
            .with_body(Some(bytes.into()));
    } else if upgrade {
        // The stub must receive a WebSocket GET. Carry the verified envelope
        // in the private request headers so the upgrade has no body.
        let headers = Headers::new();
        for name in [
            "upgrade",
            "connection",
            "sec-websocket-key",
            "sec-websocket-version",
        ] {
            if let Some(value) = request.headers().get(name)? {
                headers.set(name, &value)?;
            }
        }
        headers.set("x-tixology-authenticated-request", &payload)?;
        init.with_method(Method::Get).with_headers(headers);
    } else {
        init.with_method(Method::Post)
            .with_body(Some(JsValue::from_str(&payload)));
    }
    if deployment {
        let internal = Request::new_with_init("https://project.internal/authority", &init)?;
        return match deployment_fetch(&env, internal).await {
            Ok(response) if response.status_code() < 500 => Ok(response),
            Ok(_) => error_response("deployment authority unavailable", 503),
            Err(error) => {
                console_error!("deployment authority request: {error}");
                error_response("deployment authority unavailable", 503)
            }
        };
    }
    let internal_url = if raw_chunk {
        "https://project.internal/artifact-chunk"
    } else {
        "https://project.internal/"
    };
    let internal = Request::new_with_init(internal_url, &init)?;
    env.durable_object("PROJECTS")?
        .id_from_name(project)?
        .get_stub()?
        .fetch_with_request(internal)
        .await
}

async fn bounded_request_body(
    request: &mut Request,
    limit: usize,
    check_length: bool,
) -> Result<std::result::Result<Vec<u8>, u16>> {
    if check_length
        && request
            .headers()
            .get("content-length")?
            .and_then(|value| value.parse::<u64>().ok())
            .is_some_and(|length| length > limit as u64)
    {
        return Ok(Err(413));
    }
    let mut body = Vec::new();
    if request.inner().body().is_some() {
        let mut stream = request.stream()?;
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return Ok(Err(400));
            };
            if chunk.len() > limit - body.len() {
                return Ok(Err(413));
            }
            body.extend(chunk);
        }
    }
    Ok(Ok(body))
}

fn request_body_error(status: u16) -> Result<Response> {
    error_response(
        if status == 413 {
            "request body too large"
        } else {
            "invalid request body"
        },
        status,
    )
}

fn error_response(message: &str, status: u16) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"error": message}))?.with_status(status))
}

// Keep the existing tag so alarms can still find hibernating sockets.
const EXPIRING_WATCH_TAG: &str = "jwt-expiry";
const MANAGED_WATCH_TAG: &str = "managed-watch";
const MAX_MANAGED_WATCHES: usize = 64;

#[derive(Serialize, Deserialize)]
struct Subscription {
    #[serde(default)]
    project: String,
    principal: String,
    filter: WatchFilter,
    #[serde(default)]
    mechanism: Option<CredentialMechanism>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    evidence: Option<PoolEvidence>,
    #[serde(default, rename = "jwt_expires_at", alias = "credential_expires_at")]
    credential_expires_at: Option<i64>,
}

#[durable_object]
pub struct Project {
    env: Env,
    state: State,
    storage: Rc<Storage>,
    initialized: Cell<bool>,
    rdf_stages_armed: Cell<bool>,
    archive_retry_after: Cell<i64>,
    mirror: Option<mirror::Delivery>,
    #[cfg(feature = "workflow-role-preview")]
    builder_wakes_armed: Cell<bool>,
    // Hold through commit and publication so a concurrent subscription or
    // authority mutation cannot interleave with delivery of the committed batch.
    transaction_order: Mutex<()>,
    remote_trust: federation::RemoteTrust,
    #[cfg(feature = "storage-probe")]
    watch_instance: f64,
    #[cfg(feature = "storage-probe")]
    archive_fixture_pending: Cell<bool>,
}

impl DurableObject for Project {
    fn new(state: State, env: Env) -> Self {
        Self {
            mirror: mirror::Delivery::load(&state, &env),
            env,
            storage: Rc::new(state.storage()),
            state,
            initialized: Cell::new(false),
            rdf_stages_armed: Cell::new(false),
            archive_retry_after: Cell::new(0),
            #[cfg(feature = "workflow-role-preview")]
            builder_wakes_armed: Cell::new(false),
            transaction_order: Mutex::new(()),
            remote_trust: federation::RemoteTrust::default(),
            #[cfg(feature = "storage-probe")]
            watch_instance: js_sys::Math::random(),
            #[cfg(feature = "storage-probe")]
            archive_fixture_pending: Cell::new(false),
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let path = request.path();
        if path == "/attachment-delegation-operation" {
            return self.attachment_delegation_operation(request).await;
        }
        if path == "/attachment-retirement-fence" {
            return self.attachment_retirement_fence(request).await;
        }
        if path == "/attachment-source-protection" {
            return self.attachment_source_protection(request).await;
        }
        if path == "/attachment-operation" {
            return self.attachment_operation(request).await;
        }
        if path == "/attachment-release-source" {
            return self.attachment_release_source(request).await;
        }
        if path == "/passkey-operation" {
            let namespace = self.env.durable_object("PROJECTS")?;
            let root = cold_root(&self.env)?;
            let object = if root.is_some() {
                DEPLOYMENT_OBJECT
            } else {
                "/v1/passkeys"
            };
            if self.state.id() != namespace.id_from_name(object)? {
                return error_response("route not found", 404);
            }
            let mut command: tixology_domain::PasskeyRequest = request.json().await?;
            let operator = self
                .env
                .var("TIXOLOGY_OPERATOR")
                .ok()
                .map(|value| value.to_string());
            let _order = self.transaction_order.lock().await;
            command.now = unix_seconds();
            let sql = self.storage.sql();
            let outcome = std::cell::RefCell::new(None);
            let commit = transaction_sync(&self.storage, || {
                if root.is_some() && !self.initialized.get() {
                    sql.exec(
                        "CREATE TABLE IF NOT EXISTS tixology_deployment_mode (installed INTEGER)",
                        None,
                    )?;
                    sql.exec(tixology_domain::DEPLOYMENT_MIGRATION, None)?;
                }
                sql.exec(tixology_domain::PASSKEY_MIGRATION, None)?;
                let db = Sqlite(&sql);
                match tixology_domain::dispatch_passkey_with_deployment(
                    &db,
                    &command,
                    root.as_deref(),
                    |account| {
                        if let Some(root) = root.as_deref() {
                            tixology_domain::require_passkey_signer(
                                &db,
                                root,
                                account,
                                unix_seconds(),
                            )
                        } else if operator.as_deref() == Some(account) {
                            Ok(())
                        } else {
                            Err(tixology_domain::Failure {
                                status: 403,
                                body: serde_json::json!({"error": "permission denied"}),
                            })
                        }
                    },
                ) {
                    Ok(reply) => {
                        outcome.replace(Some(Ok(reply)));
                        Ok(())
                    }
                    Err(failure) => {
                        outcome.replace(Some(Err(failure)));
                        Err(Error::from("Passkey request rejected"))
                    }
                }
            });
            let mut response = match outcome.into_inner() {
                Some(Ok(reply)) => {
                    commit?;
                    if root.is_some() {
                        self.initialized.set(true);
                    }
                    let mut response = Response::from_json(&reply.body)?;
                    if let Some(cookie) = reply.cookie {
                        response.headers_mut().set("set-cookie", &cookie)?;
                    }
                    response
                }
                Some(Err(failure)) => {
                    Response::from_json(&failure.body)?.with_status(failure.status)
                }
                None => {
                    commit?;
                    return error_response("passkey storage unavailable", 503);
                }
            };
            if response.status_code() < 400
                && root.is_some()
                && command.route.starts_with("/conversations/")
            {
                let deadline =
                    tixology_domain::iam_conversation_attachments::deadline(&Sqlite(&sql))
                        .map_err(database_error)?;
                rearm(&self.storage, deadline, None, None).await?;
            }
            response.headers_mut().set("cache-control", "no-store")?;
            return Ok(response);
        }
        if federation::internal_trust_path(&path) {
            return self.trust_fetch(request).await;
        }
        let raw_upload = path == "/artifact-chunk";
        if path != "/" && !raw_upload {
            let namespace = self.env.durable_object("PROJECTS")?;
            if self.state.id() != namespace.id_from_name(DEPLOYMENT_OBJECT)? {
                return error_response("route not found", 404);
            }
            return self.handle_authority(request).await;
        }
        let input: AuthenticatedRequest = if request.method() == Method::Get || raw_upload {
            let payload = request
                .headers()
                .get("x-tixology-authenticated-request")?
                .ok_or_else(|| Error::from("Missing authenticated request"))?;
            let mut input: AuthenticatedRequest = serde_json::from_str(&payload)?;
            if raw_upload {
                let namespace = self.env.durable_object("PROJECTS")?;
                if request.method() != Method::Put
                    || !input.body.is_empty()
                    || !matches!(
                        uploads::route(&input.method, &input.route),
                        Some(uploads::Route::Chunk(..))
                    )
                    || self.state.id() != namespace.id_from_name(&input.project)?
                {
                    return error_response("route not found", 404);
                }
                input.body = match bounded_request_body(&mut request, uploads::CHUNK, true).await? {
                    Ok(bytes) => bytes,
                    Err(status) => return request_body_error(status),
                };
            }
            input
        } else {
            request.json().await?
        };
        let mut order = self.transaction_order.lock().await;
        let now = unix_seconds();
        if now > input.valid_until
            || input
                .credential_expires_at
                .is_some_and(|expires| now >= expires)
        {
            return error_response("authentication event expired", 401);
        }
        let sql = self.storage.sql();
        let snapshot = match self.current_deployment(&sql, &input.project).await {
            Ok(snapshot) => snapshot,
            Err(error) => return error.response(),
        };
        if !self.initialized.get()
            && sql
                .exec(
                    "SELECT name FROM sqlite_schema WHERE name = 'tixology_schema'",
                    None,
                )?
                .count()
                == 0
        {
            let bootstrap =
                input.method == "POST" && input.route.split('?').next() == Some("/bootstrap");
            if !bootstrap
                || (matches!(snapshot, AuthoritySnapshot::Legacy)
                    && input.principal != input.operator)
            {
                return match input.method.as_str() {
                    "POST" | "PUT" | "PATCH" => error_response("permission denied", 403),
                    _ => error_response("project not found", 404),
                };
            }
            let authorized = match &snapshot {
                AuthoritySnapshot::Updated(snapshot) => {
                    // Evaluate the current snapshot before allocating durable project tables.
                    let request = input.to_domain(unix_seconds());
                    authorize_deployment_bootstrap(snapshot, &request)
                }
                AuthoritySnapshot::Legacy => parse_root_recipient(&input.body).map(|_| ()),
                AuthoritySnapshot::Current | AuthoritySnapshot::Pending => {
                    return error_response("project authority unavailable", 503);
                }
            };
            if let Err(failure) = authorized {
                return failure_response(failure);
            }
        }
        let now = unix_seconds();
        if now > input.valid_until
            || input
                .credential_expires_at
                .is_some_and(|expiry| now >= expiry)
        {
            return error_response("authentication event expired", 401);
        }
        self.initialize(&sql)?;
        if tixology_domain::agent_session_route(&input.route).is_some() {
            let (authority, projection_events) = self.persist_authority(snapshot).await?;
            self.publish(&projection_events).await;
            if !matches!(authority, AuthoritySnapshot::Current) {
                return error_response("deployment authority unavailable", 503);
            }
            let check = Request::new_with_init(
                "https://project.internal/agent-session-access",
                RequestInit::new()
                    .with_method(Method::Post)
                    .with_body(Some(serde_json::to_string(&input)?.into())),
            )?;
            let mut response = deployment_fetch(&self.env, check).await?;
            if response.status_code() != 200 {
                return Ok(response);
            }
            let access = response
                .json::<tixology_domain::AgentSessionAccess>()
                .await?;
            // The deployment decision above is the live authorization point.
            // Revocation prevents later admissions; an already admitted local
            // transaction can finish within the authorization deadline.
            let req = input.to_domain(unix_seconds());
            let project = input.project;
            let write = req.method != "GET";
            let result = Rc::new(RefCell::new(None));
            let outcome = Rc::clone(&result);
            let storage = Rc::clone(&self.storage);
            let watch_deadline = self.next_watch_deadline();
            let mirror_interval = self.mirror_interval();
            let compaction = self.compaction_wake_floor();
            let transaction = self
                .storage
                .transaction(move |_| async move {
                    let sql = storage.sql();
                    let db = Sqlite(&sql);
                    match tixology_domain::dispatch_agent_session_project(
                        &db,
                        &req,
                        &project,
                        js_sys::Date::now() as i64 * 1000,
                        &access,
                    ) {
                        Ok(reply) => {
                            let events = if write {
                                let events = drain_watch_events(&db).map_err(database_error)?;
                                rearm(
                                    &storage,
                                    project_deadline(&db, compaction)?,
                                    watch_deadline,
                                    mirror_interval,
                                )
                                .await?;
                                events
                            } else {
                                Vec::new()
                            };
                            outcome.replace(Some(Ok((reply, events))));
                            Ok(())
                        }
                        Err(failure) => {
                            outcome.replace(Some(Err(failure)));
                            Err(Error::from("Agent session operation denied"))
                        }
                    }
                })
                .await;
            return match (transaction, result.take()) {
                (Ok(()), Some(Ok((reply, events)))) => {
                    self.publish(&events).await;
                    Ok(Response::from_json(&reply.body)?.with_status(reply.status))
                }
                (Err(_), Some(Err(failure))) => failure_response(failure),
                (Err(error), _) => Err(error),
                _ => error_response("session storage unavailable", 503),
            };
        }
        #[cfg(feature = "workflow-role-preview")]
        self.arm_builder_wakes_on_activation().await?;
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "GET" && input.route == "/_storage-probe" {
            return probe::run(&self.storage, &sql);
        }
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "GET" && input.route == "/_archive-fixture-pending" {
            return Response::from_json(&self.archive_fixture_pending.get());
        }
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "POST" && input.route == "/_archive-projection-probe" {
            let bucket = self.env.bucket("ARCHIVE_PROJECTION_FIXTURE")?;
            return probe::archive_projection(
                &self.storage,
                &sql,
                &self.env,
                &bucket,
                &input.project,
                &input.body,
            )
            .await;
        }
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "POST" && input.route == "/_upload-marker-probe" {
            return workspace_uploads::probe_marker(&self.env, &input.project).await;
        }
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "POST" && input.route == "/_ci-log-probe" {
            return archive::write_ci_log_fixture(&self.env, &input.project, &input.body).await;
        }
        #[cfg(feature = "storage-probe")]
        let fail_alarm = input.fail_alarm;
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "GET" && input.route == "/_watch-instance" {
            return Response::from_json(&self.watch_instance);
        }
        let (mut snapshot, mut projection_events) = self.persist_authority(snapshot).await?;
        if matches!(snapshot, AuthoritySnapshot::Pending) {
            return error_response("deployment authority synchronization pending", 503);
        }
        if input.method == "GET" && WatchFilter::is_route(&input.route) {
            let snapshot = if projection_events.is_empty() {
                snapshot
            } else {
                self.publish(&projection_events).await;
                match self.current_deployment(&sql, &input.project).await {
                    Ok(snapshot) => snapshot,
                    Err(error) => return error.response(),
                }
            };
            return self.subscribe(input, &sql, &snapshot).await;
        }
        if input.method == "GET" && input.route == "/secrets/relay" {
            self.publish(&projection_events).await;
            return self.subscribe_relay(input, &sql, &snapshot);
        }
        if let Some(route) = uploads::route(&input.method, &input.route) {
            return workspace_uploads::dispatch(
                self,
                &input,
                &sql,
                &snapshot,
                projection_events,
                order,
                route,
            )
            .await;
        }
        if tixology_domain::workspace_artifacts::matches(&input.method, &input.route) {
            return workspace_artifacts::dispatch(
                self,
                &input,
                &sql,
                &snapshot,
                projection_events,
                order,
            )
            .await;
        }
        use tixology_domain::ticket_ci_receipt::{self, Preparation as CiReceiptPreparation};
        if tixology_domain::ticket_ci_read::is_route(&input.method, &input.route) {
            return ci_read::logs(self, &input, &sql, &snapshot, projection_events, order).await;
        }
        if ticket_ci_receipt::is_log_route(&input.method, &input.route) {
            if input.mechanism() != CredentialMechanism::Nostr {
                return error_response("permission denied", 403);
            }
            let command = match tixology_domain::ticket_ci_upload::Input::parse(&input.body) {
                Ok(command) => command,
                Err(error) => return failure_response(error),
            };
            let (run, generation) = command.binding();
            let run = run.to_owned();
            let authorize = |db: &dyn Db, snapshot: &AuthoritySnapshot| {
                let now_micros = js_sys::Date::now() as i64 * 1000;
                snapshot.reconcile(db, now_micros / 1_000_000)?;
                ticket_ci_receipt::prepare_log_upload(
                    db,
                    &input.to_domain(now_micros / 1_000_000),
                    &input.project,
                    now_micros,
                    input.credential_expires_at,
                    &run,
                    generation,
                )
            };
            let db = Sqlite(&sql);
            let (scope, limit) = match authorize(&db, &snapshot) {
                Ok(scope) => scope,
                Err(error) => return failure_response(error),
            };
            let Some(version) = archive::ci_upload_version(&self.env) else {
                return error_response("CI archive unavailable", 503);
            };
            let prepared = match tixology_domain::ticket_ci_upload::prepare(&db, command, version) {
                Ok(prepared) => prepared,
                Err(error) => return failure_response(error),
            };
            self.publish(&projection_events).await;
            drop(order);
            let stored = match ci_upload::write(&self.env, &scope, limit, prepared).await {
                Ok(stored) => stored,
                Err(error) => return failure_response(error),
            };
            let _order = self.transaction_order.lock().await;
            let fresh = match self.current_deployment(&sql, &input.project).await {
                Ok(snapshot) => snapshot,
                Err(error) => return error.response(),
            };
            let (fresh, events) = self.persist_authority(fresh).await?;
            if matches!(fresh, AuthoritySnapshot::Pending) {
                return error_response("deployment authority synchronization pending", 503);
            }
            match authorize(&db, &fresh) {
                Ok(binding) if binding == (scope, limit) => {}
                Ok(_) => return error_response("CI log assignment changed", 409),
                Err(error) => return failure_response(error),
            }
            let value = match tixology_domain::ticket_ci_upload::commit(&db, &run, stored) {
                Ok(value) => value,
                Err(error) => return failure_response(error),
            };
            self.publish(&events).await;
            let response = Response::from_json(&value)?;
            response
                .headers()
                .set("Cache-Control", "private, no-store")?;
            return Ok(response);
        }
        let receiving_ci = ticket_ci_receipt::is_route(&input.method, &input.route);
        let mut verified_ci_log = None;
        if receiving_ci {
            let now_micros = js_sys::Date::now() as i64 * 1000;
            let db = Sqlite(&sql);
            if let Err(failure) = snapshot.reconcile(&db, now_micros / 1_000_000) {
                return failure_response(failure);
            }
            let request = input.to_domain(now_micros / 1_000_000);
            let pending = match ticket_ci_receipt::prepare(
                &db,
                &request,
                &input.project,
                now_micros,
                input.credential_expires_at,
            ) {
                Ok(CiReceiptPreparation::Read(pending)) => pending,
                Ok(CiReceiptPreparation::Replay(reply)) => {
                    self.publish(&projection_events).await;
                    let response = Response::from_json(&reply.body)?.with_status(reply.status);
                    response
                        .headers()
                        .set("Cache-Control", "private, no-store")?;
                    return Ok(response);
                }
                Err(failure) => return failure_response(failure),
            };
            if !projection_events.is_empty() {
                self.publish(&projection_events).await;
                projection_events.clear();
            }
            drop(order);
            verified_ci_log =
                archive::verify_ci_log(&self.env, &pending, unix_seconds() as u64).await;
            order = self.transaction_order.lock().await;
            let fresh = match self.current_deployment(&sql, &input.project).await {
                Ok(snapshot) => snapshot,
                Err(error) => return error.response(),
            };
            (snapshot, projection_events) = self.persist_authority(fresh).await?;
        }
        use tixology_domain::ticket_archive_restore::{self, RestorePreparation};
        let restoring = ticket_archive_restore::is_route(&input.method, &input.route);
        let mut recovered_archive = None;
        if restoring || (input.method == "GET" && input.route.starts_with("/nodes/")) {
            let now = unix_seconds();
            let db = Sqlite(&sql);
            if let Err(failure) = snapshot.reconcile(&db, now) {
                return failure_response(failure);
            }
            let request = input.to_domain(now);
            let pointer = if restoring {
                match ticket_archive_restore::prepare_restore(
                    &db,
                    &request,
                    &input.project,
                    input.evidence.as_ref(),
                    input.credential_expires_at,
                ) {
                    Ok(RestorePreparation::Fetch(pointer)) => Some(pointer),
                    Ok(RestorePreparation::Replay(reply)) => {
                        self.publish(&projection_events).await;
                        let response = Response::from_json(&reply.body)?.with_status(reply.status);
                        response
                            .headers()
                            .set("Cache-Control", "private, no-store")?;
                        return Ok(response);
                    }
                    Err(failure) => return failure_response(failure),
                }
            } else {
                match tixology_domain::ticket_archive_document::archive_detail_pointer(
                    &db,
                    &request,
                    &input.project,
                    input.evidence.as_ref(),
                    input.credential_expires_at,
                ) {
                    Ok(pointer) => pointer,
                    Err(failure) => return failure_response(failure),
                }
            };
            if let Some(pointer) = pointer {
                if !projection_events.is_empty() {
                    self.publish(&projection_events).await;
                    projection_events.clear();
                }
                // No project order guard or SQL transaction is held across R2.
                drop(order);
                let original = archive::read(&self.env, &input.project, &pointer).await;
                #[cfg(feature = "storage-probe")]
                if input.probe
                    && tixology::is_foreground_node_detail(&input.method, &input.route)
                    && self.env.var("TIXOLOGY_ARCHIVE_FIXTURE_DELAY").is_ok()
                {
                    self.archive_fixture_pending.set(true);
                    worker::Delay::from(std::time::Duration::from_millis(500)).await;
                    self.archive_fixture_pending.set(false);
                }
                order = self.transaction_order.lock().await;
                let fresh = match self.current_deployment(&sql, &input.project).await {
                    Ok(snapshot) => snapshot,
                    Err(error) => return error.response(),
                };
                (snapshot, projection_events) = self.persist_authority(fresh).await?;
                recovered_archive = Some((pointer, original));
            }
        }
        let _order = order;
        let project = input.project.clone();
        let project_url = input.project_url.clone();
        let credential_expires_at = input.credential_expires_at;
        let mechanism = input.mechanism();
        let evidence = input.evidence.clone();
        let mut input = input.into_domain(now);
        let project_write = !input.is_read_only();
        let arm_deadlines = project_write || !self.rdf_stages_armed.get();
        let watch_deadline = if !arm_deadlines {
            None
        } else {
            self.next_watch_deadline()
        };
        let result = Rc::new(RefCell::new(None));
        let outcome = Rc::clone(&result);
        let storage = Rc::clone(&self.storage);
        let mirror_interval = self.mirror_interval();
        let compaction = self.compaction_wake_floor();
        // The SQLite-backed async transaction covers both SQL and alarm writes.
        // A rejected alarm write rolls back the lease and its consumed event.
        let transaction = self
            .storage
            .transaction(move |_| async move {
                let now_millis = js_sys::Date::now() as i64;
                input.now = now_millis / 1_000;
                if input.now > input.valid_until
                    || credential_expires_at.is_some_and(|expires| input.now >= expires)
                {
                    let response = error_response("authentication event expired", 401)?;
                    outcome.replace(Some(Ok((response, Vec::new()))));
                    return Ok(());
                }
                let db = Sqlite(&sql);
                let reply = match snapshot.reconcile(&db, input.now).and_then(|()| {
                    if receiving_ci {
                        return ticket_ci_receipt::admit(
                            &db,
                            &input,
                            &project,
                            now_millis * 1000,
                            credential_expires_at,
                            verified_ci_log.as_ref(),
                        );
                    }
                    if let Some((pointer, original)) = &recovered_archive {
                        if restoring {
                            return ticket_archive_restore::finish_restore(
                                &db,
                                &input,
                                &project,
                                evidence.as_ref(),
                                credential_expires_at,
                                pointer,
                                original.as_deref(),
                            );
                        }
                        return tixology_domain::ticket_archive_document::finish_archive_detail(
                            &db,
                            &input,
                            &project,
                            evidence.as_ref(),
                            mechanism.audit_name(),
                            credential_expires_at,
                            pointer,
                            original.as_deref(),
                        );
                    }
                    dispatch_authenticated_project(
                        &db,
                        &input,
                        &project,
                        now_millis * 1_000,
                        Some(SecretTransport::Http {
                            deployment: &project_url,
                        }),
                        evidence.as_ref(),
                        mechanism.audit_name(),
                        credential_expires_at,
                    )
                }) {
                    Ok(reply) => reply,
                    Err(failure) => {
                        outcome.replace(Some(Err(failure)));
                        return Err(Error::from("Request rejected"));
                    }
                };
                let export = input
                    .route
                    .split('?')
                    .next()
                    .and_then(|r| r.strip_prefix("/exports/"));
                let response = if let Some(format) = export {
                    let (mime, data) =
                        match (format, reply.body.get("turtle").and_then(Value::as_str)) {
                            ("turtle", Some(graph)) => ("text/turtle".to_owned(), graph.to_owned()),
                            _ => tixology_ontology::render(format, &project, &reply.body)
                                .map_err(|failure| Error::from(failure.to_string()))?,
                        };
                    let mut response = Response::ok(data)?;
                    response.headers_mut().set("Content-Type", &mime)?;
                    if let Some(version) = reply.body["version"].as_i64() {
                        response
                            .headers_mut()
                            .set("Tixology-Graph-Version", &version.to_string())?;
                    }
                    response
                } else {
                    Response::from_json(&reply.body)?.with_status(reply.status)
                };
                if receiving_ci
                    || recovered_archive.is_some()
                    || tixology_domain::is_build_evidence_route(&input.route)
                {
                    response
                        .headers()
                        .set("Cache-Control", "private, no-store")?;
                }
                let events = if project_write {
                    drain_watch_events(&db).map_err(database_error)?
                } else {
                    Vec::new()
                };
                if arm_deadlines {
                    let deadline = project_deadline(&db, compaction)?;
                    #[cfg(feature = "storage-probe")]
                    let deadline = if fail_alarm { Some(0) } else { deadline };
                    rearm(&storage, deadline, watch_deadline, mirror_interval).await?;
                }
                outcome.replace(Some(Ok((response, events))));
                Ok(())
            })
            .await;
        let outcome = result.borrow_mut().take();
        let response = match (transaction, outcome) {
            (Ok(()), Some(Ok((response, events)))) => {
                self.rdf_stages_armed.set(true);
                projection_events.extend(events);
                Ok(response)
            }
            (Err(_), Some(Err(failure))) => failure_response(failure),
            (Err(error), _) => Err(error),
            _ => Err(Error::from("Missing transaction result")),
        };
        self.publish(&projection_events).await;
        response
    }

    async fn alarm(&self) -> Result<Response> {
        if cold_root(&self.env)?.is_some()
            && self.state.id()
                == self
                    .env
                    .durable_object("PROJECTS")?
                    .id_from_name(DEPLOYMENT_OBJECT)?
        {
            return self.attachment_alarm().await;
        }

        let _order = self.transaction_order.lock().await;
        let sql = self.storage.sql();
        self.initialize(&sql)?;
        let snapshot = if cold_root(&self.env).is_ok_and(|root| root.is_some())
            && let Some(project) = self.state.id().name()
        {
            match self.current_deployment(&sql, &project).await {
                Ok(snapshot) => Some(snapshot),
                Err(error) => {
                    console_error!("read deployment authority in alarm: {error:?}");
                    None
                }
            }
        } else {
            None
        };
        let archive_storage = self.compaction_storage();
        let fresh_authority = match snapshot.as_ref() {
            Some(AuthoritySnapshot::Current) => true,
            Some(AuthoritySnapshot::Updated(page)) => page.is_complete(),
            _ => false,
        };
        let now = unix_seconds();
        if archive_storage.is_some() && !fresh_authority && self.archive_retry_after.get() <= now {
            self.archive_retry_after.set(now + 60);
        }
        // Retain the backoff if a request later recomputes the alarm.
        let compaction = archive_storage
            .as_ref()
            .map(|_| self.archive_retry_after.get());
        let watch_deadline = self
            .expiring_watches()
            .filter_map(|(socket, expiry)| {
                if expiry <= now {
                    let _ = socket.close(Some(4003), Some("access ended"));
                    None
                } else {
                    Some(expiry)
                }
            })
            .min();
        let storage = Rc::clone(&self.storage);
        let mirror_interval = self.mirror_interval();
        let events = Rc::new(RefCell::new(Vec::new()));
        let outcome = Rc::clone(&events);
        let targets = Rc::new(RefCell::new(Vec::new()));
        let due_targets = Rc::clone(&targets);
        let upload_cleanup = Rc::new(RefCell::new(Vec::new()));
        let due_uploads = Rc::clone(&upload_cleanup);
        let retirement_cleanup = Rc::new(RefCell::new(Vec::new()));
        let due_retirements = Rc::clone(&retirement_cleanup);
        self.storage
            .transaction(move |_| async move {
                let db = Sqlite(&sql);
                let now = unix_seconds();
                let reconciled = if let Some(AuthoritySnapshot::Updated(snapshot)) = snapshot {
                    apply_deployment_page(&db, &snapshot, now).map_err(database_error)?
                } else {
                    false
                };
                let lease_deadline = next_deadline(&db).map_err(database_error)?;
                let expired = lease_deadline.is_some_and(|deadline| deadline <= now);
                if expired {
                    reap_expired(&db, now).map_err(database_error)?;
                }
                if reconciled || expired {
                    outcome.replace(drain_watch_events(&db).map_err(database_error)?);
                }
                let lease_deadline = if expired {
                    next_deadline(&db).map_err(database_error)?
                } else {
                    lease_deadline
                };
                let mut action_deadline = next_action_deadline(&db).map_err(database_error)?;
                if action_deadline.is_some_and(|deadline| deadline <= now) {
                    reap_action_evidence(&db, now).map_err(database_error)?;
                    action_deadline = next_action_deadline(&db)
                        .map_err(database_error)?
                        .map(|deadline| deadline.max(now + 1));
                }
                let mut rdf_deadline = next_rdf_stage_deadline(&db, now).map_err(database_error)?;
                if rdf_deadline.is_some_and(|due| due <= now) {
                    reap_rdf_stages(&db, now).map_err(database_error)?;
                    rdf_deadline = next_rdf_stage_deadline(&db, now)
                        .map_err(database_error)?
                        .map(|deadline| deadline.max(now + 1));
                }
                let mut memory_deadline = next_memory_deadline(&db).map_err(database_error)?;
                if memory_deadline.is_some_and(|due| due <= now) {
                    reap_memory(&db, now).map_err(database_error)?;
                    memory_deadline = next_memory_deadline(&db)
                        .map_err(database_error)?
                        .map(|deadline| deadline.max(now + 1));
                }
                tixology_domain::reap_dashboard_invitations(&db, now).map_err(database_error)?;
                let invitation_deadline = tixology_domain::next_dashboard_invitation_deadline(&db)
                    .map_err(database_error)?
                    .map(|deadline| deadline.max(now + 1));
                let deadline = lease_deadline
                    .into_iter()
                    .chain(action_deadline)
                    .chain(rdf_deadline)
                    .chain(memory_deadline)
                    .chain(invitation_deadline)
                    .min();
                #[cfg(feature = "workflow-role-preview")]
                let deadline = {
                    let mut holds =
                        tixology_domain::next_builder_hold_deadline(&db).map_err(database_error)?;
                    if holds.is_some_and(|due| due <= now) {
                        let now_micros = js_sys::Date::now() as i64 * 1000;
                        tixology_domain::expire_due_builder_holds(&db, now_micros)
                            .map_err(database_error)?;
                        holds = tixology_domain::next_builder_hold_deadline(&db)
                            .map_err(database_error)?
                            .map(|deadline| deadline.max(now + 1));
                    }
                    let mut wakes =
                        tixology_domain::next_builder_wake_deadline(&db).map_err(database_error)?;
                    if wakes.is_some_and(|due| due <= now) {
                        let now_micros = js_sys::Date::now() as i64 * 1000;
                        tixology_domain::expire_due_builder_wakes(&db, now_micros)
                            .map_err(database_error)?;
                        wakes = tixology_domain::next_builder_wake_deadline(&db)
                            .map_err(database_error)?
                            .map(|deadline| deadline.max(now + 1));
                    }
                    deadline.into_iter().chain(holds).chain(wakes).min()
                };
                due_uploads.replace(uploads::retire_due(&db, now).map_err(database_error)?);
                due_retirements.replace(retirement::claim(&db, now).map_err(database_error)?);
                let retirement_deadline = retirement::next_deadline(&db)
                    .map_err(database_error)?
                    .map(|deadline| deadline.max(now + 1));
                let upload_deadline = uploads::next_deadline(&db)
                    .map_err(database_error)?
                    .map(|deadline| deadline.max(now + 1));
                let (archive_deadline, error) = tixology_domain::maintain_ticket_archive(&db, now);
                if let Some(error) = error {
                    console_error!("ticket archive preview: {}", error.body);
                }
                let deadline = deadline
                    .into_iter()
                    .chain(archive_deadline.map(|deadline| deadline.max(now + 1)))
                    .chain(upload_deadline)
                    .chain(retirement_deadline)
                    .chain(compaction_deadline(&db, now, compaction).map(|deadline| {
                        // Schedule a retry even if reservation fails after this transaction.
                        if deadline <= now + 1 {
                            now + 60
                        } else {
                            deadline
                        }
                    }))
                    .min();
                if mirror::advance(&storage, mirror_interval).await? {
                    match tixology_domain::mirror_delivery::due(&db, now) {
                        Ok(targets) => {
                            due_targets.replace(targets);
                        }
                        Err(_) => console_error!("GitHub mirror due query failed"),
                    }
                }
                rearm(&storage, deadline, watch_deadline, mirror_interval).await?;
                Ok(())
            })
            .await?;
        #[cfg(feature = "workflow-role-preview")]
        self.builder_wakes_armed.set(true);
        self.rdf_stages_armed.set(true);
        let events = events.take();
        self.publish(&events).await;
        let reserved = match (archive_storage, self.state.id().name()) {
            (Some(storage), Some(project))
                if fresh_authority && self.archive_retry_after.get() <= now =>
            {
                self.reserve_archive_batch(storage.version)
                    .map(|batch| (storage, project, batch))
            }
            _ => None,
        };
        if reserved.is_some() {
            self.refresh_archive_alarm().await;
        }
        drop(_order);
        let archive = async {
            if let Some((storage, project, batch)) = reserved {
                self.complete_archive_batch(storage, &project, batch).await;
            }
        };
        let mirror = async {
            if let Some(delivery) = &self.mirror {
                delivery.deliver(self, targets.take()).await;
            }
        };
        let cleanup = async {
            let due = upload_cleanup.take();
            if !due.is_empty() {
                workspace_uploads::collect(self, due).await;
            }
        };
        let retire = async {
            let due = retirement_cleanup.take();
            if !due.is_empty() {
                workspace_uploads::collect_retirements(self, due).await;
            }
        };
        futures_util::future::join4(archive, mirror, cleanup, retire).await;
        Response::ok("")
    }

    async fn websocket_message(
        &self,
        ws: WebSocket,
        message: WebSocketIncomingMessage,
    ) -> Result<()> {
        let _order = self.transaction_order.lock().await;
        if let Some(relay) = relay::subscription(&ws) {
            return self.relay_message(ws, relay, message).await;
        }
        ws.close(Some(1008), Some("Watch sockets are read-only"))?;
        self.rearm_after_watch_close(&ws).await
    }

    async fn websocket_close(
        &self,
        ws: WebSocket,
        code: usize,
        reason: String,
        _was_clean: bool,
    ) -> Result<()> {
        let _order = self.transaction_order.lock().await;
        let has_sendable_code = (1000..5000).contains(&code) && !matches!(code, 1004..=1006 | 1015);
        if has_sendable_code {
            ws.close(Some(code as u16), Some(reason))
        } else {
            ws.close(None, None::<&str>)
        }?;
        self.rearm_after_watch_close(&ws).await
    }

    async fn websocket_error(&self, ws: WebSocket, _error: Error) -> Result<()> {
        let _order = self.transaction_order.lock().await;
        let _ = ws.close(Some(1011), None::<&str>);
        self.rearm_after_watch_close(&ws).await
    }
}

fn failure_response(failure: Failure) -> Result<Response> {
    Ok(Response::from_json(&failure.body)?.with_status(failure.status))
}

fn database_error(failure: Failure) -> Error {
    Error::from(failure.body.to_string())
}

struct Sqlite<'a>(&'a SqlStorage);

impl Db for Sqlite<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> std::result::Result<Vec<Value>, String> {
        let args = args
            .iter()
            .map(sql_value)
            .collect::<Result<Vec<_>>>()
            .map_err(|e| e.to_string())?;
        self.0
            .exec(sql, args)
            .and_then(|cursor| cursor.to_array())
            .map_err(|e| e.to_string())
    }
}

fn sql_value(value: &Value) -> Result<SqlStorageValue> {
    match value {
        Value::Null => Ok(SqlStorageValue::Null),
        Value::Bool(value) => Ok(i32::from(*value).into()),
        Value::Number(number) if number.is_i64() => {
            SqlStorageValue::try_from_i64(number.as_i64().unwrap())
        }
        Value::Number(number) if number.is_f64() => Ok(number.as_f64().unwrap().into()),
        Value::String(value) => Ok(value.as_str().into()),
        _ => Err(Error::from("Unsupported SQLite parameter")),
    }
}

#[derive(Deserialize)]
struct Migration {
    version: u32,
}

fn unix_seconds() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

// Call after project schema initialization, including on read-only activation.
fn project_deadline(db: &dyn Db, compaction: Option<i64>) -> Result<Option<i64>> {
    let lease = next_deadline(db).map_err(database_error)?;
    let action = next_action_deadline(db).map_err(database_error)?;
    let now = unix_seconds();
    let rdf = next_rdf_stage_deadline(db, now)
        .map_err(database_error)?
        .map(|deadline| deadline.max(now + 1));
    let memory = next_memory_deadline(db)
        .map_err(database_error)?
        .map(|deadline| deadline.max(now + 1));
    let invitation = tixology_domain::next_dashboard_invitation_deadline(db)
        .map_err(database_error)?
        .map(|deadline| deadline.max(now + 1));
    let deadline = lease
        .into_iter()
        .chain(action)
        .chain(rdf)
        .chain(memory)
        .chain(invitation)
        .min();
    #[cfg(feature = "workflow-role-preview")]
    let deadline = deadline
        .into_iter()
        .chain(tixology_domain::next_builder_hold_deadline(db).map_err(database_error)?)
        .chain(
            tixology_domain::next_builder_wake_deadline(db)
                .map_err(database_error)?
                .map(|deadline| deadline.max(unix_seconds() + 1)),
        )
        .min();
    Ok(deadline
        .into_iter()
        .chain(ticket_archive_deadline(db, now))
        .chain(
            uploads::next_deadline(db)
                .map_err(database_error)?
                .map(|deadline| deadline.max(now + 1)),
        )
        .chain(
            retirement::next_deadline(db)
                .map_err(database_error)?
                .map(|deadline| deadline.max(now + 1)),
        )
        .chain(compaction_deadline(db, now, compaction))
        .min())
}

fn ticket_archive_deadline(db: &dyn Db, now: i64) -> Option<i64> {
    match tixology_domain::next_ticket_archive_deadline(db, now) {
        Ok(deadline) => deadline.map(|deadline| deadline.max(now + 1)),
        Err(error) => {
            console_error!("ticket archive deadline: {}", error.body);
            None
        }
    }
}

fn compaction_deadline(db: &dyn Db, now: i64, wake_floor: Option<i64>) -> Option<i64> {
    let wake_floor = wake_floor?;
    match ticket_archive_compaction::next_deadline(db, now) {
        Ok(deadline) => deadline.map(|deadline| deadline.max(wake_floor).max(now + 1)),
        Err(_) => {
            console_error!("ticket archive compaction deadline unavailable");
            Some(now + 60)
        }
    }
}

async fn rearm(
    storage: &Storage,
    project_deadline: Option<i64>,
    watch_deadline: Option<i64>,
    mirror_interval: Option<i64>,
) -> Result<()> {
    let mirror_deadline = mirror::scheduled(storage, mirror_interval).await?;
    match project_deadline
        .into_iter()
        .chain(watch_deadline)
        .chain(mirror_deadline)
        .min()
    {
        Some(deadline) => {
            let date = js_sys::Date::new(&JsValue::from_f64(deadline as f64 * 1000.0));
            storage.set_alarm(ScheduledTime::new(date)).await
        }
        None => storage.delete_alarm().await,
    }
}

fn live_watches(sockets: Vec<WebSocket>) -> impl Iterator<Item = (WebSocket, Subscription)> {
    sockets.into_iter().filter_map(|socket| {
        // Workerd can still return closing sockets until the peer acknowledges
        // the close frame. They must not keep their expiry alarm armed.
        if socket.as_ref().ready_state() != web_sys::WebSocket::OPEN {
            return None;
        }
        let subscription = socket.deserialize_attachment::<Subscription>().ok()??;
        Some((socket, subscription))
    })
}

impl Project {
    fn mirror_interval(&self) -> Option<i64> {
        self.mirror.as_ref().map(|delivery| delivery.interval)
    }

    #[cfg(feature = "workflow-role-preview")]
    async fn arm_builder_wakes_on_activation(&self) -> Result<()> {
        if self.builder_wakes_armed.get() {
            return Ok(());
        }

        let sql = self.storage.sql();
        let storage = Rc::clone(&self.storage);
        let mirror_interval = self.mirror_interval();
        let watch_deadline = self.next_watch_deadline();
        let compaction = self.compaction_wake_floor();
        self.storage
            .transaction(move |_| async move {
                let db = Sqlite(&sql);
                if tixology_domain::next_builder_wake_deadline(&db)
                    .map_err(database_error)?
                    .is_some()
                {
                    rearm(
                        &storage,
                        project_deadline(&db, compaction)?,
                        watch_deadline,
                        mirror_interval,
                    )
                    .await?;
                }
                Ok(())
            })
            .await?;
        self.builder_wakes_armed.set(true);
        Ok(())
    }

    fn compaction_storage(&self) -> Option<archive::CompactionStorage> {
        cold_root(&self.env).ok().flatten()?;
        archive::CompactionStorage::configured(&self.env)
    }

    fn compaction_wake_floor(&self) -> Option<i64> {
        self.compaction_storage()?;
        Some(self.archive_retry_after.get())
    }

    // Caller owns transaction_order and has a fresh, complete authority page.
    fn reserve_archive_batch(&self, version: u32) -> Option<CompactionBatch> {
        let sql = self.storage.sql();
        let result = RefCell::new(None);
        if transaction_sync(&self.storage, || {
            let db = Sqlite(&sql);
            if deployment_projection_pending(&db)
                .map_err(database_error)?
                .is_none()
            {
                result.replace(
                    ticket_archive_compaction::reserve_batch(&db, unix_seconds(), version)
                        .map_err(database_error)?,
                );
            }
            Ok(())
        })
        .is_err()
        {
            console_error!("ticket archive reservation unavailable");
            self.archive_retry_after.set(unix_seconds() + 60);
            return None;
        }
        result.into_inner()
    }

    async fn complete_archive_batch(
        &self,
        storage: archive::CompactionStorage,
        project: &str,
        batch: CompactionBatch,
    ) {
        if batch.candidates.is_empty() {
            return;
        }
        let mut verified = Vec::new();
        let mut failed = Vec::new();
        // The domain limits batches to four items and 2 MiB per reservation.
        for candidate in batch.candidates {
            let receipt = candidate.attempt(storage.version);
            match storage.upload(project, candidate).await {
                Ok(pointer) => verified.push((receipt, pointer)),
                Err(failure) => failed.push((receipt, failure)),
            }
        }
        let _order = self.transaction_order.lock().await;
        if self
            .compaction_storage()
            .is_none_or(|current| current.version != storage.version)
        {
            return;
        }
        for (receipt, failure) in failed {
            self.record_archive_failure(batch.id, &receipt, failure);
        }
        if verified.is_empty() {
            self.refresh_archive_alarm().await;
            return;
        }
        let sql = self.storage.sql();
        let Ok(snapshot) = self.current_deployment(&sql, project).await else {
            console_error!("ticket archive finalize authority unavailable");
            return;
        };
        let Ok((AuthoritySnapshot::Current, events)) = self.persist_authority(snapshot).await
        else {
            console_error!("ticket archive finalize authority incomplete");
            return;
        };
        self.publish(&events).await;
        let id = batch.id;
        for (receipt, candidate) in verified {
            let pointer = candidate.into_pointer();
            let status = Cell::new(500);
            if transaction_sync(&self.storage, || {
                let db = Sqlite(&sql);
                if deployment_projection_pending(&db)
                    .map_err(database_error)?
                    .is_some()
                {
                    return Err(Error::from("ticket archive authority pending"));
                }
                ticket_archive_compaction::commit_candidate(&db, unix_seconds(), id, &pointer)
                    .map_err(|failure| {
                        status.set(failure.status);
                        database_error(failure)
                    })
            })
            .is_err()
            {
                if status.get() == 409 {
                    self.record_archive_failure(batch.id, &receipt, UploadFailure::Changed);
                } else {
                    console_error!("ticket archive candidate commit unavailable");
                }
            }
        }
    }

    // Caller holds transaction_order. Preserve the alarm already armed by
    // regular maintenance if refreshing the persisted archive wake fails.
    async fn refresh_archive_alarm(&self) {
        let result = async {
            let sql = self.storage.sql();
            let deadline = project_deadline(&Sqlite(&sql), self.compaction_wake_floor())?;
            rearm(
                &self.storage,
                deadline,
                self.next_watch_deadline(),
                self.mirror_interval(),
            )
            .await
        }
        .await;
        if result.is_err() {
            console_error!("ticket archive alarm refresh unavailable");
        }
    }

    fn record_archive_failure(&self, id: i64, receipt: &CompactionAttempt, failure: UploadFailure) {
        let sql = self.storage.sql();
        if transaction_sync(&self.storage, || {
            ticket_archive_compaction::record_upload_failure(
                &Sqlite(&sql),
                unix_seconds(),
                id,
                receipt,
                failure,
            )
            .map_err(database_error)
        })
        .is_err()
        {
            console_error!("ticket archive attempt receipt could not be recorded");
        }
    }

    async fn persist_authority(
        &self,
        snapshot: AuthoritySnapshot,
    ) -> Result<(AuthoritySnapshot, Vec<WatchEvent>)> {
        let AuthoritySnapshot::Updated(page) = snapshot else {
            return Ok((snapshot, Vec::new()));
        };
        let complete = page.is_complete();
        // Authority changes and lease releases survive a rejected request.
        let storage = Rc::clone(&self.storage);
        let mirror_interval = self.mirror_interval();
        let watch_deadline = self.next_watch_deadline();
        let outcome = Rc::new(RefCell::new(Vec::new()));
        let events = Rc::clone(&outcome);
        let compaction = self.compaction_wake_floor();
        self.storage
            .transaction(move |_| async move {
                let sql = storage.sql();
                let db = Sqlite(&sql);
                if !apply_deployment_page(&db, &page, unix_seconds()).map_err(database_error)? {
                    return Ok(());
                }
                let deadline = project_deadline(&db, compaction)?;
                events.replace(drain_watch_events(&db).map_err(database_error)?);
                rearm(&storage, deadline, watch_deadline, mirror_interval).await?;
                Ok(())
            })
            .await?;
        let status = if complete {
            AuthoritySnapshot::Current
        } else {
            AuthoritySnapshot::Pending
        };
        Ok((status, outcome.take()))
    }

    async fn subscribe(
        &self,
        input: AuthenticatedRequest,
        sql: &SqlStorage,
        snapshot: &AuthoritySnapshot,
    ) -> Result<Response> {
        if !input.upgrade {
            return error_response("WebSocket upgrade required", 426);
        }
        let filter = match WatchFilter::parse(&input.route).and_then(|filter| {
            self.authorized_watch(
                sql,
                snapshot,
                &input.principal,
                &filter,
                None,
                input.evidence.as_ref(),
            )?;
            Ok(filter)
        }) {
            Ok(filter) => filter,
            Err(failure) => {
                return Ok(Response::from_json(&failure.body)?.with_status(failure.status));
            }
        };
        let managed = filter.is_managed();
        // Closing sockets can still have an outstanding wake or close frame.
        // Keep counting them against the cap until workerd releases them.
        if managed
            && self.state.get_websockets_with_tag(MANAGED_WATCH_TAG).len() >= MAX_MANAGED_WATCHES
        {
            return error_response("project managed watch limit reached", 429);
        }
        let credential_expires_at = filter.deadline(
            input.credential_expires_at,
            input.valid_until,
            unix_seconds(),
        );
        if let Some(expiry) = credential_expires_at {
            let deadline = project_deadline(&Sqlite(sql), self.compaction_wake_floor())?;
            let watch_deadline = self.next_watch_deadline().into_iter().chain([expiry]).min();
            // Finish writing the alarm before accepting a socket that depends on it.
            rearm(
                &self.storage,
                deadline,
                watch_deadline,
                self.mirror_interval(),
            )
            .await?;
            let after_rearm = unix_seconds();
            if after_rearm >= expiry || after_rearm > input.valid_until {
                return error_response("authentication event expired", 401);
            }
            let snapshot = match self.current_deployment(sql, &input.project).await {
                Ok(snapshot) => snapshot,
                Err(error) => return error.response(),
            };
            if let Err(failure) = self.authorized_watch(
                sql,
                &snapshot,
                &input.principal,
                &filter,
                None,
                input.evidence.as_ref(),
            ) {
                return failure_response(failure);
            }
            if unix_seconds() >= expiry || unix_seconds() > input.valid_until {
                return error_response("authentication event expired", 401);
            }
        }
        let subscription = Subscription {
            project: input.project,
            principal: input.principal,
            filter,
            mechanism: input.mechanism,
            evidence: input.evidence,
            credential_expires_at,
        };
        // Workerd's structured-clone attachment limit is 16 KiB; leave room
        // for the structured-clone encoding overhead.
        if serde_json::to_vec(&subscription)?.len() > 14 * 1024 {
            return error_response("watch membership evidence too large", 413);
        }
        let pair = WebSocketPair::new()?;
        if managed {
            self.state
                .accept_websocket_with_tags(&pair.server, &[EXPIRING_WATCH_TAG, MANAGED_WATCH_TAG]);
        } else if credential_expires_at.is_some() {
            self.state
                .accept_websocket_with_tags(&pair.server, &[EXPIRING_WATCH_TAG]);
        } else {
            self.state.accept_web_socket(&pair.server);
        }
        if pair.server.serialize_attachment(subscription).is_err() {
            let _ = pair
                .server
                .close(Some(1009), Some("watch attachment too large"));
            return error_response("watch membership evidence too large", 413);
        }
        Response::from_websocket(pair.client)
    }

    fn expiring_watches(&self) -> impl Iterator<Item = (WebSocket, i64)> {
        live_watches(self.state.get_websockets_with_tag(EXPIRING_WATCH_TAG)).filter_map(
            |(socket, subscription)| Some((socket, subscription.credential_expires_at?)),
        )
    }

    fn next_watch_deadline(&self) -> Option<i64> {
        self.expiring_watches().map(|(_, deadline)| deadline).min()
    }

    async fn rearm_after_watch_close(&self, socket: &WebSocket) -> Result<()> {
        if socket
            .deserialize_attachment::<Subscription>()
            .ok()
            .flatten()
            .and_then(|watch| watch.credential_expires_at)
            .is_none()
        {
            return Ok(());
        }
        let sql = self.storage.sql();
        self.initialize(&sql)?;
        let deadline = project_deadline(&Sqlite(&sql), self.compaction_wake_floor())?;
        rearm(
            &self.storage,
            deadline,
            self.next_watch_deadline(),
            self.mirror_interval(),
        )
        .await
    }

    async fn publish(&self, events: &[WatchEvent]) {
        if events.is_empty() {
            return;
        }
        let mut watches = live_watches(self.state.get_websockets())
            .filter(|(_, watch)| events.iter().any(|event| watch.filter.matches(event)))
            .peekable();
        let Some((_, watch)) = watches.peek() else {
            return;
        };
        let project = self
            .state
            .id()
            .name()
            .unwrap_or_else(|| watch.project.clone());
        let sql = self.storage.sql();
        let snapshot = match self.current_deployment(&sql, &project).await {
            Ok(snapshot) => snapshot,
            Err(error) => {
                console_error!("refresh watch deployment authority: {error:?}");
                for (socket, _) in watches {
                    let _ = socket.close(Some(4011), Some("watch unavailable"));
                }
                return;
            }
        };
        for (socket, subscription) in watches {
            let managed = subscription.filter.is_managed();
            let matches = events
                .iter()
                .filter(|event| subscription.filter.matches(event));
            for event in matches {
                match self.authorized_watch(
                    &sql,
                    &snapshot,
                    &subscription.principal,
                    &subscription.filter,
                    Some(event),
                    subscription.evidence.as_ref(),
                ) {
                    Ok(true) => (),
                    Ok(false) => continue,
                    Err(error) => {
                        let (code, reason) =
                            if error.status == 403 || (managed && error.status == 404) {
                                (4003, "access ended")
                            } else {
                                (4011, "watch unavailable")
                            };
                        let _ = socket.close(Some(code), Some(reason));
                        break;
                    }
                }
                if subscription
                    .credential_expires_at
                    .is_some_and(|expires| unix_seconds() >= expires)
                {
                    let _ = socket.close(Some(4003), Some("access ended"));
                    break;
                }
                if managed {
                    let _ = socket.send(&serde_json::json!({"type":"wake"}));
                    let _ = socket.close(Some(1000), Some("refresh required"));
                    break;
                }
                let sent = if event.path == "/approvals/" {
                    socket.send(&serde_json::json!({"status":"approvals"}))
                } else {
                    socket.send(event)
                };
                if sent.is_err() {
                    break;
                }
            }
        }
    }

    fn initialize(&self, sql: &SqlStorage) -> Result<()> {
        if self.initialized.get() {
            return Ok(());
        }

        transaction_sync(&self.storage, || {
            sql.exec(
                "CREATE TABLE IF NOT EXISTS tixology_schema (version INTEGER PRIMARY KEY)",
                None,
            )?;
            let versions = sql
                .exec("SELECT version FROM tixology_schema", None)?
                .to_array::<Migration>()?;
            let version = match versions.as_slice() {
                [] => 0,
                [Migration { version }] => *version as usize,
                _ => return Err(Error::from("Unexpected project schema version")),
            };
            let pending = pending_project_migrations(&Sqlite(sql), version).map_err(Error::from)?;
            if version != MIGRATIONS.len() {
                for migration in pending {
                    sql.exec(migration, None)?;
                }
                #[cfg(feature = "mirror-fixture")]
                if version == 0
                    && self
                        .env
                        .var(tixology_domain::mirror_host::FIXTURE_URL)
                        .is_ok_and(|url| {
                            tixology_domain::mirror_host::valid_fixture_url(&url.to_string())
                        })
                {
                    sql.exec(tixology_domain::MIRROR_FIXTURE_SQL, None)?;
                }
                sql.exec("DELETE FROM tixology_schema", None)?;
                sql.exec(
                    "INSERT INTO tixology_schema(version) VALUES (?)",
                    vec![(MIGRATIONS.len() as i32).into()],
                )?;
            }
            #[cfg(feature = "mirror-fixture")]
            if tixology_domain::mirror_delivery::installed(&Sqlite(sql)).map_err(database_error)? {
                sql.exec(tixology_domain::MIRROR_FIXTURE_RETRY_SQL, None)?;
            }
            Ok(())
        })?;
        self.initialized.set(true);
        Ok(())
    }
}

// workers-rs exposes the async storage transaction API. SQLite's synchronous
// transaction has a separate entry point that rolls back when the callback throws.
#[wasm_bindgen]
extern "C" {
    type SqliteDurableStorage;

    #[wasm_bindgen(method, catch, js_name = transactionSync)]
    fn transaction_sync_raw(
        this: &SqliteDurableStorage,
        callback: &js_sys::Function,
    ) -> std::result::Result<(), JsValue>;
}

fn transaction_sync(storage: &Storage, action: impl Fn() -> Result<()>) -> Result<()> {
    let callback = || action().map_err(JsValue::from);
    let callback = ScopedClosure::borrow_assert_unwind_safe(&callback);
    storage
        .as_raw()
        .unchecked_ref::<SqliteDurableStorage>()
        .transaction_sync_raw(callback.as_ref().unchecked_ref())
        .map_err(Error::from)
}

#[cfg(test)]
mod federation_tests {
    use super::*;

    #[test]
    fn legacy_watch_attachment_preserves_its_exclusive_deadline() {
        let filter = WatchFilter::parse("/watch?task=legacy").unwrap();
        let old = serde_json::json!({
            "principal": "jwt:legacy",
            "filter": filter,
            "jwt_expires_at": 123,
        });
        let watch: Subscription = serde_json::from_value(old).unwrap();
        let saved = serde_json::to_value(watch).unwrap();
        assert_eq!(saved["jwt_expires_at"], 123);
        assert_eq!(saved["mechanism"], serde_json::Value::Null);

        let current = serde_json::json!({
            "principal": "spiffe:example",
            "filter": saved["filter"],
            "mechanism": "jwt_svid",
            "credential_expires_at": 321,
        });
        let watch: Subscription = serde_json::from_value(current).unwrap();
        assert_eq!(watch.mechanism, Some(CredentialMechanism::JwtSvid));
        assert_eq!(watch.credential_expires_at, Some(321));
    }
}
