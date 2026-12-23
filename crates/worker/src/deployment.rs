use std::cell::RefCell;

use serde::{Deserialize, Serialize};
use tixology_domain::{
    DEPLOYMENT_MIGRATION, Db, DeploymentProgress, DeploymentSnapshot, DeploymentVersion, Failure,
    PoolEvidence, WatchEvent, WatchFilter, applied_deployment_version, authorize_federated_watch,
    authorize_federated_watch_event, deployment_projection_pending, deployment_snapshot_page,
    deployment_version, dispatch_deployment, is_nostr_principal, reconcile_deployment,
    require_legacy_authority,
};
use wasm_bindgen::JsValue;
use worker::*;

use super::{
    AuthenticatedRequest, Project, Sqlite, database_error, error_response, failure_response,
    transaction_sync, unix_seconds,
};

// Project IDs are validated before routing and cannot start with a slash.
pub(super) const DEPLOYMENT_OBJECT: &str = "/v1/deployment";

#[derive(Serialize, Deserialize)]
pub(super) struct HomeAccess {
    pub(super) project: String,
    pub(super) principal: String,
}

#[derive(Serialize, Deserialize)]
struct SnapshotRequest {
    project: String,
    version: Option<DeploymentVersion>,
    pending: Option<DeploymentProgress>,
}

#[derive(Debug)]
pub(super) enum SnapshotError {
    Conflict(serde_json::Value),
    Unavailable(Error),
}

impl From<Error> for SnapshotError {
    fn from(error: Error) -> Self {
        Self::Unavailable(error)
    }
}

impl SnapshotError {
    pub(super) fn response(self) -> Result<Response> {
        match self {
            Self::Conflict(body) => failure_response(Failure { status: 409, body }),
            Self::Unavailable(error) => {
                console_error!("read deployment authority: {error}");
                error_response("deployment authority unavailable", 503)
            }
        }
    }
}

pub(super) enum AuthoritySnapshot {
    Legacy,
    Current,
    Pending,
    Updated(DeploymentSnapshot),
}

impl AuthoritySnapshot {
    pub(super) fn reconcile(&self, db: &dyn Db, now: i64) -> std::result::Result<(), Failure> {
        match self {
            Self::Updated(snapshot) => reconcile_deployment(db, snapshot, now),
            Self::Current => Ok(()),
            Self::Pending => Err(Failure {
                status: 503,
                body: serde_json::json!({"error": "deployment authority synchronization pending"}),
            }),
            Self::Legacy => require_legacy_authority(db),
        }
    }
}

pub(super) fn cold_root(env: &Env) -> Result<Option<String>> {
    let value = js_sys::Reflect::get(env, &JsValue::from_str("TIXOLOGY_COLD_ROOT"))?;
    if value.is_undefined() {
        return Ok(None);
    }
    value
        .as_string()
        .filter(|root| is_nostr_principal(root))
        .map(Some)
        .ok_or_else(|| Error::from("Invalid TIXOLOGY_COLD_ROOT"))
}

pub(super) async fn deployment_fetch(env: &Env, request: Request) -> Result<Response> {
    env.durable_object("PROJECTS")?
        .id_from_name(DEPLOYMENT_OBJECT)?
        .get_stub()?
        .fetch_with_request(request)
        .await
}

impl Project {
    pub(super) async fn handle_authority(&self, mut request: Request) -> Result<Response> {
        let path = request.path();
        let _order = self.transaction_order.lock().await;
        let sql = self.storage.sql();
        let root = cold_root(&self.env)?;
        if path == "/authority-mode" {
            // Retain cold mode even if the binding is accidentally removed.
            let installed = sql
                .exec(
                    "SELECT 1 FROM sqlite_schema WHERE name = 'tixology_deployment_mode'",
                    None,
                )?
                .count()
                != 0;
            return Response::from_json(&installed);
        }
        let Some(root) = root else {
            return error_response("deployment authority unavailable", 503);
        };
        if !self.initialized.get() {
            transaction_sync(&self.storage, || {
                sql.exec(
                    "CREATE TABLE IF NOT EXISTS tixology_deployment_mode (installed INTEGER)",
                    None,
                )?;
                sql.exec(DEPLOYMENT_MIGRATION, None)?;
                Ok(())
            })?;
            self.initialized.set(true);
        }
        let mut command = None;
        let mut snapshot_request = None;
        let mut home_access = None;
        let mut session_access = None;
        match path.as_str() {
            "/authority" => {
                let input = request.json::<AuthenticatedRequest>().await?;
                let now = unix_seconds();
                if now > input.valid_until
                    || input
                        .credential_expires_at
                        .is_some_and(|expiry| expiry <= now)
                {
                    return error_response("authentication event expired", 401);
                }
                let origin = if tixology_domain::iam_requests::is_route(&input.route)
                    || tixology_domain::is_human_run_route(&input.route)
                {
                    Some(
                        input
                            .project_url
                            .strip_suffix("/projects/")
                            .ok_or_else(|| Error::from("Missing deployment origin"))?
                            .to_owned(),
                    )
                } else {
                    None
                };
                let source = input.iam_source;
                command = Some((input.into_domain(now), origin, source));
            }
            "/home-access" => home_access = Some(request.json::<HomeAccess>().await?),
            "/agent-session-access" => {
                session_access = Some(request.json::<AuthenticatedRequest>().await?)
            }
            "/authority-snapshot" => {
                snapshot_request = Some(request.json::<SnapshotRequest>().await?)
            }
            _ => return error_response("route not found", 404),
        }
        let outcome = RefCell::new(None);
        let commit = transaction_sync(&self.storage, || {
            let db = Sqlite(&sql);
            let reply = if let Some(input) = &session_access {
                let requested = input.to_domain(unix_seconds());
                let project_suffix = format!("/projects/{}", input.project);
                let result = input
                    .project_url
                    .strip_suffix(&project_suffix)
                    .zip(tixology_domain::agent_session_route(&requested.route))
                    .filter(|_| input.mechanism() == tixology_identity::CredentialMechanism::Nostr)
                    .ok_or_else(|| Failure {
                        status: 403,
                        body: serde_json::json!({"error":"permission denied"}),
                    })
                    .and_then(|(origin, (session, _))| {
                        tixology_domain::authorize_agent_session(
                            &db,
                            &root,
                            origin,
                            &input.project,
                            &requested,
                            session,
                            input.session_signature.as_deref().unwrap_or_default(),
                        )
                    });
                result.map(|access| Response::from_json(&access))
            } else if let Some(request) = &home_access {
                tixology_domain::authorize_human_home(
                    &db,
                    &root,
                    &request.project,
                    &request.principal,
                    unix_seconds(),
                )
                .map(|()| Response::empty())
            } else if let Some(request) = &snapshot_request {
                let now = unix_seconds();
                let result = (|| {
                    if request.pending.is_none()
                        && let Some(version) = &request.version
                        && deployment_version(&db, &root, now)? == *version
                    {
                        return Ok(None);
                    }
                    deployment_snapshot_page(
                        &db,
                        &root,
                        &request.project,
                        now,
                        request.version.clone(),
                        request.pending.clone(),
                    )
                    .map(Some)
                })();
                result.map(|snapshot| Response::from_json(&snapshot))
            } else if let Some((command, origin, source)) = &command {
                let result = if let Some(origin) = origin {
                    if tixology_domain::is_human_run_route(&command.route) {
                        tixology_domain::dispatch_human_run(&db, &root, command, origin)
                    } else {
                        deployment_version(&db, &root, command.now).and_then(|_| {
                            tixology_domain::iam_requests::dispatch_from(
                                &db,
                                command,
                                origin,
                                source.map(tixology_domain::iam_requests::Source::Network),
                            )
                        })
                    }
                } else {
                    dispatch_deployment(&db, command, &root)
                };
                result.map(|reply| Ok(Response::from_json(&reply.body)?.with_status(reply.status)))
            } else {
                return Err(Error::from("Missing deployment operation"));
            };
            match reply {
                Ok(response) => {
                    outcome.replace(Some(Ok(response?)));
                    Ok(())
                }
                Err(failure) => {
                    outcome.replace(Some(Err(failure)));
                    Err(Error::from("Authority request rejected"))
                }
            }
        });
        let response = match outcome.into_inner() {
            Some(Err(failure)) => failure_response(failure),
            response => {
                commit?;
                response
                    .ok_or_else(|| Error::from("Missing authority result"))?
                    .map_err(database_error)
            }
        }?;
        if command.as_ref().is_some_and(|(request, _, _)| {
            tixology_domain::iam_requests::is_private_route(&request.route)
        }) {
            response
                .headers()
                .set("Cache-Control", "private, no-store")?;
        }
        Ok(response)
    }

    pub(super) async fn current_deployment(
        &self,
        sql: &SqlStorage,
        project: &str,
    ) -> std::result::Result<AuthoritySnapshot, SnapshotError> {
        let mut init = RequestInit::new();
        let has_root = cold_root(&self.env)?.is_some();
        let path = if has_root {
            let version = applied_deployment_version(&Sqlite(sql)).map_err(database_error)?;
            let request = SnapshotRequest {
                project: project.to_owned(),
                version,
                pending: deployment_projection_pending(&Sqlite(sql)).map_err(database_error)?,
            };
            init.with_method(Method::Post)
                .with_body(Some(JsValue::from_str(
                    &serde_json::to_string(&request).map_err(Error::from)?,
                )));
            "/authority-snapshot"
        } else {
            "/authority-mode"
        };
        let internal = Request::new_with_init(&format!("https://project.internal{path}"), &init)?;
        let mut response = deployment_fetch(&self.env, internal).await?;
        if response.status_code() == 409 {
            return Err(SnapshotError::Conflict(response.json().await?));
        }
        if response.status_code() != 200 {
            return Err(Error::from("Deployment authority unavailable").into());
        }
        if has_root {
            return response
                .json::<Option<DeploymentSnapshot>>()
                .await
                .map(|snapshot| {
                    snapshot.map_or(AuthoritySnapshot::Current, AuthoritySnapshot::Updated)
                })
                .map_err(Into::into);
        }
        if response.json::<bool>().await? {
            return Err(Error::from(
                "TIXOLOGY_COLD_ROOT required for existing deployment authority",
            )
            .into());
        }
        Ok(AuthoritySnapshot::Legacy)
    }

    pub(super) fn authorized_watch(
        &self,
        sql: &SqlStorage,
        snapshot: &AuthoritySnapshot,
        principal: &str,
        filter: &WatchFilter,
        event: Option<&WatchEvent>,
        evidence: Option<&PoolEvidence>,
    ) -> std::result::Result<bool, Failure> {
        let db = Sqlite(sql);
        let authorize = || {
            let now = unix_seconds();
            snapshot.reconcile(&db, now).and_then(|()| match event {
                Some(event) => {
                    authorize_federated_watch_event(&db, principal, filter, event, now, evidence)
                }
                None => {
                    authorize_federated_watch(&db, principal, filter, now, evidence).map(|()| true)
                }
            })
        };
        if !matches!(snapshot, AuthoritySnapshot::Updated(_)) {
            return authorize();
        }
        // Authorization can use the projected rows transactionally. Only the
        // normal request path persists a new projection and publishes the lease
        // events that applying it can produce.
        let outcome = RefCell::new(None);
        let transaction = transaction_sync(&self.storage, || {
            outcome.replace(Some(authorize()));
            Err(Error::from("Discard watch authorization projection"))
        });
        if let (Err(_), Some(result)) = (transaction, outcome.into_inner()) {
            return result;
        }
        Err(Failure {
            status: 503,
            body: serde_json::json!({"error": "watch authorization unavailable"}),
        })
    }
}
