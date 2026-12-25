use std::{
    collections::HashMap,
    error::Error,
    fmt::Write,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    time::Duration,
};

use rusqlite::{
    Connection, OpenFlags, TransactionBehavior, params_from_iter,
    types::{Value as SqlValue, ValueRef},
};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tixology_domain::{
    ACTION_SCHEMA_VERSION, DEPLOYMENT_MIGRATION, Db, DeploymentProgress, DeploymentSnapshot,
    DeploymentVersion, Failure, MEMORY_LIFECYCLE_SCHEMA_VERSION, MIGRATIONS, PoolEvidence,
    RDF_STAGE_EXPIRY_SCHEMA_VERSION, Reply, Request, SecretTransport, WatchEvent, WatchFilter,
    applied_deployment_version, apply_deployment_page, authorize_deployment_bootstrap,
    authorize_federated_watch, authorize_federated_watch_event, deployment_projection_pending,
    deployment_snapshot_page, deployment_version, dispatch_authenticated_project,
    dispatch_deployment, drain_watch_events, next_action_deadline, next_deadline,
    next_memory_deadline, next_rdf_stage_deadline, parse_root_recipient,
    pending_project_migrations, reap_action_evidence, reap_expired, reap_memory, reap_rdf_stages,
    require_legacy_authority,
};

use crate::watch::{Subscription, WatchHub};
use tixology_identity::CredentialMechanism;

const DEPLOYMENT_DB: &str = "deployment-authority.sqlite3";
const WATCH_SCHEMA_VERSION: u32 = 5;
pub(crate) type StoreResult<T> = Result<Result<T, Failure>, Box<dyn Error + Send + Sync>>;

const OPEN_PROJECT: OpenFlags =
    OpenFlags::SQLITE_OPEN_READ_WRITE.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);

#[derive(Clone)]
pub struct Store {
    directory: PathBuf,
    lease_changes: Sender<PathBuf>,
    watches: WatchHub,
    cold_root: Option<String>,
    ci_archive: Option<std::sync::Arc<crate::ci_archive::Archive>>,
}

impl Store {
    #[cfg(test)]
    fn new(directory: PathBuf) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Self::with_authority(directory, None)
    }

    #[cfg(test)]
    pub fn with_authority(
        directory: PathBuf,
        cold_root: Option<String>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        Self::with_authority_archive(directory, cold_root, None)
    }

    pub(crate) fn with_authority_archive(
        directory: PathBuf,
        cold_root: Option<String>,
        archive: Option<crate::ci_archive::Archive>,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let mut deadlines = HashMap::new();
        for entry in directory.read_dir()? {
            let entry = entry?;
            let name = entry.file_name();
            if entry.file_type()?.is_file()
                && name
                    .to_str()
                    .and_then(|name| name.strip_suffix(".sqlite3"))
                    .is_some_and(|stem| {
                        stem.len() == 64 && stem.bytes().all(|byte| byte.is_ascii_hexdigit())
                    })
            {
                deadlines.insert(entry.path(), 0);
            }
        }
        let authority_path = directory.join(DEPLOYMENT_DB);
        if cold_root.is_some() {
            if !authority_path.try_exists()? {
                for path in deadlines.keys() {
                    let flags =
                        OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NOFOLLOW);
                    let project = open_project(path, flags)?;
                    if applied_deployment_version(&Sqlite(&project))
                        .map_err(|failure| failure.body.to_string())?
                        .is_some()
                        || deployment_projection_pending(&Sqlite(&project))
                            .map_err(|failure| failure.body.to_string())?
                            .is_some()
                    {
                        return Err(
                            "deployment authority is missing for a projected project".into()
                        );
                    }
                }
            }
            let mut connection = open_project(
                &authority_path,
                OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE,
            )?;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            transaction.execute_batch(DEPLOYMENT_MIGRATION)?;
            transaction.commit()?;
        } else if authority_path.try_exists()? {
            return Err(
                "TIXOLOGY_COLD_ROOT is required for an existing deployment authority".into(),
            );
        }
        let (lease_changes, changes) = mpsc::channel();
        let watches = WatchHub::default();
        let timer_watches = watches.clone();
        let ci_archive = archive.map(std::sync::Arc::new);
        let timer_archive = ci_archive.clone();
        std::thread::Builder::new()
            .name("project-maintenance-timer".to_owned())
            .spawn(move || run_project_timer(deadlines, changes, timer_watches, timer_archive))?;
        Ok(Self {
            directory,
            lease_changes,
            watches,
            cold_root,
            ci_archive,
        })
    }

    pub(crate) fn streaming_request(
        &self,
        project: &str,
        origin: &str,
        request: Request,
        expiry: Option<i64>,
    ) -> StoreResult<tixology_domain::workspace_uploads::Output> {
        let path = self.path(project);
        if !path.try_exists()? {
            return Ok(Err(missing_project(&request.method)));
        }
        let Some(archive) = &self.ci_archive else {
            return Ok(Err(tixology_domain::workspace_uploads::unavailable()));
        };
        let mut connection = open_project(&path, OPEN_PROJECT)?;
        self.migrate_project(&mut connection, &path)?;
        archive.stream(
            self,
            &mut connection,
            &path,
            project,
            origin,
            request,
            expiry,
        )
    }

    /// Reconcile deployment authority and dispatch one metadata phase. The
    /// archive adapter executes filesystem I/O only after this function returns.
    pub(crate) fn ci_transaction<T>(
        &self,
        connection: &mut Connection,
        path: &Path,
        project: &str,
        write: bool,
        action: impl FnOnce(&dyn Db, i64) -> Result<T, Failure>,
    ) -> StoreResult<T> {
        let mut transaction =
            connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let projection = match self.reconcile_project(&Sqlite(&transaction), project) {
            Ok(Projection::Pending) => {
                transaction.commit()?;
                return Ok(Err(synchronization_pending()));
            }
            Ok(projection) => projection,
            Err(failure) => return Ok(Err(failure)),
        };
        let changed = projection == Projection::Changed;
        let result = if changed {
            let savepoint = transaction.savepoint()?;
            let result = action(&Sqlite(&savepoint), unix_micros());
            if result.is_ok() {
                savepoint.commit()?;
            } else {
                savepoint.finish()?;
            }
            result
        } else {
            action(&Sqlite(&transaction), unix_micros())
        };
        if changed || (write && result.is_ok()) {
            self.commit_changes(transaction, path)?;
        } else if result.is_ok() {
            transaction.commit()?;
        } else {
            transaction.rollback()?;
        }
        Ok(result)
    }

    pub(crate) fn mirror_transaction<T>(
        &self,
        project: &str,
        authorize: bool,
        action: impl FnOnce(&dyn Db) -> Result<T, Failure>,
    ) -> StoreResult<Option<T>> {
        let path = self.path(project);
        if !path.try_exists()? {
            return Ok(Ok(None));
        }
        let mut connection = open_project(&path, OPEN_PROJECT)?;
        self.migrate_project(&mut connection, &path)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        if authorize {
            match self.reconcile_project(&Sqlite(&transaction), project) {
                Ok(Projection::Pending) => {
                    self.commit_changes(transaction, &path)?;
                    return Ok(Ok(None));
                }
                Ok(Projection::Changed) => {
                    self.commit_changes(transaction, &path)?;
                    // Check that the most recent authority is available before taking action.
                    return Ok(Ok(None));
                }
                Ok(Projection::Current) => {}
                Err(failure) => return Ok(Err(failure)),
            }
        }
        match action(&Sqlite(&transaction)) {
            Ok(result) => {
                transaction.commit()?;
                Ok(Ok(Some(result)))
            }
            Err(failure) => Ok(Err(failure)),
        }
    }

    pub(crate) fn attachment_model_read(
        &self,
        req: &tixology_domain::PasskeyRequest,
        operator: &str,
    ) -> Result<serde_json::Value, Failure> {
        use tixology_domain::workspace_uploads::Output;
        use tixology_domain::{
            iam_attachment_models as model, iam_conversation_attachments as attachments,
        };
        let cold = self
            .cold_root
            .as_deref()
            .ok_or_else(|| project_failure(404, "route not found"))?;
        let mut fresh = req.clone();
        fresh.now = crate::unix_seconds();
        let binding = self.authority_transaction(|db| model::begin_model_read(db, &fresh, cold))?;
        if tixology_domain::is_human_home_project(&binding.source_project) {
            self.authorize_home(&binding.source_project, &binding.human)?;
        }
        let make_request = |route| Request {
            method: "GET".into(),
            route,
            body: vec![],
            principal: binding.human.clone(),
            event_id: String::new(),
            valid_until: fresh.now + 5,
            now: fresh.now,
            operator: operator.into(),
        };
        let project_url = format!("{}/projects/{}", req.origin, binding.source_project);
        let read = |route| {
            self.bound_request(
                &binding.source_project,
                make_request(route),
                None,
                Some(SecretTransport::Http {
                    deployment: &project_url,
                }),
                None,
                CredentialMechanism::Nostr,
            )
            .map_err(|_| project_failure(503, "attachment source unavailable"))?
        };
        let read_metadata = |principal: &str| -> Result<(usize, bool), Failure> {
            let mut request = make_request(format!(
                "/_artifact-links/source/{}/model",
                binding.artifact
            ));
            request.principal = principal.into();
            if tixology_domain::is_human_home_project(&binding.source_project) {
                self.authorize_home(&binding.source_project, principal)?;
            }
            let metadata = self
                .bound_request(
                    &binding.source_project,
                    request,
                    None,
                    None,
                    None,
                    CredentialMechanism::Nostr,
                )
                .map_err(|_| project_failure(503, "attachment source unavailable"))??
                .body;
            Ok((
                attachments::model_bytes_policy(&metadata, &binding)?,
                metadata["streamed"].as_bool().unwrap_or(false),
            ))
        };
        let storage = read_metadata(&binding.human)?;
        if binding.device != binding.human && read_metadata(&binding.device)? != storage {
            return Err(project_failure(404, "attachment not found"));
        }
        let bytes = if storage.1 {
            let stream = self
                .streaming_request(
                    &binding.source_project,
                    &project_url,
                    make_request(format!("/artifacts/{}/chunks/0", binding.artifact)),
                    None,
                )
                .map_err(|_| project_failure(503, "attachment source unavailable"))??;
            match stream {
                Output::Bytes(bytes) => bytes,
                _ => return Err(project_failure(404, "attachment not found")),
            }
        } else {
            let value = read(format!("/artifacts/{}/bytes", binding.artifact))?.body;
            attachments::decode_model_bytes(&value)?
        };
        if read_metadata(&binding.human)? != storage
            || (binding.device != binding.human && read_metadata(&binding.device)? != storage)
        {
            return Err(project_failure(404, "attachment not found"));
        }
        fresh.now = crate::unix_seconds();
        if self.authority_transaction(|db| model::authorize_model_read(db, &fresh, cold))?
            != binding
        {
            return Err(project_failure(404, "attachment not found"));
        }
        attachments::model_reply(req, &binding, bytes, storage.0)
    }

    pub(crate) fn attachment_delegation_step(
        &self,
        origin: &str,
        project: &str,
        request: &Request,
        step: tixology_domain::iam_attachment_delegations::Step,
    ) -> Result<Reply, Failure> {
        use tixology_domain::iam_attachment_delegations::{Step, phase};
        let cold = self
            .cold_root
            .as_deref()
            .ok_or_else(|| project_failure(404, "route not found"))?;
        match step {
            Step::Authority(command) => self.authority_transaction(|db| {
                let mut fresh = request.clone();
                fresh.now = crate::unix_seconds();
                phase(db, &fresh, cold, origin, project, command)
            }),
            Step::Project(request) => {
                if tixology_domain::is_human_home_project(project) {
                    self.authorize_home(project, &request.principal)?;
                }
                self.bound_request(
                    project,
                    request,
                    None,
                    None,
                    None,
                    CredentialMechanism::Nostr,
                )
                .map_err(|_| project_failure(503, "attachment source unavailable"))?
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn conversation_protects_source(
        &self,
        project: &str,
        artifact: &str,
        now: i64,
    ) -> Result<bool, Failure> {
        self.authority_transaction(|db| {
            tixology_domain::iam_conversation_attachments::protects_source(
                db,
                project,
                artifact,
                now.min(crate::unix_seconds()),
            )
        })
    }

    pub(crate) fn fence_conversation_source(
        &self,
        project: &str,
        artifacts: &[String],
        operation: &str,
        action: &str,
    ) -> Result<(), Failure> {
        if self.cold_root.is_none() {
            return Err(project_failure(503, "deployment authority unavailable"));
        }
        self.authority_transaction(|db| {
            tixology_domain::iam_conversation_attachments::retirement_fence(
                db, project, artifacts, operation, action,
            )
        })
    }

    pub(crate) fn observe_conversation_source(
        &self,
        project: &str,
        artifact: &str,
        now: i64,
    ) -> Result<tixology_domain::iam_conversation_attachments::SourceObservation, Failure> {
        if self.cold_root.is_none() {
            return Err(project_failure(503, "deployment authority unavailable"));
        }
        self.authority_transaction(|db| {
            tixology_domain::iam_conversation_attachments::observe_source(
                db,
                project,
                artifact,
                now.min(crate::unix_seconds()),
            )
        })
    }

    pub(crate) fn attachment_step(
        &self,
        req: &tixology_domain::PasskeyRequest,
        step: tixology_domain::iam_conversation_attachments::Step,
    ) -> Result<Reply, Failure> {
        use tixology_domain::iam_conversation_attachments::{Step, phase};
        let cold = self
            .cold_root
            .as_deref()
            .ok_or_else(|| project_failure(404, "route not found"))?;
        match step {
            Step::Deployment(action) => self.authority_transaction(|db| {
                let mut fresh = req.clone();
                fresh.now = crate::unix_seconds();
                phase(db, &fresh, cold, action)
            }),
            Step::Project { project, request } => {
                if tixology_domain::is_human_home_project(&project) {
                    self.authorize_home(&project, &request.principal)?;
                }
                self.bound_request(
                    &project,
                    request,
                    None,
                    None,
                    None,
                    CredentialMechanism::Nostr,
                )
                .map_err(|_| project_failure(503, "attachment source unavailable"))?
            }
        }
    }

    pub(crate) fn maintain_conversation_attachments(&self) -> Result<(), Failure> {
        use tixology_domain::iam_conversation_attachments::{acknowledge, due, release_source};
        let items = self.authority_transaction(|db| due(db, crate::unix_seconds()))?;
        for item in items {
            let release = (|| -> StoreResult<()> {
                let path = self.path(&item.source_project);
                let mut connection = open_project(&path, OPEN_PROJECT)?;
                self.migrate_project(&mut connection, &path)?;
                let transaction =
                    connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let result = release_source(&Sqlite(&transaction), &item);
                if result.is_ok() {
                    self.commit_changes(transaction, &path)?;
                }
                Ok(result)
            })();
            if matches!(release, Ok(Ok(()))) {
                self.authority_transaction(|db| acknowledge(db, &item))?;
            } else {
                eprintln!(
                    "conversation attachment release deferred for project {}",
                    item.source_project
                );
            }
        }
        Ok(())
    }

    pub fn passkey_request(
        &self,
        request: &tixology_domain::PasskeyRequest,
        operator: &str,
    ) -> StoreResult<tixology_domain::PasskeyResponse> {
        let cold = self.cold_root.as_deref();
        let (name, flags) = if cold.is_some() {
            (DEPLOYMENT_DB, OPEN_PROJECT)
        } else {
            (
                "passkey-auth.db",
                OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE,
            )
        };
        let mut connection = open_project(&self.directory.join(name), flags)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute_batch(tixology_domain::PASSKEY_MIGRATION)?;
        let db = Sqlite(&transaction);
        let mut request = request.clone();
        request.now = crate::unix_seconds();
        let result =
            tixology_domain::dispatch_passkey_with_deployment(&db, &request, cold, |account| {
                if let Some(cold) = cold {
                    tixology_domain::require_passkey_signer(
                        &db,
                        cold,
                        account,
                        crate::unix_seconds(),
                    )
                } else if account == operator {
                    Ok(())
                } else {
                    Err(project_failure(403, "permission denied"))
                }
            });
        if result.is_ok() {
            transaction.commit()?;
        }
        Ok(result)
    }

    pub fn deployment_request(
        &self,
        mut request: Request,
        origin: &str,
        source: Option<std::net::IpAddr>,
    ) -> StoreResult<Reply> {
        let Some(cold_root) = self.cold_root.as_deref() else {
            return Ok(Err(project_failure(404, "route not found")));
        };
        Ok(self.authority_transaction(|db| {
            request.now = crate::unix_seconds();
            if request.now > request.valid_until {
                return Err(project_failure(401, "authentication event expired"));
            }
            if tixology_domain::is_human_run_route(&request.route) {
                return tixology_domain::dispatch_human_run(db, cold_root, &request, origin);
            }
            if tixology_domain::iam_requests::is_route(&request.route) {
                deployment_version(db, cold_root, request.now)?;
                return tixology_domain::iam_requests::dispatch_from(
                    db,
                    &request,
                    origin,
                    source.map(tixology_domain::iam_requests::Source::Peer),
                );
            }
            dispatch_deployment(db, &request, cold_root)
        }))
    }

    fn authority_transaction<T>(
        &self,
        action: impl FnOnce(&dyn Db) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let execute = || -> StoreResult<T> {
            let path = self.directory.join(DEPLOYMENT_DB);
            let mut connection = open_project(&path, OPEN_PROJECT)?;
            let transaction =
                connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let result = action(&Sqlite(&transaction));
            if result.is_ok() {
                transaction.commit()?;
            }
            Ok(result)
        };
        execute().map_err(|error| {
            eprintln!("open deployment authority transaction: {error}");
            project_failure(503, "deployment authority unavailable")
        })?
    }

    pub(crate) fn authorize_home(&self, project: &str, principal: &str) -> Result<(), Failure> {
        let cold = self
            .cold_root
            .as_deref()
            .ok_or_else(|| project_failure(404, "route not found"))?;
        self.authority_transaction(|db| {
            tixology_domain::authorize_human_home(
                db,
                cold,
                project,
                principal,
                crate::unix_seconds(),
            )
        })
    }

    fn deployment_snapshot(
        &self,
        project: &str,
        applied_version: Option<DeploymentVersion>,
        pending: Option<DeploymentProgress>,
    ) -> Result<Option<DeploymentSnapshot>, Failure> {
        let Some(cold_root) = self.cold_root.as_deref() else {
            return match self.directory.join(DEPLOYMENT_DB).try_exists() {
                Ok(false) => Ok(None),
                _ => Err(project_failure(503, "deployment authority unavailable")),
            };
        };
        self.authority_transaction(|db| {
            let now = crate::unix_seconds();
            if pending.is_none()
                && let Some(applied) = &applied_version
                && deployment_version(db, cold_root, now)? == *applied
            {
                return Ok(None);
            }
            deployment_snapshot_page(db, cold_root, project, now, applied_version, pending)
                .map(Some)
        })
    }

    fn reconcile_project(&self, db: &dyn Db, project: &str) -> Result<Projection, Failure> {
        let (version, pending) = if self.cold_root.is_some() {
            (
                applied_deployment_version(db)?,
                deployment_projection_pending(db)?,
            )
        } else {
            (None, None)
        };
        match self.deployment_snapshot(project, version, pending)? {
            Some(snapshot) => {
                if apply_deployment_page(db, &snapshot, crate::unix_seconds())? {
                    Ok(Projection::Changed)
                } else {
                    Ok(Projection::Pending)
                }
            }
            None if self.cold_root.is_some() => Ok(Projection::Current),
            None => {
                require_legacy_authority(db)?;
                Ok(Projection::Current)
            }
        }
    }

    #[cfg(test)]
    fn request(
        &self,
        project: &str,
        request: Request,
        credential_expires_at: Option<i64>,
    ) -> StoreResult<Reply> {
        self.bound_request(
            project,
            request,
            credential_expires_at,
            None,
            None,
            CredentialMechanism::Nostr,
        )
    }

    pub fn agent_session_request(
        &self,
        origin: &str,
        project: &str,
        mut request: Request,
        signature: &str,
    ) -> StoreResult<Reply> {
        let Some(cold) = self.cold_root.as_deref() else {
            return Ok(Err(project_failure(403, "permission denied")));
        };
        let Some((session, _)) = tixology_domain::agent_session_route(&request.route) else {
            return Ok(Err(project_failure(403, "permission denied")));
        };
        let session = session.to_owned();
        let path = self.path(project);
        if !path.try_exists()? {
            return Ok(Err(missing_project(&request.method)));
        }
        let mut connection = open_project(&path, OPEN_PROJECT)?;
        self.migrate_project(&mut connection, &path)?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let projection = match self.reconcile_project(&Sqlite(&transaction), project) {
            Ok(Projection::Pending) => {
                transaction.commit()?;
                return Ok(Err(synchronization_pending()));
            }
            Err(failure) => return Ok(Err(failure)),
            Ok(projection) => projection,
        };
        let result = self.authority_transaction(|ledger| {
            request.now = crate::unix_seconds();
            let access = tixology_domain::authorize_agent_session(
                ledger, cold, origin, project, &request, &session, signature,
            )?;
            Ok(tixology_domain::dispatch_agent_session_project(
                &Sqlite(&transaction),
                &request,
                project,
                unix_micros(),
                &access,
            ))
        });
        match result {
            Ok(Ok(reply)) => {
                if request.method != "GET" || projection == Projection::Changed {
                    self.commit_changes(transaction, &path)?;
                } else {
                    transaction.commit()?;
                }
                Ok(Ok(reply))
            }
            Ok(Err(failure)) | Err(failure) => Ok(Err(failure)),
        }
    }

    pub fn bound_request(
        &self,
        project: &str,
        mut request: Request,
        credential_expires_at: Option<i64>,
        transport: Option<SecretTransport<'_>>,
        evidence: Option<&PoolEvidence>,
        mechanism: CredentialMechanism,
    ) -> StoreResult<Reply> {
        let path = self.path(project);
        let mut connection = if path.try_exists()? {
            open_project(&path, OPEN_PROJECT)?
        } else {
            let bootstrap =
                request.method == "POST" && request.route.split('?').next() == Some("/bootstrap");
            if !bootstrap {
                return Ok(Err(missing_project(&request.method)));
            }
            request.now = crate::unix_seconds();
            if request.now > request.valid_until
                || credential_expires_at.is_some_and(|expires| request.now >= expires)
            {
                return Ok(Err(project_failure(401, "authentication event expired")));
            }
            let authorized = match self.deployment_snapshot(project, None, None) {
                Ok(Some(snapshot)) => authorize_deployment_bootstrap(&snapshot, &request),
                Err(failure) => Err(failure),
                Ok(None) if request.principal == request.operator => {
                    parse_root_recipient(&request.body).map(|_| ())
                }
                Ok(None) => Err(missing_project(&request.method)),
            };
            if let Err(failure) = authorized {
                return Ok(Err(failure));
            }
            open_project(&path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE)?
        };
        self.migrate_project(&mut connection, &path)?;
        if let Some(archive) = &self.ci_archive
            && crate::ci_archive::Archive::matches(&request)
        {
            return archive.dispatch(
                self,
                &mut connection,
                &path,
                project,
                request,
                credential_expires_at,
                mechanism,
                transport,
            );
        }

        let read_only = request.is_read_only();
        let cursor_metadata_write =
            request.method == "POST" && tixology::is_rdf_cursor_query(&request.route);
        let behavior = if read_only
            && !tixology::is_foreground_node_detail(&request.method, &request.route)
            && !cursor_metadata_write
            && self.cold_root.is_none()
            && evidence.is_none()
        {
            TransactionBehavior::Deferred
        } else {
            TransactionBehavior::Immediate
        };
        let mut transaction = connection.transaction_with_behavior(behavior)?;
        let projection = match self.reconcile_project(&Sqlite(&transaction), project) {
            Ok(Projection::Pending) => {
                transaction.commit()?;
                return Ok(Err(synchronization_pending()));
            }
            Ok(projection) => projection,
            Err(failure) => return Ok(Err(failure)),
        };
        let reconciled = projection == Projection::Changed;
        let mut dispatch = |connection: &Connection| {
            let now_micros = unix_micros();
            request.now = now_micros / 1_000_000;
            if request.now > request.valid_until
                || credential_expires_at.is_some_and(|expires| request.now >= expires)
            {
                return Err(project_failure(401, "authentication event expired"));
            }
            dispatch_authenticated_project(
                &Sqlite(connection),
                &request,
                project,
                now_micros,
                transport,
                evidence,
                mechanism.audit_name(),
                credential_expires_at,
            )
        };
        let result = if reconciled {
            // The request's writes can roll back independently of the
            // authority changes, which may release leases even on denial.
            let savepoint = transaction.savepoint()?;
            let result = dispatch(&savepoint);
            if result.is_ok() {
                savepoint.commit()?;
            } else {
                savepoint.finish()?;
            }
            result
        } else {
            dispatch(&transaction)
        };
        if reconciled || (!read_only && result.is_ok()) {
            self.commit_changes(transaction, &path)?;
        } else if result.is_ok() {
            transaction.commit()?;
        } else {
            transaction.rollback()?;
        }
        Ok(result)
    }

    fn migrate_project(
        &self,
        connection: &mut Connection,
        path: &Path,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        let previous = migrate(connection)?;
        if previous != 0 && (previous as usize) < MIGRATIONS.len() {
            // A read can install deadlines after startup maintenance ran.
            self.lease_changes.send(path.to_owned())?;
        }
        Ok(())
    }

    fn commit_changes(
        &self,
        transaction: rusqlite::Transaction<'_>,
        path: &Path,
    ) -> Result<(), Box<dyn Error + Send + Sync>> {
        // The scheduler takes the SQLite write lock before observing changes.
        self.lease_changes.send(path.to_owned())?;
        let events =
            drain_watch_events(&Sqlite(&transaction)).map_err(|error| error.body.to_string())?;
        self.watches.commit(transaction, path, events)?;
        Ok(())
    }

    pub(crate) fn subscribe_watch(
        &self,
        project: &str,
        principal: &str,
        filter: &WatchFilter,
        valid_until: i64,
        credential_expires_at: Option<i64>,
        evidence: Option<PoolEvidence>,
    ) -> StoreResult<(Subscription, WatchReader)> {
        let path = self.path(project);
        if !path.try_exists()? {
            return Ok(Err(Failure {
                status: 404,
                body: serde_json::json!({"error": "project not found"}),
            }));
        }
        let mut connection = open_project(&path, OPEN_PROJECT)?;
        self.migrate_project(&mut connection, &path)?;
        drop(connection);
        let flags = if self.cold_root.is_some() {
            OPEN_PROJECT
        } else {
            OpenFlags::SQLITE_OPEN_READ_ONLY.union(OpenFlags::SQLITE_OPEN_NOFOLLOW)
        };
        let mut reader = WatchReader {
            connection: open_project(&path, flags)?,
            store: self.clone(),
            project: project.to_owned(),
            evidence,
        };
        let now = crate::unix_seconds();
        if now > valid_until || credential_expires_at.is_some_and(|expires| now >= expires) {
            return Ok(Err(Failure {
                status: 401,
                body: serde_json::json!({"error": "authentication event expired"}),
            }));
        }
        let result = reader.authorize(principal, filter, None).and_then(|_| {
            if credential_expires_at.is_some_and(|expires| crate::unix_seconds() >= expires) {
                return Err(Failure {
                    status: 401,
                    body: serde_json::json!({"error": "authentication event expired"}),
                });
            }
            self.watches
                .subscribe(&path)
                .map(|subscription| (subscription, reader))
        });
        Ok(result)
    }

    fn path(&self, project: &str) -> PathBuf {
        // A fixed-width digest keeps case-sensitive IDs distinct on case-insensitive filesystems.
        let mut name = String::with_capacity(72);
        for byte in Sha256::digest(project) {
            write!(name, "{byte:02x}").expect("writing to a string cannot fail");
        }
        name.push_str(".sqlite3");
        self.directory.join(name)
    }
}

#[derive(PartialEq, Eq)]
enum Projection {
    Current,
    Changed,
    Pending,
}

fn synchronization_pending() -> Failure {
    project_failure(503, "deployment authority synchronization pending")
}

fn project_failure(status: u16, error: &str) -> Failure {
    Failure {
        status,
        body: serde_json::json!({"error": error}),
    }
}

fn missing_project(method: &str) -> Failure {
    match method {
        "POST" | "PUT" | "PATCH" => project_failure(403, "permission denied"),
        _ => project_failure(404, "project not found"),
    }
}

pub(crate) struct WatchReader {
    connection: Connection,
    store: Store,
    project: String,
    evidence: Option<PoolEvidence>,
}

impl WatchReader {
    pub(crate) fn authorize(
        &mut self,
        principal: &str,
        filter: &WatchFilter,
        event: Option<&WatchEvent>,
    ) -> Result<bool, Failure> {
        // Reuse the connection and prepared statements, with a fresh snapshot
        // for every authorization. The transaction ends before socket I/O.
        let behavior = if self.store.cold_root.is_some() {
            TransactionBehavior::Immediate
        } else {
            TransactionBehavior::Deferred
        };
        let transaction = self
            .connection
            .transaction_with_behavior(behavior)
            .map_err(|error| {
                eprintln!("begin watch delivery authorization: {error}");
                Failure {
                    status: 500,
                    body: serde_json::json!({"error": "project database error"}),
                }
            })?;
        let db = Sqlite(&transaction);
        let projection = self.store.reconcile_project(&db, &self.project)?;
        let result = if projection == Projection::Pending {
            Err(synchronization_pending())
        } else {
            let now = crate::unix_seconds();
            match event {
                Some(event) => authorize_federated_watch_event(
                    &db,
                    principal,
                    filter,
                    event,
                    now,
                    self.evidence.as_ref(),
                ),
                None => {
                    authorize_federated_watch(&db, principal, filter, now, self.evidence.as_ref())
                        .map(|()| true)
                }
            }
        };
        if projection != Projection::Current {
            self.store
                .commit_changes(transaction, &self.store.path(&self.project))
                .map_err(|error| {
                    eprintln!("commit watch authority projection: {error}");
                    project_failure(503, "watch authorization unavailable")
                })?;
        }
        result
    }
}

fn open_project(path: &Path, flags: OpenFlags) -> rusqlite::Result<Connection> {
    let connection = Connection::open_with_flags(path, flags)?;
    connection.busy_timeout(Duration::from_secs(5))?;
    connection.pragma_update(None, "foreign_keys", true)?;
    Ok(connection)
}

fn run_project_timer(
    mut deadlines: HashMap<PathBuf, i64>,
    changes: Receiver<PathBuf>,
    watches: WatchHub,
    archive: Option<std::sync::Arc<crate::ci_archive::Archive>>,
) {
    loop {
        // A notification invalidates our estimate. Fetch the current deadline under
        // the write lock, even if notifications from concurrent commits arrive out of order.
        for path in changes.try_iter().take(256) {
            deadlines.insert(path, 0);
        }
        let now = crate::unix_seconds();
        deadlines.retain(|path, deadline| {
            if *deadline > now {
                return true;
            }
            match maintain_project(path, &watches, now).and_then(|deadline| {
                let retirement = maintain_retirements(path, archive.as_deref(), now)?;
                let deadline = deadline.into_iter().chain(retirement).min();
                if let Some(archive) = &archive {
                    let uploads = maintain_workspace_uploads(path, archive, now)?;
                    Ok(deadline.into_iter().chain(uploads).min())
                } else {
                    Ok(deadline)
                }
            }) {
                Ok(Some(next)) => *deadline = next,
                Ok(None) => return false,
                Err(error) => {
                    eprintln!("project maintenance for {}: {error}", path.display());
                    *deadline = crate::unix_seconds() + 1;
                }
            }
            true
        });

        let change = match deadlines.values().min() {
            Some(deadline) => {
                let until = std::time::UNIX_EPOCH + Duration::from_secs(*deadline as u64);
                let remaining = until
                    .duration_since(std::time::SystemTime::now())
                    .unwrap_or_default();
                changes.recv_timeout(remaining)
            }
            None => changes.recv().map_err(|_| RecvTimeoutError::Disconnected),
        };
        match change {
            Ok(path) => {
                deadlines.insert(path, 0);
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn unix_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_micros() as i64
}

fn maintain_project(
    path: &Path,
    watches: &WatchHub,
    now: i64,
) -> Result<Option<i64>, Box<dyn Error + Send + Sync>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut connection = open_project(path, OPEN_PROJECT)?;
    // Older schemas cannot contain leases. They migrate on demand.
    if !(3..=MIGRATIONS.len() as u32).contains(&schema_version(&connection)?) {
        return Ok(None);
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let db = Sqlite(&transaction);
    reap_expired(&db, now).map_err(|error| error.body.to_string())?;
    let lease_deadline = next_deadline(&db).map_err(|error| error.body.to_string())?;
    let version = schema_version(&transaction)?;
    let action_deadline = if version >= ACTION_SCHEMA_VERSION {
        reap_action_evidence(&db, now).map_err(|error| error.body.to_string())?;
        next_action_deadline(&db)
            .map_err(|error| error.body.to_string())?
            .map(|deadline| deadline.max(now + 1))
    } else {
        None
    };
    let rdf_deadline = if version >= RDF_STAGE_EXPIRY_SCHEMA_VERSION {
        let mut deadline =
            next_rdf_stage_deadline(&db, now).map_err(|error| error.body.to_string())?;
        if deadline.is_some_and(|due| due <= now) {
            reap_rdf_stages(&db, now).map_err(|error| error.body.to_string())?;
            deadline = next_rdf_stage_deadline(&db, now)
                .map_err(|error| error.body.to_string())?
                .map(|deadline| deadline.max(now + 1));
        }
        deadline
    } else {
        None
    };
    let memory_deadline = if version >= MEMORY_LIFECYCLE_SCHEMA_VERSION {
        let mut deadline = next_memory_deadline(&db).map_err(|error| error.body.to_string())?;
        if deadline.is_some_and(|due| due <= now) {
            reap_memory(&db, now).map_err(|error| error.body.to_string())?;
            deadline = next_memory_deadline(&db)
                .map_err(|error| error.body.to_string())?
                .map(|deadline| deadline.max(now + 1));
        }
        deadline
    } else {
        None
    };
    let invitation_deadline = if version >= 117 {
        tixology_domain::reap_dashboard_invitations(&db, now)
            .map_err(|error| error.body.to_string())?;
        tixology_domain::next_dashboard_invitation_deadline(&db)
            .map_err(|error| error.body.to_string())?
            .map(|deadline| deadline.max(now + 1))
    } else {
        None
    };
    let archive_deadline = if version >= tixology_domain::TICKET_ARCHIVE_SCHEMA_VERSION {
        let (deadline, error) = tixology_domain::maintain_ticket_archive(&db, now);
        if let Some(error) = error {
            eprintln!(
                "ticket archive preview for {}: {}",
                path.display(),
                error.body
            );
        }
        deadline
    } else {
        None
    };
    let next = lease_deadline
        .into_iter()
        .chain(action_deadline)
        .chain(rdf_deadline)
        .chain(memory_deadline)
        .chain(invitation_deadline)
        .chain(archive_deadline)
        .min();
    #[cfg(feature = "workflow-role-preview")]
    let next = if version >= tixology_domain::HOLD_SCHEMA_VERSION {
        tixology_domain::expire_due_builder_holds(&db, unix_micros())
            .map_err(|error| error.body.to_string())?;
        let hold_deadline = tixology_domain::next_builder_hold_deadline(&db)
            .map_err(|error| error.body.to_string())?
            .map(|deadline| deadline.max(now + 1));
        next.into_iter().chain(hold_deadline).min()
    } else {
        next
    };
    #[cfg(feature = "workflow-role-preview")]
    let next = if version >= tixology_domain::BUILDER_WAKE_SCHEMA_VERSION {
        let now_micros = unix_micros();
        let now = now_micros / 1_000_000;
        let mut wake_deadline = tixology_domain::next_builder_wake_deadline(&db)
            .map_err(|error| error.body.to_string())?;
        if wake_deadline.is_some_and(|deadline| deadline <= now) {
            tixology_domain::expire_due_builder_wakes(&db, now_micros)
                .map_err(|error| error.body.to_string())?;
            wake_deadline = tixology_domain::next_builder_wake_deadline(&db)
                .map_err(|error| error.body.to_string())?
                .map(|deadline| deadline.max(now + 1));
        }
        next.into_iter().chain(wake_deadline).min()
    } else {
        next
    };
    let events = if version >= WATCH_SCHEMA_VERSION {
        drain_watch_events(&db).map_err(|error| error.body.to_string())?
    } else {
        Vec::new()
    };
    watches.commit(transaction, path, events)?;
    Ok(next)
}

fn maintain_retirements(
    path: &Path,
    archive: Option<&crate::ci_archive::Archive>,
    now: i64,
) -> Result<Option<i64>, Box<dyn Error + Send + Sync>> {
    use tixology_domain::workspace_retirement as retirement;
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut connection = open_project(path, OPEN_PROJECT)?;
    if schema_version(&connection)? < retirement::SCHEMA_VERSION {
        return Ok(None);
    }
    let next =
        retirement::next_deadline(&Sqlite(&connection)).map_err(|error| error.body.to_string())?;
    if next.is_none_or(|deadline| deadline > now) {
        return Ok(next);
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let due =
        retirement::claim(&Sqlite(&transaction), now).map_err(|error| error.body.to_string())?;
    transaction.commit()?;
    for object in due {
        let fenced =
            archive.is_some_and(|archive| archive.fence_retirement_object(&object).is_ok());
        let now = crate::unix_seconds();
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let db = Sqlite(&transaction);
        if fenced {
            retirement::acknowledge(&db, &object, now)
        } else {
            retirement::defer_object(&db, &object, now)
        }
        .map_err(|error| error.body.to_string())?;
        transaction.commit()?;
    }
    retirement::next_deadline(&Sqlite(&connection)).map_err(|error| error.body.to_string().into())
}

fn maintain_workspace_uploads(
    path: &Path,
    archive: &crate::ci_archive::Archive,
    now: i64,
) -> Result<Option<i64>, Box<dyn Error + Send + Sync>> {
    use tixology_domain::workspace_uploads as uploads;
    if !path.try_exists()? {
        return Ok(None);
    }
    let mut connection = open_project(path, OPEN_PROJECT)?;
    if schema_version(&connection)? < uploads::SCHEMA_VERSION {
        return Ok(None);
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let due =
        uploads::retire_due(&Sqlite(&transaction), now).map_err(|error| error.body.to_string())?;
    transaction.commit()?;
    for (generation, keys) in due {
        let expected = keys.len();
        let fenced: Vec<_> = keys
            .into_iter()
            .filter(|key| archive.fence_upload(key))
            .collect();
        uploads::cleanup_checked(
            &Sqlite(&connection),
            &generation,
            now,
            &fenced,
            fenced.len() != expected,
        )
        .map_err(|error| error.body.to_string())?;
    }
    uploads::next_deadline(&Sqlite(&connection)).map_err(|error| error.body.to_string().into())
}

fn migrate(connection: &mut Connection) -> Result<u32, Box<dyn Error + Send + Sync>> {
    let version = schema_version(connection)?;
    #[cfg(feature = "mirror-fixture")]
    let needs_retry_schema = tixology_domain::mirror_delivery::installed(&Sqlite(connection))
        .map_err(|error| error.body.to_string())?
        && !tixology_domain::mirror_delivery::retry_installed(&Sqlite(connection))
            .map_err(|error| error.body.to_string())?;
    #[cfg(not(feature = "mirror-fixture"))]
    let needs_retry_schema = false;
    if version as usize == MIGRATIONS.len() && !needs_retry_schema {
        return Ok(version);
    }

    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // Re-read after obtaining the write lock in case another request migrated first.
    let version = schema_version(&transaction)?;
    for migration in pending_project_migrations(&Sqlite(&transaction), version as usize)? {
        transaction.execute_batch(migration)?;
    }
    #[cfg(feature = "mirror-fixture")]
    if version == 0
        && std::env::var(tixology_domain::mirror_host::FIXTURE_URL)
            .is_ok_and(|url| tixology_domain::mirror_host::valid_fixture_url(&url))
    {
        transaction.execute_batch(tixology_domain::MIRROR_FIXTURE_SQL)?;
        transaction.execute_batch(tixology_domain::MIRROR_FIXTURE_RETRY_SQL)?;
    }
    #[cfg(feature = "mirror-fixture")]
    if needs_retry_schema {
        transaction.execute_batch(tixology_domain::MIRROR_FIXTURE_RETRY_SQL)?;
    }
    transaction.pragma_update(None, "user_version", MIGRATIONS.len() as u32)?;
    transaction.commit()?;
    Ok(version)
}

fn schema_version(connection: &Connection) -> rusqlite::Result<u32> {
    connection.pragma_query_value(None, "user_version", |row| row.get(0))
}

struct Sqlite<'a>(&'a Connection);

impl Db for Sqlite<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> Result<Vec<Value>, String> {
        let mut statement = self
            .0
            .prepare_cached(sql)
            .map_err(|error| error.to_string())?;
        let columns: Vec<_> = statement
            .column_names()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let parameters = args.iter().map(sql_value).collect::<Result<Vec<_>, _>>()?;
        let mut cursor = statement
            .query(params_from_iter(parameters))
            .map_err(|error| error.to_string())?;
        let mut result = Vec::new();
        while let Some(row) = cursor.next().map_err(|error| error.to_string())? {
            let mut object = Map::new();
            for (index, column) in columns.iter().enumerate() {
                let value = row.get_ref(index).map_err(|error| error.to_string())?;
                let value = match value {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(value) => Value::from(value),
                    ValueRef::Real(value) => Value::from(value),
                    ValueRef::Text(value) => {
                        Value::from(std::str::from_utf8(value).map_err(|error| error.to_string())?)
                    }
                    ValueRef::Blob(_) => return Err("unsupported SQLite blob column".to_owned()),
                };
                object.insert(column.clone(), value);
            }
            result.push(Value::Object(object));
        }
        Ok(result)
    }
}

fn sql_value(value: &Value) -> Result<SqlValue, String> {
    match value {
        Value::Null => Ok(SqlValue::Null),
        Value::Bool(value) => Ok(SqlValue::Integer(i64::from(*value))),
        Value::Number(number) if number.is_i64() => Ok(SqlValue::Integer(number.as_i64().unwrap())),
        Value::Number(number) if number.is_f64() => Ok(SqlValue::Real(number.as_f64().unwrap())),
        Value::String(value) => Ok(SqlValue::Text(value.clone())),
        _ => Err("unsupported SQLite parameter".to_owned()),
    }
}

#[cfg(test)]
mod scheduler_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn fast_retirement_clock_cannot_expire_a_conversation_reservation() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().canonicalize().unwrap();
        let store = Store::with_authority(path.clone(), Some("fixture".into())).unwrap();
        let db = Connection::open(path.join(DEPLOYMENT_DB)).unwrap();
        let artifact = "12345678901234567890123456789012";
        let now = crate::unix_seconds();
        db.execute(
            "INSERT INTO deployment_conversations
            (key,id,origin,generation,human,agent,expires_at,retention_seconds)
            VALUES ('thread','thread','https://example.test',1,'owner','agent',?1,60)",
            [now + 300],
        )
        .unwrap();
        db.execute(
            "INSERT INTO deployment_conversation_attachments
            (conversation,id,source_project,artifact,prepared_until,owner)
            VALUES ('thread','link','source',?1,?2,'owner')",
            rusqlite::params![artifact, now + 60],
        )
        .unwrap();
        assert!(
            store
                .conversation_protects_source("source", artifact, now + 120)
                .unwrap()
        );
    }

    #[test]
    fn conversation_sources_are_protected_until_reference_or_reservation_ends() {
        use tixology_domain::iam_conversation_attachments::protects_source;
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(tixology_domain::DEPLOYMENT_MIGRATION)
            .unwrap();
        let artifact = "12345678901234567890123456789012";
        let protected = |now| protects_source(&Sqlite(&db), "source", artifact, now).unwrap();
        assert!(!protected(50));
        let observe = |id| {
            tixology_domain::iam_conversation_attachments::observe_source(
                &Sqlite(&db),
                "source",
                id,
                50,
            )
            .unwrap()
        };
        let before = observe(artifact).revision;

        db.execute_batch(
            "INSERT INTO deployment_conversations
            (key,id,origin,generation,human,agent,expires_at,retention_seconds)
            VALUES ('thread','thread','https://example.test',1,'owner','agent',100,60)",
        )
        .unwrap();
        db.execute(
            "INSERT INTO deployment_conversation_attachments
            (conversation,id,source_project,artifact,prepared_until,owner)
            VALUES ('thread','link','source',?1,80,'owner')",
            [artifact],
        )
        .unwrap();
        let prepared = observe(artifact);
        assert!(prepared.protected && prepared.revision > before);
        assert_eq!(observe("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").revision, 0);
        assert!(protected(79));
        assert!(!protected(80));
        db.execute_batch(
            "UPDATE deployment_conversation_attachments
                          SET sha256='digest', prepared_until=NULL",
        )
        .unwrap();
        assert!(protected(99));
        assert!(!protected(100));
        assert!(!protects_source(&Sqlite(&db), "other", artifact, 99).unwrap());
        db.execute_batch("UPDATE deployment_conversations SET cancelled=1")
            .unwrap();
        assert!(protected(99));
        db.execute_batch("UPDATE deployment_conversation_attachments SET detached=1")
            .unwrap();
        assert!(!protected(99));
        db.execute_batch(
            "UPDATE deployment_conversation_attachments SET detached=0;
                          UPDATE deployment_conversations SET purged=1",
        )
        .unwrap();
        assert!(!protected(99));
        let detached = observe(artifact);
        assert!(!detached.protected && detached.revision > prepared.revision);
    }

    #[test]
    fn root_budget_migration_preserves_existing_unbudgeted_claims() {
        let mut db = Connection::open_in_memory().unwrap();
        db.pragma_update(None, "foreign_keys", true).unwrap();
        for migration in &MIGRATIONS[..102] {
            db.execute_batch(migration).unwrap();
        }
        let original = (
            "worker",
            "token-before-budget",
            150,
            "generation-before-budget",
        );
        db.execute(
            "INSERT INTO nodes (id,path,title) VALUES ('prior','/task/prior/','Prior work')",
            [],
        )
        .unwrap();
        db.execute(
            "INSERT INTO task_leases (task_id,owner,token,expires_at,generation) VALUES ('prior',?1,?2,?3,?4)",
            original,
        ).unwrap();
        db.pragma_update(None, "user_version", 102).unwrap();

        assert_eq!(migrate(&mut db).unwrap(), 102);
        assert_eq!(schema_version(&db).unwrap(), MIGRATIONS.len() as u32);
        let actual: (String, String, i64, String) = db
            .query_row(
                "SELECT owner,token,expires_at,generation FROM task_leases WHERE task_id='prior'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(
            (
                actual.0.as_str(),
                actual.1.as_str(),
                actual.2,
                actual.3.as_str()
            ),
            original
        );
        let budgets: i64 = db
            .query_row("SELECT count(*) FROM workflow_root_budgets", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(budgets, 0);
    }

    #[test]
    fn legacy_detached_release_lookup_survives_schema_upgrade_and_rejects_ambiguity() {
        const REVIEW: &str = "/tasks/historical/detached-review";
        const OWNER: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        const FIXTURES: [(usize, &str); 2] = [
            (
                50,
                include_str!("../tests/fixtures/detached-release-schema-50.sql"),
            ),
            (
                51,
                include_str!("../tests/fixtures/detached-release-schema-51.sql"),
            ),
        ];

        let stored_receipt = |db: &Connection, operation_id: &str| -> String {
            db.query_row(
                "SELECT response FROM task_detached_review_receipts
                 WHERE task_id = 'historical' AND operation_id = ?1",
                [operation_id],
                |row| row.get(0),
            )
            .unwrap()
        };
        let lookup_route = |receipt: &str| {
            let binding: Value = serde_json::from_str(receipt).unwrap();
            format!(
                "{REVIEW}/receipts/by-claim?claim={}&generation={}",
                binding["claim_id"].as_str().unwrap(),
                binding["generation"].as_str().unwrap(),
            )
        };
        let read = |db: &mut Connection, route: &str| {
            let transaction = db.transaction().unwrap();
            tixology_domain::dispatch_project(
                &Sqlite(&transaction),
                &Request {
                    method: "GET".into(),
                    route: route.into(),
                    body: Vec::new(),
                    principal: OWNER.into(),
                    event_id: "9".repeat(64),
                    operator: OWNER.into(),
                    valid_until: i64::MAX,
                    now: 1,
                },
                "test",
                9,
            )
            .map(|reply| (reply.status, serde_json::to_string(&reply.body).unwrap()))
            .map_err(|error| error.status)
        };

        for (old_version, fixture) in FIXTURES {
            let directory = tempfile::tempdir().unwrap();
            let path = directory
                .path()
                .canonicalize()
                .unwrap()
                .join("legacy.sqlite3");
            let prior = Connection::open(&path).unwrap();
            prior.pragma_update(None, "foreign_keys", true).unwrap();
            for sql in &MIGRATIONS[..old_version] {
                prior.execute_batch(sql).unwrap();
            }
            prior.execute_batch(fixture).unwrap();
            prior
                .pragma_update(None, "user_version", old_version as u32)
                .unwrap();

            let direct = format!("{REVIEW}/receipts/prior-hold");
            let original = stored_receipt(&prior, "prior-hold");
            let later = stored_receipt(&prior, "later-submit");
            let lookup = lookup_route(&original);
            let later_lookup = lookup_route(&later);
            drop(prior);

            let mut current = open_project(&path, OPEN_PROJECT).unwrap();
            assert_eq!(migrate(&mut current).unwrap(), old_version as u32);
            assert_eq!(schema_version(&current).unwrap(), MIGRATIONS.len() as u32);
            assert_eq!(stored_receipt(&current, "prior-hold"), original);
            assert_eq!(
                read(&mut current, &lookup),
                Ok((200, original.clone())),
                "historical claim lookup after upgrading schema {old_version}"
            );
            assert_eq!(read(&mut current, &later_lookup), Ok((200, later)));
            assert_eq!(read(&mut current, &direct), Ok((200, original.clone())));

            // Supported claim transitions cannot create a second release. Import
            // an inconsistent row to verify that lookup fails closed anyway.
            current
                .execute(
                    "INSERT INTO task_detached_review_receipts
                 SELECT task_id, 'duplicate', actor, action, request_sha256,
                        json_set(response, '$.operation_id', 'duplicate')
                 FROM task_detached_review_receipts WHERE operation_id = 'prior-hold'",
                    [],
                )
                .unwrap();
            assert_eq!(read(&mut current, &lookup), Err(409));
            assert_eq!(read(&mut current, &direct), Ok((200, original)));
        }
    }

    #[test]
    fn detached_release_index_collision_does_not_advance_schema() {
        let mut connection = Connection::open_in_memory().unwrap();
        for sql in &MIGRATIONS[..51] {
            connection.execute_batch(sql).unwrap();
        }
        connection.pragma_update(None, "user_version", 51).unwrap();
        connection
            .execute_batch(
                "CREATE INDEX task_detached_release_receipts_by_claim
             ON task_detached_review_receipts(operation_id)",
            )
            .unwrap();
        assert!(migrate(&mut connection).is_err());
        assert_eq!(schema_version(&connection).unwrap(), 51);

        connection
            .execute_batch("DROP INDEX task_detached_release_receipts_by_claim")
            .unwrap();
        migrate(&mut connection).unwrap();
        assert_eq!(
            schema_version(&connection).unwrap(),
            MIGRATIONS.len() as u32
        );
        let index: String = connection.query_row(
            "SELECT sql FROM sqlite_schema WHERE name = 'task_detached_release_receipts_by_claim'",
            [], |row| row.get(0),
        ).unwrap();
        assert!(index.contains("json_extract(response, '$.claim_id')"));
        assert!(index.contains("WHERE action IN ('submit', 'hold')"));
    }

    #[test]
    fn jwt_expiry_is_independent_of_the_replay_deadline() {
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().canonicalize().unwrap()).unwrap();
        let operator = "a".repeat(64);
        let principal = format!("jwt:{}", "b".repeat(64));
        let bootstrap = Request {
            method: "POST".into(),
            route: "/bootstrap".into(),
            body: json!({"recipient": principal}).to_string().into_bytes(),
            principal: operator.clone(),
            event_id: "1".repeat(64),
            operator: operator.clone(),
            valid_until: i64::MAX,
            now: 0,
        };
        store.request("jwt", bootstrap, None).unwrap().unwrap();

        let read = || Request {
            method: "GET".into(),
            route: "/tasks/ready".into(),
            body: vec![],
            principal: principal.clone(),
            event_id: String::new(),
            operator: operator.clone(),
            valid_until: i64::MAX,
            now: 0,
        };
        let now = crate::unix_seconds();
        assert_eq!(
            store
                .request("jwt", read(), Some(now))
                .unwrap()
                .unwrap_err()
                .status,
            401
        );
        assert_eq!(
            store
                .request("jwt", read(), Some(now + 60))
                .unwrap()
                .unwrap()
                .status,
            200
        );
    }

    #[test]
    fn migration_adds_priority_to_prerelease_workflow_pins() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        for migration in &MIGRATIONS[..15] {
            connection.execute_batch(migration).unwrap();
        }
        connection
            .execute_batch(include_str!(
                "../../../migrations/0017_workflow_packages.sql"
            ))
            .unwrap();
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title) VALUES ('work', '/task/work/', 'Work');
                 INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
                 VALUES ('digest', 'urn:workflow', '1', 'fixture');
                 INSERT INTO task_workflow_pins (task_id, digest, state)
                 VALUES ('work', 'digest', 'urn:state:pending');",
            )
            .unwrap();
        connection.pragma_update(None, "user_version", 16).unwrap();

        migrate(&mut connection).unwrap();
        let pin = connection
            .query_row(
                "SELECT priority, digest, state, enrollment_issuer FROM nodes
                 JOIN task_workflow_pins ON task_id = nodes.id WHERE nodes.id = 'work'",
                [],
                |row| {
                    Ok((
                        row.get::<_, u8>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, Option<String>>(3)?,
                    ))
                },
            )
            .unwrap();
        assert_eq!(
            pin,
            (100, "digest".into(), "urn:state:pending".into(), None)
        );
    }

    #[test]
    fn migration_preserves_prerelease_workflow_artifact() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        for migration in MIGRATIONS[..15].iter().chain(&MIGRATIONS[16..20]) {
            connection.execute_batch(migration).unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title) VALUES ('work', '/task/work/', 'Work');
                 INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
                 VALUES ('digest', 'urn:workflow', '1', 'fixture');
                 INSERT INTO task_workflow_pins (task_id, digest, state)
                 VALUES ('work', 'digest', 'urn:state:submitting');
                 INSERT INTO workflow_transition_receipts
                 (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
                  request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
                  evidence, evidence_digest, recorded_at)
                 VALUES ('work', 'urn:submit', 'digest', 'urn:state:submitting', 'urn:state:review',
                         'actor', 'event', 'key', 'request', 1, 'acceptor', 'grant', '[]', '{}',
                         'evidence', 2);
                 INSERT INTO workflow_artifacts (task_id, transition, sha256, base, head, bytes, patch)
                 VALUES ('work', 'urn:submit', 'sha', 'base', 'head', 4, 'diff');",
            )
            .unwrap();
        connection.pragma_update(None, "user_version", 19).unwrap();

        migrate(&mut connection).unwrap();
        assert_eq!(
            schema_version(&connection).unwrap() as usize,
            MIGRATIONS.len()
        );
        let review_grants: i64 = connection
            .query_row(
                "SELECT count(*) FROM workflow_review_authority",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(review_grants, 0);
        let upgraded = connection
            .query_row(
                "SELECT n.priority, a.patch FROM nodes n
                 JOIN workflow_artifacts a ON a.task_id = n.id WHERE n.id = 'work'",
                [],
                |row| Ok((row.get::<_, u8>(0)?, row.get::<_, String>(1)?)),
            )
            .unwrap();
        assert_eq!(upgraded, (100, "diff".to_owned()));
    }

    #[test]
    fn migration_adds_append_only_activations_to_schema_21() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        for migration in &MIGRATIONS[..21] {
            connection.execute_batch(migration).unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title) VALUES ('work', '/task/work/', 'Work');
                 INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
                 VALUES ('digest', 'urn:workflow', '1', 'fixture');
                 INSERT INTO task_workflow_pins (task_id, digest, state)
                 VALUES ('work', 'digest', 'urn:state:pending');",
            )
            .unwrap();
        connection.pragma_update(None, "user_version", 21).unwrap();

        migrate(&mut connection).unwrap();
        assert_eq!(
            schema_version(&connection).unwrap() as usize,
            MIGRATIONS.len()
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT digest, state FROM task_workflow_pins WHERE task_id = 'work'",
                    [],
                    |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
                )
                .unwrap(),
            ("digest".into(), "urn:state:pending".into()),
        );
        assert_eq!(
            connection
                .query_row("SELECT count(*) FROM workflow_activations", [], |row| row
                    .get::<_, i64>(
                    0
                ))
                .unwrap(),
            0,
        );
        assert!(
            connection
                .execute_batch(
                    "INSERT INTO workflow_activations VALUES
             ('urn:other', 1, 'digest', 'actor', 'other', 'request', 'event', 1);",
                )
                .is_err()
        );
        connection
            .execute_batch(
                "INSERT INTO workflow_activations VALUES
             ('urn:workflow', 1, 'digest', 'actor', 'activate', 'request', 'event-1', 1),
             ('urn:workflow', 2, NULL, 'actor', 'deactivate', 'request', 'event-2', 2);",
            )
            .unwrap();
        for sql in [
            "UPDATE workflow_activations SET digest = NULL WHERE generation = 1",
            "DELETE FROM workflow_activations WHERE generation = 2",
        ] {
            assert!(connection.execute_batch(sql).is_err(), "{sql}");
        }
    }

    #[test]
    fn migration_adds_immutable_admission_receipts_to_schema_22() {
        const IRI: &str = "https://tixology.dev/workflows/predetermined-tree";
        const VERSION: &str = "1.0.1+project.canary";
        const DIGEST: &str = "4af68221cc3e4da2662abbd3118d70281055568c4d410989fd8cbd196e7d91a1";
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        for migration in &MIGRATIONS[..22] {
            connection.execute_batch(migration).unwrap();
        }
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title) VALUES ('work', '/task/work/', 'Work');
                 INSERT INTO workflow_packages VALUES ('old-digest', 'urn:workflow', '1', 'fixture');
                 INSERT INTO task_workflow_pins (task_id, digest, state)
                 VALUES ('work', 'old-digest', 'urn:state:pending');
                 INSERT INTO workflow_activations VALUES
                 ('urn:workflow', 1, 'old-digest', 'actor', 'start', 'request', 'old-event', 1);",
            )
            .unwrap();
        connection.pragma_update(None, "user_version", 22).unwrap();
        migrate(&mut connection).unwrap();
        assert_eq!(
            schema_version(&connection).unwrap() as usize,
            MIGRATIONS.len()
        );
        let db = Sqlite(&connection);
        assert_eq!(
            db.query(
                "SELECT task_id, state, generation, event_id
                 FROM task_workflow_pins JOIN workflow_activations USING (digest)",
                &[],
            )
            .unwrap(),
            [
                json!({"task_id":"work","state":"urn:state:pending","generation":1,"event_id":"old-event"})
            ],
        );

        let operator = "a".repeat(64);
        let dispatch = |db: &dyn Db, route: &str, body: Value, event: &str, now| {
            tixology_domain::dispatch_project(
                db,
                &Request {
                    method: "POST".into(),
                    route: route.into(),
                    body: body.to_string().into_bytes(),
                    principal: operator.clone(),
                    event_id: event.repeat(64),
                    operator: operator.clone(),
                    valid_until: i64::MAX,
                    now: 0,
                },
                "fixture",
                now,
            )
        };
        dispatch(&db, "/bootstrap", json!({"recipient":operator}), "1", 10).unwrap();
        let source = include_str!("../../workflow/packages/predetermined-tree.ttl")
            .replace("1.0.0", VERSION);
        let body = json!({"digest":DIGEST,"turtle":source});

        // Model an older build that already occupied this canonical workflow identity.
        // Roll back the synthetic row before exercising a successful admission.
        let collision = connection.transaction().unwrap();
        Sqlite(&collision)
            .query(
                "INSERT INTO workflow_packages VALUES ('collision', ?1, ?2, 'fixture')",
                &[json!(IRI), json!(VERSION)],
            )
            .unwrap();
        let failure = dispatch(
            &Sqlite(&collision),
            "/workflow/packages",
            body.clone(),
            "2",
            20,
        )
        .unwrap_err();
        assert_eq!(failure.status, 409);
        collision.rollback().unwrap();

        let db = Sqlite(&connection);
        let receipt = dispatch(&db, "/workflow/packages", body, "3", 30).unwrap();
        assert_eq!(receipt.status, 200);
        assert_eq!(
            receipt.body,
            json!({
                "workflow":IRI, "version":VERSION, "digest":DIGEST, "actor":operator,
                "event_id":"3".repeat(64), "recorded_at":30
            })
        );
        let alternate_bytes = format!("# New signed input with the same graph\n{source}");
        let replay = dispatch(
            &db,
            "/workflow/packages",
            json!({"digest":DIGEST,"turtle":alternate_bytes}),
            "4",
            40,
        )
        .unwrap();
        assert_eq!(replay.status, 200);
        assert_eq!(replay.body, receipt.body);
        assert_eq!(
            db.query(
                "SELECT turtle FROM workflow_packages WHERE digest = ?1",
                &[json!(DIGEST)]
            )
            .unwrap(),
            [json!({"turtle":source})],
        );
        assert_eq!(
            db.query(
                "SELECT count(*) AS count FROM workflow_package_admissions",
                &[]
            )
            .unwrap(),
            [json!({"count":1})]
        );
        for sql in [
            "UPDATE workflow_package_admissions SET actor = 'other'",
            "DELETE FROM workflow_package_admissions",
            "INSERT OR REPLACE INTO workflow_package_admissions SELECT * FROM workflow_package_admissions",
            "UPDATE workflow_packages SET turtle = 'other' WHERE version = '1.0.1+project.canary'",
            "INSERT INTO workflow_packages VALUES ('collision', 'urn:workflow', '1', 'fixture')",
        ] {
            assert!(connection.execute_batch(sql).is_err(), "{sql}");
        }
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn preview_two_builder_and_enrollment_refuse_transport_only_credentials() {
        let mut connection = Connection::open_in_memory().unwrap();
        migrate(&mut connection).unwrap();
        let operator = "a".repeat(64);
        let digest = "3b587b831a90a6dc37fb26c514d0b796033556ae62d113108e992f961ddb5c79";
        let workflow = "https://tixology.dev/workflows/predetermined-tree";
        let namespace = "https://tixology.dev/workflows/reviewed-build#";
        let source =
            include_str!("../../domain/fixtures/role-lease-reviewed-predetermined-tree.ttl");
        connection
            .execute(
                "INSERT INTO workflow_packages VALUES (?1, ?2, '2.0.0-role-lease-preview.2', ?3)",
                rusqlite::params![digest, workflow, source],
            )
            .unwrap();
        connection.execute(
            "INSERT INTO workflow_activations VALUES (?1, 1, ?2, ?3, 'activate', 'request', 'activation', 1)",
            rusqlite::params![workflow, digest, operator],
        ).unwrap();
        connection.execute(
            "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
             VALUES ('read', ?1, ?1, 'task', '/task/', 1, 0, 1)",
            [&operator],
        ).unwrap();
        connection.execute(
            "INSERT INTO nodes (id, path, title, accepted_by) VALUES ('preview', '/task/preview/', 'Fixture', ?1)",
            [&operator],
        ).unwrap();
        connection
            .execute(
                "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer)
             VALUES ('preview', ?1, ?2, ?3)",
                rusqlite::params![digest, format!("{namespace}artifact-ready"), operator],
            )
            .unwrap();

        let submission = json!({
            "workflow_digest":digest,"expected_revision":1,"expected_state":format!("{namespace}artifact-ready"),
            "transition":format!("{namespace}submit-transition"),"role":format!("{namespace}builder"),
            "lease_generation":1,"enrollment_grant_id":"absent","idempotency_key":"submit",
            "artifact":{"base":"b".repeat(40),"head":"a".repeat(40),"sha256":"c".repeat(64),"patch":"fixture"}
        });
        let claim = json!({
            "workflow_digest":digest,"expected_revision":1,"expected_state":format!("{namespace}artifact-ready"),
            "attempt":1,"role":format!("{namespace}builder"),"enrollment_grant_id":"absent",
            "expected_generation":0,"lease_seconds":60,"idempotency_key":"claim"
        });
        let mut enrollment = submission.clone();
        enrollment["transition"] = json!(format!("{namespace}enroll-transition"));
        enrollment["expected_state"] = json!(format!("{namespace}enrollment"));
        enrollment["idempotency_key"] = json!("enroll");
        for field in ["role", "lease_generation", "artifact"] {
            enrollment.as_object_mut().unwrap().remove(field);
        }
        let cases = [
            ("/tasks/preview/workflow/leases", claim, "claim"),
            (
                "/tasks/preview/workflow/attempts/1/events",
                submission,
                "artifact",
            ),
            ("/tasks/preview/workflow/events", enrollment, "enrollment"),
        ];
        for (index, (route, body, stage)) in cases.into_iter().enumerate() {
            let send = |mechanism, sequence| {
                let request = Request {
                    method: "POST".into(),
                    route: route.into(),
                    body: body.to_string().into_bytes(),
                    principal: operator.clone(),
                    event_id: format!("{:064x}", index * 2 + sequence + 1),
                    operator: operator.clone(),
                    valid_until: i64::MAX,
                    now: 0,
                };
                tixology_domain::dispatch_authenticated_project(
                    &Sqlite(&connection),
                    &request,
                    "fixture",
                    10,
                    None,
                    None,
                    mechanism,
                    None,
                )
                .unwrap_err()
            };
            let unsigned = send("x509_svid", 0);
            assert_eq!(unsigned.status, 403, "{stage}");
            assert_eq!(
                unsigned.body["error"], "preview workflow requires a signed request body",
                "{stage}"
            );
            assert_ne!(send("nostr", 1).body, unsigned.body, "{stage}");
        }
    }

    #[test]
    fn startup_maintenance_preserves_dormant_build_files_before_hold_migration() {
        let project = tempfile::tempdir().unwrap();
        let archive = tempfile::Builder::new()
            .permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .tempdir()
            .unwrap();
        let archive = crate::ci_archive::Archive::open(archive.path(), project.path()).unwrap();
        let path = project
            .path()
            .canonicalize()
            .unwrap()
            .join("dormant.sqlite3");
        let connection = Connection::open(&path).unwrap();
        connection.execute_batch(concat!(
            "PRAGMA foreign_keys=OFF; PRAGMA user_version=155;",
            include_str!("../../../migrations/0150_workspace_uploads.sql"),
            include_str!("../../../migrations/0153_build_evidence.sql"),
            "INSERT INTO workspace_uploads VALUES
             ('legacy','generation','owner','origin',1,10,'published',NULL,1,'digest','media','fixture','retain',1,0);
             INSERT INTO build_evidence VALUES
             ('legacy','run','owner','upload','iri','digest',1,'fixture','proof',1,10);",
        )).unwrap();
        assert_eq!(
            maintain_workspace_uploads(&path, &archive, 20).unwrap(),
            None
        );
        let state: String = connection
            .query_row(
                "SELECT state FROM workspace_uploads WHERE id='legacy'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "published");
        assert_eq!(schema_version(&connection).unwrap(), 155);
    }

    #[test]
    fn schema_25_upgrade_preserves_legacy_artifact_and_guards_attempt_state() {
        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        for migration in &MIGRATIONS[..25] {
            connection.execute_batch(migration).unwrap();
        }
        connection.pragma_update(None, "user_version", 25).unwrap();
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title, accepted_by) VALUES
                    ('legacy', '/task/legacy/', 'Legacy', 'acceptor'),
                    ('preview', '/task/preview/', 'Preview', 'acceptor');
                 INSERT INTO workflow_packages (digest, workflow_id, version, turtle) VALUES
                    ('legacy-digest', 'https://tixology.dev/workflows/predetermined-tree', '1.0.0', ''),
                    ('preview-digest', 'https://tixology.dev/workflows/predetermined-tree', '2.0.0-role-lease-preview.1', '');
                 INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer) VALUES
                    ('legacy', 'legacy-digest', 'https://tixology.dev/workflows/reviewed-build#ontology-ready', 'issuer'),
                    ('preview', 'preview-digest', 'https://tixology.dev/workflows/reviewed-build#artifact-ready', 'issuer');
                 INSERT INTO workflow_transition_receipts
                    (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
                     request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
                     evidence, evidence_digest, recorded_at)
                 SELECT task_id, 'https://tixology.dev/workflows/reviewed-build#' ||
                        CASE task_id WHEN 'legacy' THEN 'submit-transition' ELSE 'enroll-transition' END,
                        digest, 'https://tixology.dev/workflows/reviewed-build#' ||
                        CASE task_id WHEN 'legacy' THEN 'artifact-ready' ELSE 'enrollment' END,
                        state, 'builder', task_id || '-event', 'operation', 'request', 1, 'acceptor',
                        'grant', '[]', '{}', 'evidence', 1
                 FROM task_workflow_pins;
                 INSERT INTO workflow_artifacts
                 VALUES ('legacy', 'https://tixology.dev/workflows/reviewed-build#submit-transition',
                         'artifact-sha', 'base', 'head', 5, 'patch');",
            )
            .unwrap();
        let legacy_rows = |connection: &Connection| {
            let db = Sqlite(connection);
            [
                "SELECT * FROM task_workflow_pins WHERE task_id = 'legacy'",
                "SELECT * FROM workflow_transition_receipts WHERE task_id = 'legacy'",
                "SELECT * FROM workflow_artifacts WHERE task_id = 'legacy'",
            ]
            .map(|sql| {
                let rows = db.query(sql, &[]).unwrap();
                assert_eq!(rows.len(), 1, "{sql}");
                rows
            })
        };
        let before = legacy_rows(&connection);

        migrate(&mut connection).unwrap();

        assert_eq!(
            schema_version(&connection).unwrap() as usize,
            MIGRATIONS.len()
        );
        assert_eq!(legacy_rows(&connection), before);
        connection
            .execute(
                "INSERT INTO workflow_attempts VALUES ('preview', 1, 'preview-digest', 1, 'preview-event', 2)",
                [],
            )
            .unwrap();
        let error = connection
            .execute(
                "UPDATE task_workflow_pins
                 SET state = 'https://tixology.dev/workflows/reviewed-build#ontology-ready'
                 WHERE task_id = 'preview'",
                [],
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("workflow attempt pin requires an exact transition receipt"),
            "{error}"
        );
        assert_eq!(
            connection
                .query_row(
                    "SELECT state FROM task_workflow_pins WHERE task_id = 'preview'",
                    [],
                    |row| row.get::<_, String>(0),
                )
                .unwrap(),
            "https://tixology.dev/workflows/reviewed-build#artifact-ready"
        );
    }

    #[test]
    fn schema_23_pin_migration_is_atomic_and_preserves_existing_rows() {
        const TREE: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
        const TARGET: &str = "4af68221cc3e4da2662abbd3118d70281055568c4d410989fd8cbd196e7d91a1";
        const WORKFLOW: &str = "https://tixology.dev/workflows/predetermined-tree";
        const ROUTE: &str = "/tasks/work/workflow/migrate";
        let operator = "a".repeat(64);
        let dispatch = |db: &dyn Db, method: &str, route: &str, body: Value, event: u8| {
            tixology_domain::dispatch_project(
                db,
                &Request {
                    method: method.into(),
                    route: route.into(),
                    body: body.to_string().into_bytes(),
                    principal: operator.clone(),
                    event_id: format!("{event:064x}"),
                    operator: operator.clone(),
                    valid_until: i64::MAX,
                    now: 0,
                },
                "fixture",
                i64::from(event),
            )
        };
        let source = include_str!("../../workflow/packages/predetermined-tree.ttl");
        let issuer = "b".repeat(64);
        let initial = "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
        let turtle = source.replace("1.0.0", "1.0.1+project.canary");
        let activation = json!({
            "workflow": WORKFLOW, "digest": TARGET,
            "expected_generation": 0, "idempotency_key": "select"
        });
        let schema_23 = || {
            let connection = Connection::open_in_memory().unwrap();
            connection
                .pragma_update(None, "foreign_keys", true)
                .unwrap();
            // SQLite REPLACE can skip delete triggers when recursive triggers are off.
            connection
                .pragma_update(None, "recursive_triggers", false)
                .unwrap();
            for migration in &MIGRATIONS[..23] {
                connection.execute_batch(migration).unwrap();
            }
            connection.pragma_update(None, "user_version", 23).unwrap();

            let db = Sqlite(&connection);
            dispatch(&db, "POST", "/bootstrap", json!({"recipient":operator}), 1).unwrap();
            // Recreate the old phase row before migration. Current preview hosts query
            // the integration-target tables when creating phases.
            connection
                .execute(
                    "INSERT INTO workflow_phases (id, path) VALUES ('phase', '/task/phase/')",
                    [],
                )
                .unwrap();
            // Model pins written by the v23 preview without enabling new pins on the upgrading host.
            connection
                .execute(
                    "INSERT INTO workflow_packages (digest, workflow_id, version, turtle)
                     VALUES (?1, ?2, '1.0.0', ?3)",
                    rusqlite::params![TREE, WORKFLOW, source],
                )
                .unwrap();
            // Current node creation and acceptance use tables added after schema 23.
            for (id, accepted_at) in [("work", 4), ("other", 6)] {
                connection
                    .execute(
                        "INSERT INTO nodes (id, path, title, accepted_at, accepted_by)
                         VALUES (?1, ?2, ?1, ?3, ?4)",
                        rusqlite::params![id, format!("/task/phase/{id}/"), accepted_at, operator],
                    )
                    .unwrap();
                connection
                    .execute(
                        "INSERT INTO task_workflow_pins (task_id, digest, state, enrollment_issuer)
                         VALUES (?1, ?2, ?3, ?4)",
                        rusqlite::params![id, TREE, initial, issuer],
                    )
                    .unwrap();
            }
            let accepted_pins = db
                .query(
                    "SELECT package.workflow_id AS id, package.version, pin.digest, pin.state,
                            pin.enrollment_issuer
                     FROM task_workflow_pins pin JOIN workflow_packages package USING (digest)
                     ORDER BY pin.task_id DESC",
                    &[],
                )
                .unwrap();
            let admission = dispatch(
                &db,
                "POST",
                "/workflow/packages",
                json!({"digest":TARGET,"turtle":turtle}),
                7,
            )
            .unwrap()
            .body;
            // Seed the v23 receipt directly. Today's activation handler reads
            // workflow_managed_project, which did not exist until schema 86.
            connection
                .execute(
                    "INSERT INTO workflow_activations
                     (workflow_id, generation, digest, actor, idempotency_key,
                      request_digest, event_id, recorded_at)
                     VALUES (?1, 1, ?2, ?3, 'select', ?4, ?5, 8)",
                    rusqlite::params![
                        WORKFLOW,
                        TARGET,
                        operator,
                        hex::encode(Sha256::digest(activation.to_string())),
                        format!("{:064x}", 8),
                    ],
                )
                .unwrap();

            (connection, accepted_pins, admission)
        };
        let (mut connection, accepted_pins, admission) = schema_23();
        migrate(&mut connection).unwrap();
        let db = Sqlite(&connection);
        let replay = dispatch(&db, "POST", "/workflow/activations", activation.clone(), 14)
            .unwrap()
            .body;
        assert_eq!(replay["event_id"], format!("{:064x}", 8));
        assert_eq!(replay["digest"], TARGET);
        assert_eq!(replay["generation"], 1);
        let before = dispatch(&db, "GET", "/tasks/work/workflow", Value::Null, 0)
            .unwrap()
            .body;
        assert_eq!(accepted_pins.len(), 2);
        assert_eq!(before["workflow"], accepted_pins[0]);
        for ((id, event), pin) in [("work", 103), ("other", 105)]
            .into_iter()
            .zip(accepted_pins)
        {
            let replay = dispatch(
                &db,
                "POST",
                &format!("/tasks/{id}/accept"),
                json!({"workflow_digest":TREE,"enrollment_issuer":issuer}),
                event,
            )
            .unwrap();
            assert_eq!(replay.body["workflow"], pin, "{id}");
        }
        assert!(before.get("pin_migrations").is_none());
        assert!(before.get("pin_migration_generation").is_none());
        assert!(
            db.query("SELECT * FROM workflow_pin_migrations", &[])
                .unwrap()
                .is_empty()
        );
        for sql in [
            "UPDATE task_workflow_pins SET migration_generation = 1 WHERE task_id = 'work'",
            "UPDATE task_workflow_pins SET digest = (SELECT digest FROM workflow_activations) WHERE task_id = 'work'",
            "INSERT OR REPLACE INTO task_workflow_pins SELECT * FROM task_workflow_pins WHERE task_id = 'work'",
        ] {
            assert!(connection.execute_batch(sql).is_err(), "{sql}");
        }

        let body = json!({
            "expected_workflow_digest":TREE,"expected_work_revision":before["work_revision"],
            "expected_state":before["workflow"]["state"],"expected_migration_generation":0,
            "expected_activation_generation":1,"target_workflow_digest":TARGET,
            "target_state":before["workflow"]["state"],"idempotency_key":"migrate"
        });
        // Managed queue operations cannot produce the historical lease and
        // acquisition combinations. Isolate each persisted blocker.
        for (blocker, sql) in [
            (
                "active lease",
                "INSERT INTO task_leases (task_id, owner, token, expires_at)
                              VALUES ('work', 'fixture', 'token', 9223372036854775807)",
            ),
            (
                "prior acquisition",
                "INSERT INTO task_claim_acquisitions
                                   (generation, task_id, owner, acquired_at, forced)
                                   VALUES ('historic', 'work', 'fixture', 1, 0)",
            ),
            (
                "enrollment grant",
                "INSERT INTO workflow_enrollment_grants
                                  SELECT 'root-task', task_id, digest, 1, '[]'
                                  FROM task_workflow_pins WHERE task_id = 'work'",
            ),
            (
                "pending revision",
                "INSERT OR IGNORE INTO task_work_revisions
                                  (task_id, revision, author, recorded_at, content)
                                  VALUES ('work', 1, 'fixture', 1, '{}');
                                  INSERT INTO task_work_revisions
                                  (task_id, revision, author, recorded_at, content)
                                  VALUES ('work', 2, 'fixture', 2, '{}');
                                  INSERT INTO task_work_state VALUES ('work', 1, 2)
                                  ON CONFLICT(task_id) DO UPDATE SET pending_revision = 2",
            ),
            (
                "closed task",
                "UPDATE nodes SET task_open = 0 WHERE id = 'work'",
            ),
        ] {
            let transaction = connection.transaction().unwrap();
            transaction.execute_batch(sql).unwrap();
            let db = Sqlite(&transaction);
            let refusal = dispatch(&db, "POST", ROUTE, body.clone(), 9)
                .err()
                .unwrap_or_else(|| panic!("migration succeeded with {blocker}"));
            assert_eq!(refusal.status, 409, "{blocker}");
            assert_eq!(
                db.query("SELECT digest, state, migration_generation FROM task_workflow_pins WHERE task_id = 'work'", &[]).unwrap(),
                [json!({"digest":TREE,"state":before["workflow"]["state"],"migration_generation":0})],
                "{blocker}"
            );
            assert!(
                db.query("SELECT * FROM workflow_pin_migrations", &[])
                    .unwrap()
                    .is_empty(),
                "{blocker}"
            );
            transaction.rollback().unwrap();
        }
        let transaction = connection.transaction().unwrap();
        let rolled_back = dispatch(&Sqlite(&transaction), "POST", ROUTE, body.clone(), 9)
            .unwrap()
            .body;
        assert_eq!(rolled_back["generation"], 1);
        transaction.rollback().unwrap();
        let db = Sqlite(&connection);
        assert_eq!(
            dispatch(&db, "GET", "/tasks/work/workflow", Value::Null, 0)
                .unwrap()
                .body,
            before
        );
        assert!(
            db.query("SELECT * FROM workflow_pin_migrations", &[])
                .unwrap()
                .is_empty()
        );

        let receipt = dispatch(&db, "POST", ROUTE, body.clone(), 10).unwrap().body;
        assert_ne!(receipt["event_id"], rolled_back["event_id"]);
        assert_eq!(
            dispatch(&db, "POST", ROUTE, body.clone(), 11).unwrap().body,
            receipt
        );
        let other = dispatch(
            &db,
            "POST",
            "/tasks/other/workflow/migrate",
            body.clone(),
            12,
        );
        assert_eq!(other.err().unwrap().status, 409);
        assert_eq!(
            dispatch(
                &db,
                "POST",
                "/workflow/packages",
                json!({"digest":TARGET,"turtle":turtle}),
                13
            )
            .unwrap()
            .body,
            admission
        );

        for sql in [
            "UPDATE workflow_pin_migrations SET actor = 'other'",
            "DELETE FROM workflow_pin_migrations",
            // Collide with the actor/key using an otherwise valid migration of another pin.
            "INSERT OR REPLACE INTO workflow_pin_migrations
             (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
              activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at)
             SELECT 'other', generation, workflow_id, old_digest, new_digest, state, work_revision,
                    activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at
             FROM workflow_pin_migrations",
            // Collide with the task/generation using a distinct actor and key.
            "INSERT OR REPLACE INTO workflow_pin_migrations
             (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
              activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at)
             SELECT task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
                    activation_generation, 'other', event_id, 'other', request_digest, recorded_at
             FROM workflow_pin_migrations",
        ] {
            assert!(connection.execute_batch(sql).is_err(), "{sql}");
        }

        // Insert the same historical receipt through the actual v24 schema
        // before upgrading it. The v24 projection trigger moves the old pin.
        let historical = db
            .query(
                "SELECT work_revision, activation_generation, actor, event_id,
                    idempotency_key, request_digest, recorded_at
             FROM workflow_pin_migrations WHERE task_id = 'work'",
                &[],
            )
            .unwrap()
            .pop()
            .unwrap();
        let (mut connection, _, _) = schema_23();
        connection.execute_batch(MIGRATIONS[23]).unwrap();
        connection.pragma_update(None, "user_version", 24).unwrap();
        Sqlite(&connection)
            .query(
                "INSERT INTO workflow_pin_migrations
             (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
              activation_generation, actor, event_id, idempotency_key, request_digest, recorded_at)
             VALUES ('work', 1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
                &[
                    json!(WORKFLOW),
                    json!(TREE),
                    json!(TARGET),
                    before["workflow"]["state"].clone(),
                    historical["work_revision"].clone(),
                    historical["activation_generation"].clone(),
                    historical["actor"].clone(),
                    historical["event_id"].clone(),
                    historical["idempotency_key"].clone(),
                    historical["request_digest"].clone(),
                    historical["recorded_at"].clone(),
                ],
            )
            .unwrap();
        migrate(&mut connection).unwrap();
        let db = Sqlite(&connection);
        assert_eq!(
            schema_version(&connection).unwrap() as usize,
            MIGRATIONS.len()
        );
        assert_eq!(
            db.query(
                "SELECT task_id, source_transition FROM workflow_pin_migrations",
                &[]
            )
            .unwrap(),
            [json!({"task_id":"work","source_transition":null})]
        );
        assert_eq!(
            db.query(
                "SELECT task_id, migration_generation FROM task_workflow_pins ORDER BY task_id",
                &[]
            )
            .unwrap(),
            [
                json!({"task_id":"other","migration_generation":0}),
                json!({"task_id":"work","migration_generation":1})
            ]
        );
        for field in [
            "source_transition",
            "source_event_id",
            "source_workflow_digest",
        ] {
            assert!(receipt.get(field).is_none(), "{receipt}");
        }
        assert_eq!(
            dispatch(&db, "POST", ROUTE, body, 14).unwrap().body,
            receipt
        );
        let after = dispatch(&db, "GET", "/tasks/work/workflow", Value::Null, 0)
            .unwrap()
            .body;
        assert_eq!(after["workflow"]["digest"], TARGET);
        assert_eq!(
            after["workflow"]["enrollment_issuer"],
            before["workflow"]["enrollment_issuer"]
        );
        assert_eq!(after["pin_migration_generation"], 1);
        assert_eq!(after["pin_migrations"], json!([receipt]));
        assert_eq!(
            db.query("SELECT COUNT(*) AS count FROM workflow_packages", &[])
                .unwrap(),
            [json!({"count":2})]
        );
        let enrollment = "https://tixology.dev/workflows/reviewed-build#enrollment";
        let initial = before["workflow"]["state"].as_str().unwrap();
        for (label, intake) in [
            ("missing intake", None),
            (
                "mismatched registered transition",
                Some(("accept-suggestion-transition", initial, 1)),
            ),
            (
                "mismatched root state",
                Some(("accept-phase-transition", enrollment, 1)),
            ),
            (
                "stale intake revision",
                Some(("accept-phase-transition", initial, 2)),
            ),
        ] {
            let tx = connection.transaction().unwrap();
            tx.execute(
                "UPDATE task_workflow_pins SET state = ?1 WHERE task_id = 'other'",
                [enrollment],
            )
            .unwrap();
            if let Some((transition, from, revision)) = intake {
                tx.execute(
                    "INSERT INTO workflow_transition_receipts
                    (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
                     request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
                     evidence, evidence_digest, recorded_at)
                    VALUES ('other', ?1, ?2, ?3, ?4, 'reviewer', 'event', 'intake', 'request', ?5,
                            'acceptor', 'grant', '[]', '{}', 'evidence', 1)",
                    rusqlite::params![format!("https://tixology.dev/workflows/reviewed-build#{transition}"),
                                     TREE, from, enrollment, revision],
                ).unwrap();
            }
            let db = Sqlite(&tx);
            let snapshot = |db: &Sqlite<'_>| {
                dispatch(db, "GET", "/tasks/other/workflow", Value::Null, 0)
                    .unwrap()
                    .body
            };
            let before = snapshot(&db);
            let request = json!({
                "expected_workflow_digest":TREE,"expected_work_revision":before["work_revision"],
                "expected_state":enrollment,"expected_migration_generation":0,
                "expected_activation_generation":1,"target_workflow_digest":TARGET,
                "target_state":enrollment,"idempotency_key":"invalid-source"
            });
            let refusal = dispatch(&db, "POST", "/tasks/other/workflow/migrate", request, 15)
                .err()
                .unwrap_or_else(|| panic!("migration accepted {label}"));
            assert_eq!(refusal.status, 409, "{label}");
            assert_eq!(snapshot(&db), before, "{label}");
            tx.rollback().unwrap();
        }
        check_reviewed_migration_storage(&mut connection, TREE, TARGET, WORKFLOW);
    }

    fn check_reviewed_migration_storage(
        connection: &mut Connection,
        source: &str,
        target: &str,
        workflow: &str,
    ) {
        const INITIAL: &str =
            "https://tixology.dev/workflows/reviewed-build#phase-dependency-review";
        const ENROLLMENT: &str = "https://tixology.dev/workflows/reviewed-build#enrollment";
        const PHASE_INTAKE: &str =
            "https://tixology.dev/workflows/reviewed-build#accept-phase-transition";
        const INSERT_RECEIPT: &str = "INSERT INTO workflow_transition_receipts
            (task_id, transition, digest, from_state, to_state, actor, event_id, idempotency_key,
             request_digest, work_revision, acceptance_actor, authority_grant, authority_lineage,
             evidence, evidence_digest, recorded_at)
            VALUES (?1, ?2, ?3, ?4, ?5, 'reviewer', 'event', 'intake', 'request', 1,
                    'acceptor', 'grant', '[]', '{}', 'evidence', 1)";
        const MIGRATION: &str = "INTO workflow_pin_migrations
            (task_id, generation, workflow_id, old_digest, new_digest, state, work_revision,
             activation_generation, actor, event_id, idempotency_key, request_digest,
             recorded_at, source_transition)
            VALUES ('other', 1, ?1, ?2, ?3, ?4, 1, 1, 'admin', 'migration-event',
                    'reviewed-migration', 'request', 2, ?5)";
        let tx = connection.transaction().unwrap();
        tx.execute("UPDATE task_workflow_pins SET state = ?1", [ENROLLMENT])
            .unwrap();
        tx.execute(
            INSERT_RECEIPT,
            ["work", PHASE_INTAKE, target, INITIAL, ENROLLMENT],
        )
        .unwrap();
        let rejected = |result: rusqlite::Result<usize>, case: &str| {
            let err = result.unwrap_err();
            assert_eq!(
                err.sqlite_error_code(),
                Some(rusqlite::ErrorCode::ConstraintViolation),
                "{case}: {err}"
            );
        };
        let insert = format!("INSERT {MIGRATION}");
        let params = |link| {
            rusqlite::params_from_iter([
                Some(workflow),
                Some(source),
                Some(target),
                Some(ENROLLMENT),
                link,
            ])
        };
        rejected(
            tx.execute(&insert, params(Some(PHASE_INTAKE))),
            "cross-task source",
        );
        rejected(
            tx.execute(
                INSERT_RECEIPT,
                ["other", PHASE_INTAKE, target, INITIAL, ENROLLMENT],
            ),
            "receipt with stale digest",
        );
        rejected(
            tx.execute(
                INSERT_RECEIPT,
                ["other", PHASE_INTAKE, source, INITIAL, INITIAL],
            ),
            "receipt with stale destination",
        );
        tx.execute(
            INSERT_RECEIPT,
            ["other", PHASE_INTAKE, source, INITIAL, ENROLLMENT],
        )
        .unwrap();
        rejected(tx.execute(&insert, params(None)), "missing source link");
        rejected(
            tx.execute(&insert, params(Some("urn:missing"))),
            "missing source receipt",
        );
        let db = Sqlite(&tx);
        assert_eq!(db.query("SELECT digest, migration_generation FROM task_workflow_pins WHERE task_id = 'other'", &[]).unwrap(),
                   [json!({"digest":source,"migration_generation":0})]);
        assert!(
            db.query(
                "SELECT * FROM workflow_pin_migrations WHERE task_id = 'other'",
                &[]
            )
            .unwrap()
            .is_empty()
        );
        let source_receipt = || {
            db.query(
                "SELECT * FROM workflow_transition_receipts WHERE task_id = 'other'",
                &[],
            )
            .unwrap()
        };
        let original = source_receipt();
        tx.execute(&insert, params(Some(PHASE_INTAKE))).unwrap();
        let replace_receipt = INSERT_RECEIPT.replace("INSERT INTO", "INSERT OR REPLACE INTO");
        for (statement, transition, label) in [
            (
                replace_receipt.replace("'intake'", "'different-key'"),
                PHASE_INTAKE,
                "replace archived receipt by transition",
            ),
            (
                replace_receipt,
                "urn:different-transition",
                "replace archived receipt by operation key",
            ),
        ] {
            rejected(
                tx.execute(
                    &statement,
                    ["other", transition, target, INITIAL, ENROLLMENT],
                ),
                label,
            );
            assert_eq!(source_receipt(), original, "{label}");
        }

        assert_eq!(db.query("SELECT digest, migration_generation FROM task_workflow_pins WHERE task_id = 'other'", &[]).unwrap(),
                   [json!({"digest":target,"migration_generation":1})]);
        rejected(
            tx.execute(
                &format!("INSERT OR REPLACE {MIGRATION}"),
                params(Some(PHASE_INTAKE)),
            ),
            "replace an existing migration",
        );
        rejected(tx.execute("UPDATE workflow_pin_migrations SET source_transition = NULL WHERE task_id = 'other'", []),
                 "update a source link");
        tx.rollback().unwrap();
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn authenticated_get_notifies_timer_after_builder_wake_upgrade() {
        check_builder_wake_upgrade(false);
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn watch_subscribe_notifies_timer_after_builder_wake_upgrade() {
        check_builder_wake_upgrade(true);
    }

    #[cfg(feature = "workflow-role-preview")]
    fn check_builder_wake_upgrade(subscribe: bool) {
        let directory = tempfile::tempdir().unwrap();
        let (lease_changes, changes) = mpsc::channel();
        let store = Store {
            directory: directory.path().canonicalize().unwrap(),
            lease_changes,
            watches: WatchHub::default(),
            cold_root: None,
            ci_archive: None,
        };
        let principal = "a".repeat(64);
        let project = "old-project";
        let path = store.path(project);
        let connection = schema_38_for_timer(&path, &principal);

        if subscribe {
            let filter = WatchFilter::parse("/watch?branch=/task/").unwrap();
            store
                .subscribe_watch(project, &principal, &filter, i64::MAX, None, None)
                .unwrap()
                .unwrap();
        } else {
            let request = Request {
                method: "GET".into(),
                route: "/tasks/ready".into(),
                principal: principal.clone(),
                operator: principal,
                body: Vec::new(),
                event_id: String::new(),
                now: 0,
                valid_until: i64::MAX,
            };
            assert_eq!(
                store
                    .request(project, request, None)
                    .unwrap()
                    .unwrap()
                    .status,
                200
            );
        }
        assert_eq!(changes.try_recv(), Ok(path));
        assert_eq!(
            schema_version(&connection).unwrap() as usize,
            MIGRATIONS.len()
        );
        assert_eq!(changes.try_recv(), Err(mpsc::TryRecvError::Empty));
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    #[ignore = "requires the compile-time lifecycle qualification binding"]
    fn staged_lifecycle_digest_pins_and_accepts_phase_once() {
        let harness_revision = option_env!("TIXOLOGY_LIFECYCLE_HARNESS_REVISION").unwrap();
        let harness_sha256 = option_env!("TIXOLOGY_LIFECYCLE_HARNESS_SHA256").unwrap();
        let engine_revision = option_env!("TIXOLOGY_LIFECYCLE_ENGINE_REVISION").unwrap();
        let directory = tempfile::tempdir().unwrap();
        let store = Store::new(directory.path().to_owned()).unwrap();
        let operator = "a".repeat(64);
        let reviewer = "b".repeat(64);
        let mut id = 0;
        let mut call = |method: &str, route: &str, principal: &str, body: Value| {
            id += 1;
            store
                .request(
                    "lifecycle-test",
                    Request {
                        method: method.into(),
                        route: route.into(),
                        principal: principal.into(),
                        operator: operator.clone(),
                        body: body.to_string().into_bytes(),
                        event_id: format!("{id:064x}"),
                        now: 100,
                        valid_until: i64::MAX,
                    },
                    None,
                )
                .unwrap()
        };
        const DIGEST: &str = "cc161ab704e1432894db3de8bdbc7f106c81709540fcbc82523681487313ce13";
        const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";
        for (route, body) in [
            ("/bootstrap", json!({"recipient":operator})),
            ("/phases", json!({"id":"release","path":"/task/release/"})),
            (
                "/nodes",
                json!({"id":"lifecycle","path":"/task/release/lifecycle/","title":"Lifecycle"}),
            ),
            (
                "/grants",
                json!({"id":"reviewer","parent_id":"root-task","recipient":reviewer,
                "branch":"/task/","actions":["read","approve"],"delegable":false}),
            ),
            ("/phases/authority", json!({"grant":"reviewer"})),
        ] {
            assert_eq!(call("POST", route, &operator, body).unwrap().status, 201);
        }
        call(
            "POST",
            "/phases/release/accept",
            &operator,
            json!({"tasks":[]}),
        )
        .unwrap();
        call("POST", "/workflow/packages", &operator, json!({
            "digest": DIGEST,
            "turtle": include_str!("../../workflow/packages/predetermined-tree-lifecycle-preview.ttl"),
            "staged_qualification": {
                "harness_revision": harness_revision, "harness_sha256": harness_sha256,
                "engine_revision": engine_revision, "engine_version": "0.1.0",
            }
        })).unwrap();
        call(
            "POST",
            "/tasks/lifecycle/accept",
            &operator,
            json!({"workflow_digest":DIGEST}),
        )
        .unwrap_or_else(|error| {
            panic!(
                "cannot pin staged lifecycle: {} {}",
                error.status, error.body
            )
        });
        let workflow = call("GET", "/tasks/lifecycle/workflow", &reviewer, Value::Null)
            .unwrap()
            .body;
        let mut body = json!({
            "workflow_digest":DIGEST, "transition":format!("{BUILD}accept-phase-transition"),
            "expected_state":format!("{BUILD}design-scoped"), "expected_revision":workflow["work_revision"],
            "expected_sequence":2, "idempotency_key":"phase-review",
        });
        let route = "/tasks/lifecycle/workflow/events";
        let denied = call("POST", route, &reviewer, body.clone()).err().unwrap();
        assert_eq!(denied.status, 409);
        body["expected_sequence"] = json!(1);
        let db = Connection::open(store.path("lifecycle-test")).unwrap();
        db.execute_batch(
            "CREATE TRIGGER reject_fixture_notification BEFORE INSERT ON workflow_handoff_notifications
             BEGIN SELECT RAISE(ABORT, 'fixture notification write failed'); END;",
        ).unwrap();
        assert_eq!(
            call("POST", route, &reviewer, body.clone())
                .err()
                .unwrap()
                .status,
            500
        );
        let after_failure = call("GET", "/tasks/lifecycle/workflow", &reviewer, Value::Null)
            .unwrap()
            .body;
        assert_eq!(after_failure, workflow);
        db.execute_batch("DROP TRIGGER reject_fixture_notification")
            .unwrap();
        let receipt = call("POST", route, &reviewer, body.clone()).unwrap().body;
        assert_eq!(receipt["sequence"], 1);
        assert_eq!(receipt["to_state"], format!("{BUILD}enrollment"));
        assert_eq!(call("POST", route, &reviewer, body).unwrap().body, receipt);
        for table in [
            "workflow_transition_receipts",
            "workflow_handoff_notifications",
        ] {
            let count: i64 = db
                .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(count, 1, "{table}");
        }
    }

    #[test]
    fn rdf_part_indexes_a_set_before_commit() {
        use tixology::rdf::packing::pack_v1;

        let mut connection = Connection::open_in_memory().unwrap();
        connection
            .pragma_update(None, "foreign_keys", true)
            .unwrap();
        migrate(&mut connection).unwrap();
        let db = Sqlite(&connection);
        let operator = "a".repeat(64);
        let mut sequence = 0u64;
        let mut post = |route: &str, body: &[u8]| {
            sequence += 1;
            tixology_domain::dispatch_project(
                &db,
                &Request {
                    method: "POST".into(),
                    route: route.into(),
                    body: body.to_vec(),
                    principal: operator.clone(),
                    event_id: format!("{sequence:064x}"),
                    operator: operator.clone(),
                    valid_until: i64::MAX,
                    now: 1,
                },
                "fixture",
                1_000_000,
            )
            .unwrap()
            .body
        };
        post(
            "/bootstrap",
            json!({"recipient":operator}).to_string().as_bytes(),
        );
        let statement = "_:b0 <urn:predicate> <urn:object> .\n";
        let graph = statement.repeat(2);
        let mut parts = Vec::new();
        let manifest = pack_v1(&graph, None, |part| {
            parts.push(part.to_vec());
            Ok(())
        })
        .unwrap();
        let manifest = hex::encode(manifest.encode());
        let mut ids = Vec::new();
        for source in ["one", "two"] {
            let stage = post(
                "/imports/rdf-stage",
                json!({
                    "destination":"/spec/", "source":source, "expected_version":0,
                    "manifest":manifest,
                })
                .to_string()
                .as_bytes(),
            );
            let id = stage["id"].as_str().unwrap();
            ids.push(id.to_owned());
            let route = format!("/imports/rdf-stage/{id}/parts/0");
            post(&route, &parts[0]);
            post(&route, &parts[0]);
        }
        let indexed = db.query(
            "SELECT count(DISTINCT revision) AS revisions, count(*) AS assertions
             FROM rdf_assertions WHERE object='<urn:object>' AND predicate='urn:predicate'",
            &[],
        );
        assert_eq!(
            indexed,
            Ok(vec![json!({"revisions":2,"assertions":2})]),
            "the two stages must own separate assertion sets with no duplicate rows"
        );
        assert_eq!(
            db.query("SELECT count(*) AS parts FROM rdf_part_content", &[])
                .unwrap(),
            [json!({"parts":1})]
        );
        let advance = format!("/imports/rdf-stage/{}/advance", ids[0]);
        assert_eq!(post(&advance, b"{}")["validated"], false);
        assert_eq!(post(&advance, b"{}")["validated"], false);
        assert_eq!(post(&advance, b"{}")["validated"], true);
        let receipt = post(&format!("/imports/rdf-stage/{}/commit", ids[0]), b"{}");
        assert_eq!(receipt["version"], 1);
        post(&format!("/imports/rdf-stage/{}/abort", ids[1]), b"{}");
        assert_eq!(
            db.query(
                "SELECT source, version FROM rdf_assertions
                 JOIN rdf_index_revisions ON id=revision WHERE version IS NOT NULL",
                &[],
            )
            .unwrap(),
            [json!({"source":"one","version":1})],
        );
        assert_eq!(
            db.query("SELECT count(*) AS copies FROM rdf_publication_parts", &[])
                .unwrap(),
            [json!({"copies":0})],
        );
        let selected = post(
            "/imports/rdf-stage/read",
            br#"{"destination":"/spec/","source":"one","version":1,"part":0}"#,
        );
        assert_eq!(selected["turtle"], graph);
        assert_eq!(
            db.query(
                "SELECT count(*) AS pending FROM rdf_index_revisions WHERE retired=1",
                &[]
            ),
            Ok(vec![json!({"pending":1})]),
        );
        let history = db.query(
            "SELECT sequence,destination,source,version FROM rdf_source_head_history ORDER BY sequence",
            &[],
        );
        assert_eq!(
            history,
            Ok(vec![json!({
                "sequence":1,"destination":"/spec/","source":"one","version":1,
            })])
        );
        assert_eq!(
            db.query("SELECT value FROM rdf_publication_sequence", &[])
                .unwrap(),
            [json!({"value":1})],
        );
        connection
            .execute_batch(
                "INSERT INTO rdf_source_head_history VALUES(0,'/spec/','one',0);
             UPDATE rdf_publication_sequence SET value=5000;",
            )
            .unwrap();
        post(
            "/imports/rdf-stage",
            json!({
                "destination":"/spec/","source":"sweep","expected_version":0,
                "manifest":"54495852444631310000000000000000",
            })
            .to_string()
            .as_bytes(),
        );
        assert_eq!(
            db.query("SELECT sequence FROM rdf_source_head_history", &[])
                .unwrap(),
            [json!({"sequence":1})],
        );
    }

    #[test]
    fn rdf_backfill_resumes_after_reopening_schema_44_project() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("project.sqlite3");
        let mut connection = Connection::open(&path).unwrap();
        for sql in &MIGRATIONS[..44] {
            connection.execute_batch(sql).unwrap();
        }
        let graph = (0..300)
            .map(|i| format!("_:old <urn:predicate> <urn:object:{i}> .\n"))
            .collect::<String>();
        connection
            .execute(
                "INSERT INTO import_graphs(destination,source,document,version)
             VALUES('/spec/','legacy',?1,4)",
                [&graph],
            )
            .unwrap();
        connection.pragma_update(None, "user_version", 44).unwrap();
        migrate(&mut connection).unwrap();

        let operator = "a".repeat(64);
        let call = |db: &dyn Db, route: &str, body: Value, event: char| {
            tixology_domain::dispatch_project(
                db,
                &Request {
                    method: "POST".into(),
                    route: route.into(),
                    body: body.to_string().into_bytes(),
                    principal: operator.clone(),
                    event_id: event.to_string().repeat(64),
                    operator: operator.clone(),
                    valid_until: i64::MAX,
                    now: 1,
                },
                "fixture",
                1_000_000,
            )
            .unwrap()
            .body
        };
        call(
            &Sqlite(&connection),
            "/bootstrap",
            json!({"recipient":operator}),
            'a',
        );
        let begin = |db: &dyn Db, operation: &str, event| {
            call(
                db,
                "/imports/rdf-stage",
                json!({
                    "destination":"/spec/","source":"scratch",
                    "expected_version":0,"manifest":"54495852444631310000000000000000","operation":operation,
                }),
                event,
            )
        };
        begin(&Sqlite(&connection), "first", 'b');
        let progress = "SELECT ready,count(*) AS assertions FROM rdf_index_revisions
            JOIN rdf_assertions ON revision=id WHERE source='legacy' GROUP BY ready";
        assert_eq!(
            Sqlite(&connection).query(progress, &[]).unwrap(),
            [json!({"ready":0,"assertions":256})],
        );
        drop(connection);
        let connection = Connection::open(&path).unwrap();
        let second = begin(&Sqlite(&connection), "second", 'c');
        call(
            &Sqlite(&connection),
            &format!(
                "/imports/rdf-stage/{}/abort",
                second["id"].as_str().unwrap()
            ),
            json!({}),
            'e',
        );
        assert_eq!(
            Sqlite(&connection).query(progress, &[]).unwrap(),
            [json!({"ready":1,"assertions":300})],
        );
        connection
            .execute_batch(
                "CREATE TRIGGER corrupt_fixture_assertion AFTER INSERT ON rdf_assertions
             WHEN NEW.subject='_:bad'
             BEGIN
                 INSERT OR IGNORE INTO rdf_assertions(revision,subject,predicate,object)
                 VALUES(NEW.revision,'<urn:extra>','urn:predicate','<urn:extra>');
             END;
             INSERT INTO import_graphs(destination,source,document,version)
             VALUES('/spec/','parity','_:bad <urn:predicate> <urn:object> .\n',1);",
            )
            .unwrap();
        call(
            &Sqlite(&connection),
            "/imports/rdf-stage",
            json!({
                "destination":"/spec/","source":"other-scratch","expected_version":0,
                "manifest":"54495852444631310000000000000000",
            }),
            'd',
        );
        assert_eq!(
            Sqlite(&connection)
                .query(
                    "SELECT failure FROM rdf_backfill_pending WHERE source='parity'",
                    &[]
                )
                .unwrap(),
            [json!({"failure":"RDF backfill part failed parity verification"})],
        );
        connection
            .execute_batch(
                "INSERT INTO import_graphs(destination,source,document,version,staged)
             VALUES('/spec/','corrupt','',1,1);
             INSERT INTO rdf_publications(destination,source,version,bytes,parts,links,published_at)
             VALUES('/spec/','corrupt',1,1,1,'[]',1);
             INSERT INTO rdf_publication_parts(destination,source,version,part,turtle)
             VALUES('/spec/','corrupt',1,0,CAST(X'FF' AS TEXT));",
            )
            .unwrap();
        assert_eq!(
            call(
                &Sqlite(&connection),
                "/imports",
                json!({
                    "destination":"/spec/","source":"unrelated","format":"turtle",
                    "content":"<urn:subject> <urn:predicate> <urn:object> .",
                }),
                'f'
            )["created"],
            1,
        );
        assert_eq!(
            Sqlite(&connection)
                .query(
                    "SELECT failure FROM rdf_backfill_pending WHERE source='corrupt'",
                    &[],
                )
                .unwrap(),
            [json!({"failure":"RDF backfill source failed parity verification"})],
        );
        assert_eq!(
            Sqlite(&connection)
                .query(
                    "SELECT version,document FROM import_graphs WHERE source='legacy'",
                    &[]
                )
                .unwrap(),
            [json!({"version":4,"document":graph})],
        );
    }

    #[cfg(feature = "workflow-role-preview")]
    #[test]
    fn project_timer_leaves_old_builder_wake_schema_for_lazy_migration() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("project.sqlite3");
        let connection = schema_38_for_timer(&path, &"a".repeat(64));
        assert_eq!(
            maintain_project(&path, &WatchHub::default(), crate::unix_seconds()).unwrap(),
            None
        );
        assert_eq!(schema_version(&connection).unwrap(), 38);
    }

    #[cfg(feature = "workflow-role-preview")]
    fn schema_38_for_timer(path: &Path, principal: &str) -> Connection {
        let connection = open_project(path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE).unwrap();
        for migration in &MIGRATIONS[..38] {
            connection.execute_batch(migration).unwrap();
        }
        connection.pragma_update(None, "user_version", 38).unwrap();
        connection
            .execute(
                "INSERT INTO grants (id, issuer, recipient, tree, branch, actions, delegable, depth)
                 VALUES ('read', ?1, ?1, 'task', '/task/', 1, 0, 1)",
                [principal],
            )
            .unwrap();
        connection
    }

    #[test]
    fn memory_visibility_and_collection_use_separate_clock_boundaries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("memory.sqlite3");
        let mut connection =
            open_project(&path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE).unwrap();
        migrate(&mut connection).unwrap();
        let watches = WatchHub::default();
        let operator = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        let call = |method: &str, route: &str, body: Value, now: i64, event: i64| {
            tixology_domain::dispatch_project(
                &Sqlite(&connection),
                &Request {
                    method: method.into(),
                    route: route.into(),
                    body: body.to_string().into_bytes(),
                    principal: operator.into(),
                    event_id: format!("{event:064x}"),
                    operator: operator.into(),
                    valid_until: i64::MAX,
                    now,
                },
                "memory-test",
                now * 1_000_000,
            )
            .map(|reply| reply.body)
        };

        call("POST", "/bootstrap", json!({"recipient": operator}), 100, 1).unwrap();
        call(
            "POST",
            "/memory-retention",
            json!({"grace_seconds": 10}),
            100,
            2,
        )
        .unwrap();
        let record = call(
            "POST",
            "/memory/evidence",
            json!({"body": "fixture", "confidence": "verification", "evidence": ["audit-proof"],
                   "lifetime": {"kind": "absolute", "expires_at": 105}}),
            100,
            3,
        )
        .unwrap();
        assert_eq!(
            call("GET", "/memory/evidence", Value::Null, 104, 4).unwrap(),
            record
        );
        assert_eq!(
            call("GET", "/memory/evidence", Value::Null, 105, 5)
                .unwrap_err()
                .status,
            404
        );
        assert_eq!(
            call("GET", "/memory/evidence", Value::Null, 112, 6)
                .unwrap_err()
                .status,
            404
        );

        let payload = || {
            connection.query_row(
                "SELECT body, scope, evidence, pruned_at FROM knowledge_memory WHERE id = 'evidence'",
                [],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?,
                          row.get::<_, String>(2)?, row.get::<_, Option<i64>>(3)?)),
            ).unwrap()
        };
        assert_eq!(maintain_project(&path, &watches, 114).unwrap(), Some(115));
        assert_eq!(payload().0, "fixture");
        // Skip the scheduled collection, then restart maintenance twice.
        assert_eq!(maintain_project(&path, &watches, 121).unwrap(), None);
        assert_eq!(maintain_project(&path, &watches, 122).unwrap(), None);
        assert_eq!(
            payload(),
            (
                "".into(),
                "{}".into(),
                "[\"audit-proof\"]".into(),
                Some(121)
            )
        );

        call(
            "POST",
            "/phases",
            json!({"id": "phase", "path": "/task/phase/"}),
            123,
            7,
        )
        .unwrap();
        let scoped = json!({"scope": {"phases": ["phase"]}, "body": "phase fixture",
                           "confidence": "observation",
                           "lifetime": {"kind": "phase", "phase": "phase"}});
        call("POST", "/memory/phase", scoped.clone(), 123, 8).unwrap();
        connection
            .execute(
                "UPDATE workflow_phases SET stage = 'verified_integration', merge_commit = 'proof'
             WHERE id = 'phase'",
                [],
            )
            .unwrap();
        assert_eq!(
            call("GET", "/memory/phase", Value::Null, 124, 9)
                .unwrap_err()
                .status,
            404
        );
        connection.execute(
            "UPDATE workflow_phases SET stage = 'building', merge_commit = NULL WHERE id = 'phase'",
            [],
        ).unwrap();
        assert_eq!(
            call("GET", "/memory/phase", Value::Null, 125, 10)
                .unwrap_err()
                .status,
            404
        );
        assert_eq!(
            call("POST", "/memory/phase", scoped.clone(), 125, 11)
                .unwrap_err()
                .status,
            404
        );
        call("POST", "/memory/phase-reopened", scoped, 126, 12).unwrap();
        assert_eq!(maintain_project(&path, &watches, 126).unwrap(), Some(151));
        assert_eq!(maintain_project(&path, &watches, 151).unwrap(), Some(161));
        assert_eq!(maintain_project(&path, &watches, 161).unwrap(), Some(181));
        assert!(call("GET", "/memory/phase-reopened", Value::Null, 161, 13).is_ok());

        let now = 200;
        let limit = now + 365 * 86_400;
        let absolute = |expires_at| json!({"kind": "absolute", "expires_at": expires_at});
        let draft = |expires_at| json!({"body": "bounded", "confidence": "observation", "lifetime": absolute(expires_at)});
        let confirmation =
            |expires_at| json!({"expected_sequence": 0, "lifetime": absolute(expires_at)});

        let accepted = call("POST", "/memory/bounded", draft(limit), now, 14).unwrap();
        assert_eq!(accepted["expires_at"], limit);
        let over_limit = call("POST", "/memory/over-limit", draft(limit + 1), now, 15);
        let invalid_extension = call(
            "POST",
            "/memory/bounded/confirm",
            confirmation(limit + 2),
            now + 1,
            16,
        );
        assert_eq!(
            (
                over_limit.err().map(|error| error.status),
                invalid_extension.err().map(|error| error.status)
            ),
            (Some(400), Some(400)),
        );
        assert_eq!(
            call("GET", "/memory/bounded", Value::Null, now + 1, 17).unwrap(),
            accepted,
        );
        let renewed = call(
            "POST",
            "/memory/bounded/confirm",
            confirmation(limit + 1),
            now + 1,
            18,
        )
        .unwrap();
        assert_eq!(renewed["expires_at"], limit + 1);
    }

    #[test]
    fn project_timer_reclaims_rdf_stages_before_validation_schema_upgrade() {
        for version in [50, 54] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory
                .path()
                .canonicalize()
                .unwrap()
                .join("project.sqlite3");
            let connection =
                open_project(&path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE).unwrap();
            for migration in &MIGRATIONS[..version as usize] {
                connection.execute_batch(migration).unwrap();
            }
            connection
                .pragma_update(None, "user_version", version)
                .unwrap();
            connection.execute_batch(
                "INSERT INTO rdf_stages
                    (id,owner,intent,automatic,destination,source,expected_version,manifest,policy,bytes,expires_at)
                 VALUES ('expired','writer','old',0,'/spec/','old',0,'manifest','conflict',1,9),
                        ('active','writer','new',0,'/spec/','new',0,'manifest','conflict',1,20);
                 INSERT INTO rdf_stage_parts VALUES ('expired',0,'old turtle');",
            ).unwrap();
            assert_eq!(
                maintain_project(&path, &WatchHub::default(), 10).unwrap(),
                Some(20)
            );
            assert_eq!(schema_version(&connection).unwrap(), version);
            assert_eq!(
                connection
                    .query_row("SELECT id FROM rdf_stages", [], |row| row
                        .get::<_, String>(0))
                    .unwrap(),
                "active",
            );
        }
    }

    #[test]
    fn project_timer_reaps_expired_lease_and_review_at_schema_164() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory
            .path()
            .canonicalize()
            .unwrap()
            .join("project.sqlite3");
        let connection =
            open_project(&path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE).unwrap();
        for migration in &MIGRATIONS[..164] {
            connection.execute_batch(migration).unwrap();
        }
        connection.pragma_update(None, "user_version", 164).unwrap();
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title) VALUES ('rev-t', '/task/rev-t/', 'Rev'), ('lease-t', '/task/lease-t/', 'Lease');
                 INSERT INTO task_claim_acquisitions (generation, task_id, owner, acquired_at, forced)
                   VALUES ('gen-1', 'rev-t', 'w1', 1000000, 0);
                 INSERT INTO task_detached_review
                   (task_id, path, operation_id, owner, claim_id, generation, revision, artifact_head, evidence, state, reviewer, review_generation, review_expires_at)
                   VALUES ('rev-t', '/task/rev-t/', 'op-1', 'w1', 'c1', 'gen-1', 1, 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 'ev', 'reviewing', 'r1', 'rg-1', 9);
                 INSERT INTO task_leases (task_id, owner, token, expires_at, claimed_at)
                   VALUES ('lease-t', 'w1', 'tok-1', 9, 1000000);",
            )
            .unwrap();
        let _ = maintain_project(&path, &WatchHub::default(), 10).unwrap();
        assert_eq!(schema_version(&connection).unwrap(), 164);
        let review_state: String = connection
            .query_row(
                "SELECT state FROM task_detached_review WHERE task_id = 'rev-t'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(review_state, "awaiting_review");
        let lease_count: i64 = connection
            .query_row(
                "SELECT count(*) FROM task_leases WHERE task_id = 'lease-t'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(lease_count, 0);
    }

    #[test]
    fn project_timer_reclaims_expired_actions_without_a_request() {
        let directory = tempfile::tempdir().unwrap();
        let directory_path = directory.path().canonicalize().unwrap();
        let path = directory_path.join(format!("{}.sqlite3", "a".repeat(64)));
        let mut connection =
            open_project(&path, OPEN_PROJECT | OpenFlags::SQLITE_OPEN_CREATE).unwrap();
        migrate(&mut connection).unwrap();
        connection
            .execute_batch(
                "INSERT INTO nodes (id, path, title) VALUES ('task', '/task/idle/', 'Idle');
             INSERT INTO task_action_runs VALUES ('run', 'task', '{}', 1, 2, 2, 256);
             INSERT INTO task_actions
                 (task_id, run_id, event_id, digest, cursor, run_cursor, observed_at,
                  received_at, expires_at, kind, version, payload, bytes)
             VALUES ('task', 'run', 'event', 'digest', 'cursor', 'run-cursor', 1, 1, 2,
                     'run_start', 1, '{}', 256);",
            )
            .unwrap();
        let count = || {
            connection
                .query_row("SELECT count(*) FROM task_action_usage", [], |row| {
                    row.get::<_, i64>(0)
                })
                .unwrap()
        };

        assert_eq!(count(), 2);
        // Startup discovers this project on disk. The timer is its only client.
        let _store = Store::new(directory_path).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(3);
        while count() != 0 {
            assert!(
                std::time::Instant::now() < end,
                "idle action evidence not reclaimed"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        for table in ["task_actions", "task_action_runs"] {
            assert_eq!(
                connection
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |row| row
                        .get::<_, i64>(0))
                    .unwrap(),
                0
            );
        }
    }

    #[test]
    fn scheduler_failure_does_not_commit_a_reported_failure() {
        let directory = tempfile::tempdir().unwrap();
        let (lease_changes, receiver) = mpsc::channel();
        drop(receiver);
        let store = Store {
            directory: directory.path().canonicalize().unwrap(),
            lease_changes,
            watches: WatchHub::default(),
            cold_root: None,
            ci_archive: None,
        };
        let key = "a".repeat(64);
        let req = Request {
            method: "POST".into(),
            route: "/bootstrap".into(),
            principal: key.clone(),
            operator: key.clone(),
            body: json!({"recipient":key}).to_string().into_bytes(),
            event_id: "1".repeat(64),
            now: 0,
            valid_until: i64::MAX,
        };
        assert!(store.request("scheduler", req, None).is_err());
        let db = Connection::open(store.path("scheduler")).unwrap();
        let grants: i64 = db
            .query_row("SELECT count(*) FROM grants", [], |r| r.get(0))
            .unwrap();
        assert_eq!(grants, 0);
    }
}

#[cfg(test)]
mod native_ci_archive_opt_in_tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use crate::ci_archive::{Archive, private_test_tempdir};

    #[test]
    fn test_archive_requires_a_separate_private_directory() {
        let parent = private_test_tempdir();
        let project = parent.path().join("projects");
        let archive = parent.path().join("logs");
        fs::create_dir(&project).unwrap();
        fs::create_dir(&archive).unwrap();
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Archive::open(&archive, &project).is_err());
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(Archive::open(&archive, &archive).is_err());
        assert!(Archive::open(&archive, &project).is_ok());
    }

    #[test]
    fn test_archive_rejects_group_writable_nonsticky_parent() {
        let parent = private_test_tempdir();
        let project = parent.path().join("projects");
        let archive = parent.path().join("logs");
        fs::create_dir(&project).unwrap();
        fs::create_dir(&archive).unwrap();
        fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(parent.path(), fs::Permissions::from_mode(0o770)).unwrap();

        let error = Archive::open(&archive, &project).err().unwrap();
        assert_eq!(error.to_string(), "unsafe CI archive directory ancestry");
    }
}
