use std::{cell::RefCell, time::Duration};

use futures_util::{StreamExt, future, pin_mut};
use serde_json::Value;
use tixology_domain::{
    mirror_delivery::{self, Step, Target},
    mirror_github::{head_request, parse_commit, parse_head},
    mirror_host::{self, Credential, REMOTE_UNAVAILABLE},
};
use wasm_bindgen::JsValue;
use worker::*;

use crate::{AuthoritySnapshot, Project, Sqlite, database_error, transaction_sync, unix_seconds};

const DEADLINE_KEY: &str = "github-mirror-deadline";

pub(super) struct Delivery {
    project: String,
    credentials: Vec<Credential>,
    endpoint: String,
    pub(super) interval: i64,
}

impl Delivery {
    pub(super) fn load(state: &State, env: &Env) -> Option<Self> {
        let config = env.secret(mirror_host::CONFIG).ok()?.to_string();
        match Self::parse(state, env, &config) {
            Ok(delivery) => delivery,
            Err(_) => {
                console_error!("Invalid GitHub mirror configuration");
                None
            }
        }
    }

    fn parse(state: &State, _env: &Env, config: &str) -> Result<Option<Self>> {
        let mut credentials = mirror_host::credentials(config)
            .ok_or_else(|| Error::from("Invalid GitHub mirror credentials"))?;
        let Some(project) = state.id().name() else {
            return Ok(None);
        };
        credentials.retain(|credential| credential.project == project);
        if credentials.is_empty() {
            return Ok(None);
        }
        if credentials
            .iter()
            .any(|credential| credential.token.is_none())
        {
            return Err(Error::from("GitHub mirror binding requires a token"));
        }
        let endpoint = mirror_host::API.to_owned();
        let interval = mirror_host::INTERVAL_SECONDS;
        #[cfg(feature = "mirror-fixture")]
        let (endpoint, interval) = match _env.var(mirror_host::FIXTURE_URL) {
            Ok(value) => {
                let url = value.to_string();
                if !mirror_host::valid_fixture_url(&url) {
                    return Err(Error::from("Invalid GitHub mirror fixture URL"));
                }
                (url, 1)
            }
            Err(_) => (endpoint, interval),
        };
        Ok(Some(Self {
            project,
            credentials,
            endpoint,
            interval,
        }))
    }

    pub(super) async fn deliver(&self, host: &Project, targets: Vec<Target>) {
        for target in targets {
            let Some(credential) = self
                .credentials
                .iter()
                .find(|credential| credential.matches(&self.project, &target))
            else {
                continue;
            };
            let mut target = target;
            for _ in 0..mirror_host::MAX_EVENTS_PER_PASS {
                let Some(next) = self.advance(host, credential, &target).await else {
                    break;
                };
                target = next;
            }
        }
    }

    async fn advance(
        &self,
        host: &Project,
        credential: &Credential,
        target: &Target,
    ) -> Option<Target> {
        let head = match self
            .request(
                credential,
                &head_request(&target.repository, &target.branch),
                parse_head,
            )
            .await
        {
            Ok(head) => head,
            Err(reason) => {
                record_failure(host, target, reason).await;
                return None;
            }
        };
        let prepared = async {
            let _order = host.transaction_order.lock().await;
            let sql = host.storage.sql();
            let snapshot = host
                .current_deployment(&sql, &self.project)
                .await
                .map_err(|_| Error::from("Mirror authority unavailable"))?;
            let (snapshot, events) = host.persist_authority(snapshot).await?;
            host.publish(&events).await;
            if matches!(snapshot, AuthoritySnapshot::Pending) {
                return Ok(Some(Step::Stalled("Deployment authority unavailable")));
            }
            let step = RefCell::new(None);
            transaction_sync(&host.storage, || {
                let db = Sqlite(&sql);
                let now = unix_seconds();
                snapshot.reconcile(&db, now).map_err(database_error)?;
                step.replace(Some(
                    mirror_delivery::prepare(
                        &db,
                        &self.project,
                        target,
                        &head,
                        &credential.base_sha,
                        now,
                    )
                    .map_err(database_error)?,
                ));
                Ok(())
            })?;
            Ok::<_, Error>(step.into_inner())
        }
        .await;
        let confirmed = match prepared {
            Ok(Some(Step::Advanced)) => None,
            Ok(Some(Step::Stalled(reason))) => {
                console_error!("GitHub mirror delivery paused: {reason}");
                return None;
            }
            Ok(Some(Step::Send { sequence, request })) => {
                let sha = match self.request(credential, &request, parse_commit).await {
                    Ok(sha) => sha,
                    Err(reason) => {
                        record_failure(host, target, reason).await;
                        return None;
                    }
                };
                Some((sequence, sha))
            }
            Ok(_) => return None,
            Err(_) => {
                console_error!("GitHub mirror prepare failed");
                return None;
            }
        };
        let _order = host.transaction_order.lock().await;
        let sql = host.storage.sql();
        let next = RefCell::new(None);
        if transaction_sync(&host.storage, || {
            let db = Sqlite(&sql);
            if let Some((sequence, sha)) = &confirmed {
                mirror_delivery::confirm(&db, target, *sequence, sha).map_err(database_error)?;
            }
            next.replace(mirror_delivery::refresh(&db, target).map_err(database_error)?);
            Ok(())
        })
        .is_err()
        {
            console_error!("GitHub mirror confirm or refresh failed");
            return None;
        }
        next.into_inner()
    }

    async fn request<T>(
        &self,
        credential: &Credential,
        body: &Value,
        parse: impl FnOnce(&Value) -> Option<T>,
    ) -> std::result::Result<T, &'static str> {
        let token = credential.token.as_deref().ok_or(REMOTE_UNAVAILABLE)?;
        let request = (|| -> Result<Request> {
            let headers = Headers::new();
            headers.set("Authorization", &format!("Bearer {token}"))?;
            headers.set("Content-Type", "application/json")?;
            headers.set("User-Agent", "tixology-rdf-mirror")?;
            let init = RequestInit {
                method: Method::Post,
                headers,
                body: Some(JsValue::from_str(&body.to_string())),
                redirect: RequestRedirect::Manual,
                ..RequestInit::default()
            };
            Request::new_with_init(&self.endpoint, &init)
        })()
        .map_err(|_| REMOTE_UNAVAILABLE)?;
        let controller = AbortController::default();
        let signal = controller.signal();
        let request = async {
            let mut response = Fetch::Request(request)
                .send_with_signal(&signal)
                .await
                .map_err(|_| REMOTE_UNAVAILABLE)?;
            let status = response.status_code();
            if !(200..300).contains(&status) {
                let remaining = response
                    .headers()
                    .get("X-RateLimit-Remaining")
                    .ok()
                    .flatten();
                return Err(mirror_host::http_failure(status, remaining.as_deref()));
            }
            let mut bytes = Vec::new();
            let mut stream = response.stream().map_err(|_| REMOTE_UNAVAILABLE)?;
            while let Some(chunk) = stream.next().await {
                let chunk = chunk.map_err(|_| REMOTE_UNAVAILABLE)?;
                if chunk.len() > mirror_host::MAX_RESPONSE_BYTES - bytes.len() {
                    return Err(REMOTE_UNAVAILABLE);
                }
                bytes.extend_from_slice(&chunk);
            }
            let response = serde_json::from_slice(&bytes).map_err(|_| REMOTE_UNAVAILABLE)?;
            parse(&response).ok_or(REMOTE_UNAVAILABLE)
        };
        let timeout = Delay::from(Duration::from_secs(mirror_host::TIMEOUT_SECONDS));
        pin_mut!(request, timeout);
        match future::select(request, timeout).await {
            future::Either::Left((response, _)) => response,
            future::Either::Right(_) => {
                controller.abort();
                Err(REMOTE_UNAVAILABLE)
            }
        }
    }
}

async fn record_failure(host: &Project, target: &Target, reason: &'static str) {
    console_error!("GitHub mirror delivery failed: {reason}");
    let _order = host.transaction_order.lock().await;
    let sql = host.storage.sql();
    if transaction_sync(&host.storage, || {
        let db = Sqlite(&sql);
        mirror_delivery::record_failure(&db, target, reason, unix_seconds()).map_err(database_error)
    })
    .is_err()
    {
        console_error!("GitHub mirror failure record unavailable");
    }
}

pub(super) async fn scheduled(storage: &Storage, interval: Option<i64>) -> Result<Option<i64>> {
    let Some(interval) = interval else {
        return Ok(None);
    };
    if let Some(deadline) = storage.get(DEADLINE_KEY).await? {
        return Ok(Some(deadline));
    }
    let deadline = unix_seconds() + interval;
    storage.put(DEADLINE_KEY, deadline).await?;
    Ok(Some(deadline))
}

pub(super) async fn advance(storage: &Storage, interval: Option<i64>) -> Result<bool> {
    let now = unix_seconds();
    if let Some(interval) = interval
        && scheduled(storage, Some(interval))
            .await?
            .is_some_and(|deadline| deadline <= now)
    {
        storage.put(DEADLINE_KEY, now + interval).await?;
        return Ok(true);
    }
    Ok(false)
}
