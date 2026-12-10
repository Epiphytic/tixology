use std::{collections::BTreeSet, error::Error, sync::Arc, time::Duration};

use reqwest::Client;
use serde_json::Value;
use tixology_domain::{
    mirror_delivery::{self, Step, Target},
    mirror_github::{head_request, parse_commit, parse_head},
    mirror_host::{self, CREDENTIALS_DENIED, Credential, REMOTE_UNAVAILABLE},
};

use crate::store::Store;

mod keychain;

struct Delivery {
    client: Client,
    credentials: Vec<Credential>,
    endpoint: String,
    interval: Duration,
}

pub fn start(store: Store) -> Result<(), Box<dyn Error + Send + Sync>> {
    let config = match std::env::var(mirror_host::CONFIG) {
        Ok(config) => config,
        Err(std::env::VarError::NotPresent) => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let credentials =
        mirror_host::credentials(&config).ok_or("Invalid GitHub mirror configuration")?;
    if credentials.is_empty() {
        return Ok(());
    }
    let endpoint = mirror_host::API.to_owned();
    let interval = mirror_host::INTERVAL_SECONDS as u64;
    #[cfg(feature = "mirror-fixture")]
    let (endpoint, interval) = match std::env::var(mirror_host::FIXTURE_URL) {
        Ok(url) if mirror_host::valid_fixture_url(&url) => (url, 1),
        Ok(_) => return Err("Invalid GitHub mirror fixture URL".into()),
        Err(std::env::VarError::NotPresent) => (endpoint, interval),
        Err(err) => return Err(err.into()),
    };
    if endpoint == mirror_host::API {
        if credentials
            .iter()
            .any(|credential| credential.alias.is_none())
        {
            return Err("GitHub mirror configuration requires a keychain alias".into());
        }
    } else if credentials
        .iter()
        .any(|credential| credential.token.is_none())
    {
        return Err("GitHub mirror fixture requires a fixture token".into());
    }
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        // Use the fixed HTTPS endpoint directly, without an ambient proxy.
        .no_proxy()
        .timeout(Duration::from_secs(mirror_host::TIMEOUT_SECONDS))
        .build()?;
    let delivery = Delivery {
        client,
        credentials,
        endpoint,
        interval: Duration::from_secs(interval),
    };
    tokio::spawn(delivery.run(store));
    Ok(())
}

impl Delivery {
    async fn run(self, store: Store) {
        let projects = self
            .credentials
            .iter()
            .map(|credential| credential.project.as_str())
            .collect::<BTreeSet<_>>();
        loop {
            for project in &projects {
                self.deliver(&store, project).await;
            }
            tokio::time::sleep(self.interval).await;
        }
    }

    async fn deliver(&self, store: &Store, project: &str) {
        let Some(targets) = transaction(store, project, true, |db| {
            mirror_delivery::due(db, crate::unix_seconds())
        })
        .await
        else {
            return;
        };
        for target in targets {
            let Some(credential) = self
                .credentials
                .iter()
                .find(|credential| credential.matches(project, &target))
            else {
                continue;
            };
            let mut target = Arc::new(target);
            let keychain_token;
            let token = if let Some(alias) = credential.alias.clone() {
                match tokio::task::spawn_blocking(move || keychain::load(&alias)).await {
                    Ok(Some(token)) if mirror_host::valid_token(&token) => {
                        keychain_token = token;
                        &keychain_token
                    }
                    _ => {
                        record_failure(store, project, target, CREDENTIALS_DENIED).await;
                        continue;
                    }
                }
            } else if let Some(token) = &credential.token {
                token
            } else {
                continue;
            };
            for _ in 0..mirror_host::MAX_EVENTS_PER_PASS {
                let Some(next) = self
                    .advance(store, project, credential, token, target)
                    .await
                else {
                    break;
                };
                target = Arc::new(next);
            }
        }
    }

    async fn advance(
        &self,
        store: &Store,
        project: &str,
        credential: &Credential,
        token: &str,
        target: Arc<Target>,
    ) -> Option<Target> {
        let head = match self
            .request(
                token,
                &head_request(&target.repository, &target.branch),
                parse_head,
            )
            .await
        {
            Ok(head) => head,
            Err(reason) => {
                record_failure(store, project, target, reason).await;
                return None;
            }
        };
        let preparing = Arc::clone(&target);
        let project_id = project.to_owned();
        let base_sha = credential.base_sha.clone();
        let Some(step) = transaction(store, project, true, move |db| {
            mirror_delivery::prepare(
                db,
                &project_id,
                &preparing,
                &head,
                &base_sha,
                crate::unix_seconds(),
            )
        })
        .await
        else {
            eprintln!("GitHub mirror prepare unavailable");
            return None;
        };

        let confirmed = match step {
            Step::Skip => return None,
            Step::Stalled(reason) => {
                eprintln!("GitHub mirror delivery paused: {reason}");
                return None;
            }
            Step::Advanced => None,
            Step::Send { sequence, request } => {
                let sha = match self.request(token, &request, parse_commit).await {
                    Ok(sha) => sha,
                    Err(reason) => {
                        record_failure(store, project, target, reason).await;
                        return None;
                    }
                };
                Some((sequence, sha))
            }
        };
        transaction(store, project, false, move |db| {
            if let Some((sequence, sha)) = confirmed {
                mirror_delivery::confirm(db, &target, sequence, &sha)?;
            }
            mirror_delivery::refresh(db, &target)
        })
        .await
        .flatten()
    }

    async fn request<T>(
        &self,
        token: &str,
        body: &Value,
        parse: impl FnOnce(&Value) -> Option<T>,
    ) -> Result<T, &'static str> {
        let mut response = self
            .client
            .post(&self.endpoint)
            .header("User-Agent", "tixology-rdf-mirror")
            .header("Content-Type", "application/json")
            .bearer_auth(token)
            .body(body.to_string())
            .send()
            .await
            .map_err(|_| REMOTE_UNAVAILABLE)?;
        if !response.status().is_success() {
            let remaining = response
                .headers()
                .get("X-RateLimit-Remaining")
                .and_then(|value| value.to_str().ok());
            return Err(mirror_host::http_failure(
                response.status().as_u16(),
                remaining,
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| REMOTE_UNAVAILABLE)? {
            if chunk.len() > mirror_host::MAX_RESPONSE_BYTES - bytes.len() {
                return Err(REMOTE_UNAVAILABLE);
            }
            bytes.extend_from_slice(&chunk);
        }
        let response = serde_json::from_slice(&bytes).map_err(|_| REMOTE_UNAVAILABLE)?;
        parse(&response).ok_or(REMOTE_UNAVAILABLE)
    }
}

async fn record_failure(store: &Store, project: &str, target: Arc<Target>, reason: &'static str) {
    eprintln!("GitHub mirror delivery failed: {reason}");
    transaction(store, project, false, move |db| {
        mirror_delivery::record_failure(db, &target, reason, crate::unix_seconds())
    })
    .await;
}

async fn transaction<T: Send + 'static>(
    store: &Store,
    project: &str,
    authorize: bool,
    action: impl FnOnce(&dyn tixology_domain::Db) -> Result<T, tixology_domain::Failure>
    + Send
    + 'static,
) -> Option<T> {
    let store = store.clone();
    let project = project.to_owned();
    match tokio::task::spawn_blocking(move || store.mirror_transaction(&project, authorize, action))
        .await
    {
        Ok(Ok(Ok(result))) => result,
        _ => {
            eprintln!("GitHub mirror database operation failed");
            None
        }
    }
}
