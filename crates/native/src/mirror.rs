use std::{collections::BTreeSet, error::Error, sync::Arc, time::Duration};

use reqwest::Client;
use serde_json::Value;
use tixology_domain::{
    mirror_delivery::{self, Step, Target},
    mirror_github::{head_request, parse_commit, parse_head},
    mirror_host::{self, Credential},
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
        let Some(targets) = transaction(store, project, true, mirror_delivery::due).await else {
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
            let keychain_token;
            let token = if let Some(alias) = credential.alias.clone() {
                match tokio::task::spawn_blocking(move || keychain::load(&alias)).await {
                    Ok(Some(token)) if mirror_host::valid_token(&token) => {
                        keychain_token = token;
                        &keychain_token
                    }
                    _ => {
                        eprintln!("GitHub mirror keychain credential unavailable");
                        continue;
                    }
                }
            } else if let Some(token) = &credential.token {
                token
            } else {
                continue;
            };
            let mut target = Arc::new(target);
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
        let Some(head) = self
            .request(token, &head_request(&target.repository, &target.branch))
            .await
            .as_ref()
            .and_then(parse_head)
        else {
            eprintln!("GitHub mirror head query failed");
            return None;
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
                let Some(sha) = self
                    .request(token, &request)
                    .await
                    .as_ref()
                    .and_then(parse_commit)
                else {
                    eprintln!("GitHub mirror commit result unavailable");
                    return None;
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

    async fn request(&self, token: &str, body: &Value) -> Option<Value> {
        let mut response = self
            .client
            .post(&self.endpoint)
            .header("User-Agent", "tixology-rdf-mirror")
            .header("Content-Type", "application/json")
            .bearer_auth(token)
            .body(body.to_string())
            .send()
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if chunk.len() > mirror_host::MAX_RESPONSE_BYTES - bytes.len() {
                return None;
            }
            bytes.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&bytes).ok()
    }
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
