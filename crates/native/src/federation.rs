use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use tixology_identity::{
    Error, FederatedConfig, MAX_TRUST_DOCUMENT_BYTES, TRUST_FETCH_TIMEOUT_SECONDS, TrustCache,
    TrustKeys, TrustProfile, TrustSource,
};
use tokio::sync::Mutex as AsyncMutex;

use crate::unix_seconds;

type SharedCache = Arc<AsyncMutex<TrustCache<TrustKeys>>>;

pub(crate) struct Federation {
    pub(crate) config: FederatedConfig,
    client: reqwest::Client,
    caches: Mutex<HashMap<String, SharedCache>>,
}

impl Federation {
    pub(crate) fn new(config: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        Ok(Self {
            config: FederatedConfig::from_json(config)?,
            client: reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            caches: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) async fn keys(
        &self,
        name: &str,
        profile: &TrustProfile,
        authorization: &str,
    ) -> Result<Option<TrustKeys>, Error> {
        let Some(source) = profile.source() else {
            return Ok(None);
        };
        let kid = profile.token_key_id(authorization)?;
        let cache = self
            .caches
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .clone();
        let mut cache = cache.lock().await;
        let now = unix_seconds();
        let lookup = |keys: &TrustKeys, kid: &str| keys.contains_key(kid);
        if let Some(keys) = cache.lookup(now, kid.as_deref(), lookup) {
            return Ok(Some(keys.clone()));
        }
        if !cache.begin_refresh(now) {
            return Err(Error::Jwt);
        }
        // The lock already coalesces refreshes. Keep the cooldown but clear
        // the in-flight flag before an await can be canceled.
        cache.finish_failed();
        if let Ok(Ok(keys)) = tokio::time::timeout(
            Duration::from_secs(TRUST_FETCH_TIMEOUT_SECONDS),
            self.refresh(profile, source),
        )
        .await
            && self.config.permits_snapshot(name, &keys)
        {
            cache.replace(unix_seconds(), keys);
        }
        cache
            .lookup(unix_seconds(), kid.as_deref(), lookup)
            .cloned()
            .map(Some)
            .ok_or(Error::Jwt)
    }

    async fn refresh(
        &self,
        profile: &TrustProfile,
        source: &TrustSource,
    ) -> Result<TrustKeys, Error> {
        let url = match source {
            TrustSource::Oidc { discovery_url, .. } => {
                profile.discovery_jwks_url(&self.document(discovery_url).await?)?
            }
            TrustSource::SpiFFE { bundle_url } => bundle_url.clone(),
        };
        profile.trust_keys(&self.document(&url).await?)
    }

    async fn document(&self, url: &str) -> Result<String, Error> {
        let mut response = self.client.get(url).send().await.map_err(|_| Error::Jwt)?;
        if !response.status().is_success()
            || response
                .content_length()
                .is_some_and(|length| length > MAX_TRUST_DOCUMENT_BYTES as u64)
        {
            return Err(Error::Jwt);
        }
        let mut document = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| Error::Jwt)? {
            if chunk.len() > MAX_TRUST_DOCUMENT_BYTES - document.len() {
                return Err(Error::Jwt);
            }
            document.extend_from_slice(&chunk);
        }
        String::from_utf8(document).map_err(|_| Error::Jwt)
    }
}
