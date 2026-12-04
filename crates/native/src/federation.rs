use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use tixology_identity::{
    Error, FederatedConfig, JwtConfig, MAX_TRUST_DOCUMENT_BYTES, TRUST_FETCH_TIMEOUT_SECONDS,
    TrustCache, TrustKeys, TrustProfile, TrustSource,
};
use tokio::sync::Mutex as AsyncMutex;

use crate::unix_seconds;

pub(crate) struct Federation {
    pub(crate) config: FederatedConfig,
    client: reqwest::Client,
    caches: Mutex<HashMap<String, TrustCache<TrustKeys>>>,
    refreshes: Mutex<HashMap<String, Arc<AsyncMutex<()>>>>,
    legacy: Option<Arc<JwtConfig>>,
}

impl Federation {
    pub(crate) fn new(
        config: &str,
        legacy: Option<Arc<JwtConfig>>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let config = FederatedConfig::from_json(config)?;
        if let Some(legacy) = &legacy {
            config.validate_legacy(legacy)?;
        }
        Ok(Self {
            config,
            client: reqwest::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            caches: Mutex::new(HashMap::new()),
            refreshes: Mutex::new(HashMap::new()),
            legacy,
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
        let lookup = |keys: &TrustKeys, kid: &str| keys.contains_key(kid);
        let fresh = || {
            self.caches
                .lock()
                .unwrap()
                .get(name)?
                .lookup(unix_seconds(), kid.as_deref(), lookup)
                .cloned()
        };
        if let Some(keys) = fresh() {
            return Ok(Some(keys));
        }
        let refresh = self
            .refreshes
            .lock()
            .unwrap()
            .entry(name.to_owned())
            .or_default()
            .clone();
        let _refresh = refresh.lock().await;
        if let Some(keys) = fresh() {
            return Ok(Some(keys));
        }
        {
            let mut caches = self.caches.lock().unwrap();
            let cache = caches.entry(name.to_owned()).or_default();
            if !cache.begin_refresh(unix_seconds()) {
                return Err(Error::Jwt);
            }
            // The async lock already coalesces refreshes. Keep the cooldown but
            // clear the in-flight flag before an await can be canceled.
            cache.finish_failed();
        }
        if let Ok(Ok(keys)) = tokio::time::timeout(
            Duration::from_secs(TRUST_FETCH_TIMEOUT_SECONDS),
            self.refresh(profile, source),
        )
        .await
            && self.config.permits_snapshot(name, &keys)
            && self
                .legacy
                .as_ref()
                .is_none_or(|legacy| !keys.overlaps_legacy(legacy))
        {
            let now = unix_seconds();
            let mut caches = self.caches.lock().unwrap();
            // Compare and insert under the same lock so concurrent profiles
            // cannot each accept the other profile's signing key.
            if caches.iter().all(|(other, cache)| {
                name == other
                    || cache
                        .lookup(now, None, lookup)
                        .is_none_or(|other| !keys.overlaps(other))
            }) {
                caches
                    .entry(name.to_owned())
                    .or_default()
                    .replace(now, keys);
            }
        }
        fresh().map(Some).ok_or(Error::Jwt)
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
