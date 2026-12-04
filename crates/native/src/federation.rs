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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        convert::Infallible,
        sync::atomic::{AtomicUsize, Ordering},
        time::Instant,
    };

    use axum::body::Body;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use hyper::{Response, server::conn::http1, service::service_fn};
    use hyper_util::rt::TokioIo;
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, KeyUsagePurpose,
    };
    use rustls::{ServerConfig, pki_types::PrivateKeyDer};
    use serde_json::json;
    use tokio::{net::TcpListener, task::JoinSet};
    use tokio_rustls::TlsAcceptor;

    fn bundle(kid: &str, private: u8) -> String {
        let mut secret = [0; 32];
        secret[31] = private;
        let key = p256::ecdsa::SigningKey::from_slice(&secret).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        json!({"keys":[{
            "kty":"EC","crv":"P-256","use":"jwt-svid","kid":kid,
            "x":URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y":URL_SAFE_NO_PAD.encode(point.y().unwrap()),
        }]})
        .to_string()
    }

    fn bearer(kid: &str) -> String {
        // Cache selection uses the unauthenticated JOSE key hint. Signature
        // verification is exercised through the host ingress tests.
        format!(
            "Bearer {}.e30.{}",
            URL_SAFE_NO_PAD.encode(json!({"typ":"JWT","alg":"ES256","kid":kid}).to_string()),
            "A".repeat(86)
        )
    }

    #[tokio::test]
    async fn remote_https_refresh_coalesces_rotation_and_separates_keys() {
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".into()])
            .unwrap()
            .signed_by(&key, &ca)
            .unwrap();
        let tls = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                PrivateKeyDer::try_from(key.serialize_der()).unwrap(),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let origin = format!("https://{}", listener.local_addr().unwrap());
        let document = Arc::new(Mutex::new(bundle("original", 1)));
        let hits = Arc::new(AtomicUsize::new(0));
        let server = tokio::spawn({
            let hits = hits.clone();
            let document = document.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    let (acceptor, hits, document) =
                        (acceptor.clone(), hits.clone(), document.clone());
                    tokio::spawn(async move {
                        let Ok(stream) = acceptor.accept(stream).await else {
                            return;
                        };
                        let service = service_fn(move |request: hyper::Request<_>| {
                            let document = document.lock().unwrap().clone();
                            hits.fetch_add(1, Ordering::Relaxed);
                            async move {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                                let response = match request.uri().path() {
                                    "/redirect" => Response::builder()
                                        .status(302)
                                        .header("location", "/bundle")
                                        .body(Body::empty())
                                        .unwrap(),
                                    "/oversize" => Response::new(Body::from(
                                        "x".repeat(MAX_TRUST_DOCUMENT_BYTES + 1),
                                    )),
                                    _ => Response::new(Body::from(document)),
                                };
                                Ok::<_, Infallible>(response)
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        });
        let config = json!({"profiles":{
            "workload":{"kind":"jwt_svid","trust_domain":"example.org","audience":"svid",
                        "bundle_url":format!("{origin}/bundle")},
            "other":{"kind":"jwt_svid","trust_domain":"other.example","audience":"other",
                     "bundle_url":format!("{origin}/other")},
        }});
        let mut federation = Federation::new(&config.to_string(), None).unwrap();
        federation.client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap())
            .build()
            .unwrap();
        let federation = Arc::new(federation);
        let profile = federation.config.profile("workload").unwrap();
        let original = bearer("original");
        let start = Instant::now();
        assert!(
            federation
                .keys("workload", profile, &original)
                .await
                .is_ok()
        );
        let cold = start.elapsed();
        assert_eq!(hits.load(Ordering::Relaxed), 1);
        for _ in 0..10_000 {
            assert!(
                federation
                    .keys("workload", profile, &original)
                    .await
                    .is_ok()
            );
        }
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "warm requests fetch no documents"
        );
        let other = federation.config.profile("other").unwrap();
        assert!(federation.keys("other", other, &original).await.is_err());
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "overlapping source was fetched and rejected"
        );

        *document.lock().unwrap() = bundle("rotated", 2);
        tokio::time::sleep(Duration::from_secs(
            tixology_identity::TRUST_REFRESH_INTERVAL_SECONDS as u64,
        ))
        .await;
        let start = Instant::now();
        let mut clients = JoinSet::new();
        for _ in 0..100 {
            let federation = federation.clone();
            clients.spawn(async move {
                let profile = federation.config.profile("workload").unwrap();
                federation
                    .keys("workload", profile, &bearer("rotated"))
                    .await
                    .is_ok()
            });
        }
        while let Some(client) = clients.join_next().await {
            assert!(client.unwrap());
        }
        let burst = start.elapsed();
        assert_eq!(
            hits.load(Ordering::Relaxed),
            3,
            "burst coalesces to one upstream request"
        );
        assert!(
            federation
                .keys("workload", profile, &original)
                .await
                .is_err()
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            3,
            "removed key cannot force another fetch"
        );
        assert!(
            federation
                .document(&format!("{origin}/redirect"))
                .await
                .is_err()
        );
        assert!(
            federation
                .document(&format!("{origin}/oversize"))
                .await
                .is_err()
        );
        assert_eq!(
            hits.load(Ordering::Relaxed),
            5,
            "redirect is never followed"
        );
        println!(
            "native remote HTTPS trust: cold={} µs/1 fetch; 100-client rotation={} µs/1 fetch; 10000 warm hits/0 fetches",
            cold.as_micros(),
            burst.as_micros(),
        );
        server.abort();
    }
}
