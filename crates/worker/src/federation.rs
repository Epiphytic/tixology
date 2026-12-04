use std::{
    cell::{Cell, OnceCell, RefCell},
    collections::HashMap,
    rc::Rc,
    time::Duration,
};

use futures_util::{StreamExt, future, lock::Mutex, pin_mut};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::{
    FederatedConfig, JwtConfig, MAX_TRUST_DOCUMENT_BYTES, TRUST_CACHE_MAX_AGE_SECONDS,
    TRUST_FETCH_TIMEOUT_SECONDS, TRUST_REFRESH_INTERVAL_SECONDS, TrustCache, TrustKeys,
    TrustProfile, TrustSource,
};
use wasm_bindgen::JsValue;
use worker::*;

use crate::{Project, error_response, transaction_sync, unix_seconds};

struct Configuration {
    federation: FederatedConfig,
    legacy: Option<JwtConfig>,
    digest: String,
}

thread_local! {
    static CONFIG: OnceCell<std::result::Result<Option<Configuration>, ()>> = const { OnceCell::new() };
    static LOCAL: RefCell<HashMap<String, LocalTrust>> = RefCell::new(HashMap::new());
}

#[derive(Default)]
struct LocalTrust {
    snapshot: Option<(i64, TrustKeys)>,
    last_attempt: Option<i64>,
    refresh: Rc<Mutex<()>>,
}

fn configured(env: &Env) -> std::result::Result<Option<Configuration>, ()> {
    let Some(document) = binding(env, "TIXOLOGY_FEDERATED_AUTH_CONFIG")? else {
        return Ok(None);
    };
    let federation = FederatedConfig::from_json(&document).map_err(|_| ())?;
    let legacy_document = binding(env, "TIXOLOGY_JWT_CONFIG")?;
    let legacy = legacy_document
        .as_deref()
        .map(JwtConfig::from_json)
        .transpose()
        .map_err(|_| ())?;
    if let Some(legacy) = &legacy {
        federation.validate_legacy(legacy).map_err(|_| ())?;
    }
    let mut digest = Sha256::new();
    for value in [&document, legacy_document.as_deref().unwrap_or_default()] {
        digest.update((value.len() as u64).to_be_bytes());
        digest.update(value.as_bytes());
    }
    Ok(Some(Configuration {
        federation,
        legacy,
        digest: hex::encode(digest.finalize()),
    }))
}

pub(super) fn binding(env: &Env, name: &str) -> std::result::Result<Option<String>, ()> {
    let value = js_sys::Reflect::get(env, &JsValue::from_str(name)).map_err(|_| ())?;
    if value.is_undefined() {
        return Ok(None);
    }
    match value.as_string() {
        Some(config) => Ok(Some(config)),
        None => js_sys::JSON::stringify(&value)
            .map_err(|_| ())?
            .as_string()
            .map(Some)
            .ok_or(()),
    }
}

pub(crate) fn profile(env: &Env, name: &str) -> std::result::Result<Option<TrustProfile>, ()> {
    CONFIG.with(|config| {
        config
            .get_or_init(|| configured(env))
            .as_ref()
            .map_err(|_| ())
            .map(|config| {
                config
                    .as_ref()
                    .and_then(|config| config.federation.profile(name))
                    .cloned()
            })
    })
}

fn permits_snapshot(name: &str, keys: &TrustKeys) -> bool {
    CONFIG.with(|config| {
        matches!(
            config.get(),
            Some(Ok(Some(config))) if config.federation.permits_snapshot(name, keys)
                && config.legacy.as_ref().is_none_or(|legacy| !keys.overlaps_legacy(legacy))
        )
    })
}

const TRUST_PATH: &str = "/_trust";
const REGISTRY_PATH: &str = "/_trust-registry";

// Configuration changes target new objects; an old isolate cannot return
// snapshots under a newly configured issuer or trust source.
fn object_name(kind: &str, name: &str) -> Result<String> {
    CONFIG.with(|config| match config.get() {
        Some(Ok(Some(config))) => Ok(format!("~{kind}/{}/{name}", config.digest)),
        _ => Err(Error::from(
            "Missing federated authentication configuration",
        )),
    })
}

#[derive(Serialize, Deserialize)]
struct KeyRequest {
    profile: String,
    kid: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct Snapshot {
    document: String,
    fetched_at: i64,
}

#[derive(Serialize, Deserialize)]
struct Registration {
    profile: String,
    fetched_at: i64,
    fingerprints: Vec<String>,
}

async fn internal_fetch(
    env: &Env,
    object: &str,
    path: &str,
    body: &impl Serialize,
) -> Result<Response> {
    let init = RequestInit {
        method: Method::Post,
        body: Some(JsValue::from_str(&serde_json::to_string(body)?)),
        ..RequestInit::default()
    };
    let request = Request::new_with_init(&format!("https://project.internal{path}"), &init)?;
    env.durable_object("PROJECTS")?
        .id_from_name(object)?
        .get_stub()?
        .fetch_with_request(request)
        .await
}

pub(crate) async fn keys(
    env: &Env,
    name: &str,
    profile: &TrustProfile,
    authorization: &str,
) -> Result<Option<TrustKeys>> {
    if profile.source().is_none() {
        return Ok(None);
    }
    let kid = profile
        .token_key_id(authorization)
        .map_err(identity_error)?;
    let fresh_keys = || {
        let now = unix_seconds();
        LOCAL.with(|local| {
            let local = local.borrow();
            let (fetched_at, keys) = local.get(name)?.snapshot.as_ref()?;
            (fresh(*fetched_at, now) && kid.as_deref().is_none_or(|kid| keys.contains_key(kid)))
                .then(|| keys.clone())
        })
    };
    if let Some(keys) = fresh_keys() {
        return Ok(Some(keys));
    }
    let refresh = LOCAL.with(|local| {
        local
            .borrow_mut()
            .entry(name.to_owned())
            .or_default()
            .refresh
            .clone()
    });
    let _refresh = refresh.lock().await;
    if let Some(keys) = fresh_keys() {
        return Ok(Some(keys));
    }
    LOCAL.with(|local| {
        let mut local = local.borrow_mut();
        let cache = local.entry(name.to_owned()).or_default();
        let now = unix_seconds();
        if cache
            .last_attempt
            .is_some_and(|last| now < last.saturating_add(TRUST_REFRESH_INTERVAL_SECONDS))
        {
            return Err(Error::from("Trust key unavailable"));
        }
        cache.last_attempt = Some(now);
        Ok(())
    })?;
    let mut reply = internal_fetch(
        env,
        &object_name("trust", name)?,
        TRUST_PATH,
        &KeyRequest {
            profile: name.to_owned(),
            kid,
        },
    )
    .await?;
    if reply.status_code() != 200 {
        return Err(Error::from("Trust snapshot unavailable"));
    }
    let snapshot: Snapshot = reply.json().await?;
    if !fresh(snapshot.fetched_at, unix_seconds()) {
        return Err(Error::from("Trust snapshot expired"));
    }
    let keys = profile
        .trust_keys(&snapshot.document)
        .map_err(identity_error)?;
    if !permits_snapshot(name, &keys) {
        return Err(Error::from("Trust key overlaps another profile"));
    }
    LOCAL.with(|local| {
        let mut local = local.borrow_mut();
        let cache = local.entry(name.to_owned()).or_default();
        if cache
            .snapshot
            .as_ref()
            .is_none_or(|(fetched_at, _)| snapshot.fetched_at >= *fetched_at)
        {
            cache.snapshot = Some((snapshot.fetched_at, keys.clone()));
        }
    });
    Ok(Some(keys))
}

fn fresh(fetched_at: i64, now: i64) -> bool {
    (0..TRUST_CACHE_MAX_AGE_SECONDS).contains(&now.saturating_sub(fetched_at))
}

#[derive(Default)]
pub(crate) struct RemoteTrust(Mutex<TrustCache<(TrustKeys, Snapshot)>>);

impl Project {
    pub(crate) async fn trust_fetch(&self, mut request: Request) -> Result<Response> {
        if request.method() != Method::Post {
            return error_response("route not found", 404);
        }
        if request.path() == REGISTRY_PATH {
            return self.register_trust(request.json().await?).await;
        }
        let input: KeyRequest = request.json().await?;
        let Ok(Some(profile)) = profile(&self.env, &input.profile) else {
            return error_response("route not found", 404);
        };
        let Some(source) = profile.source() else {
            return error_response("route not found", 404);
        };
        let projects = self.env.durable_object("PROJECTS")?;
        if self.state.id() != projects.id_from_name(&object_name("trust", &input.profile)?)? {
            return error_response("route not found", 404);
        }

        let mut cache = self.remote_trust.0.lock().await;
        let now = unix_seconds();
        let kid = input.kid.as_deref();
        let lookup = |(keys, _): &(TrustKeys, Snapshot), kid: &str| keys.contains_key(kid);
        if let Some((_, snapshot)) = cache.lookup(now, kid, lookup) {
            return Response::from_json(snapshot);
        }
        if cache.begin_refresh(now) {
            // The lock coalesces refreshes even if this request is canceled.
            cache.finish_failed();
            if let Ok((keys, snapshot)) = refresh(&profile, source).await
                && permits_snapshot(&input.profile, &keys)
            {
                let registration = Registration {
                    profile: input.profile,
                    fetched_at: snapshot.fetched_at,
                    fingerprints: keys
                        .key_fingerprints()
                        .into_iter()
                        .map(hex::encode)
                        .collect(),
                };
                let response = internal_fetch(
                    &self.env,
                    &object_name("trust-registry", "")?,
                    REGISTRY_PATH,
                    &registration,
                )
                .await?;
                if response.status_code() == 200 {
                    cache.replace(snapshot.fetched_at, (keys, snapshot));
                }
            }
        }
        // Send the new snapshot even if it removed the requested key.
        match cache.lookup(unix_seconds(), None, lookup) {
            Some((_, snapshot)) => Response::from_json(snapshot),
            None => error_response("trust snapshot unavailable", 503),
        }
    }

    async fn register_trust(&self, registration: Registration) -> Result<Response> {
        let Ok(Some(profile)) = profile(&self.env, &registration.profile) else {
            return error_response("route not found", 404);
        };
        let projects = self.env.durable_object("PROJECTS")?;
        if self.state.id() != projects.id_from_name(&object_name("trust-registry", "")?)?
            || profile.source().is_none()
        {
            return error_response("route not found", 404);
        }
        let now = unix_seconds();
        if !fresh(registration.fetched_at, now)
            || registration.fingerprints.len() > 16
            || registration
                .fingerprints
                .iter()
                .any(|key| key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()))
        {
            return error_response("invalid trust registration", 400);
        }
        let expires_at = registration.fetched_at + TRUST_CACHE_MAX_AGE_SECONDS;
        let sql = self.storage.sql();
        let conflict = Cell::new(false);
        transaction_sync(&self.storage, || {
            sql.exec(
                "CREATE TABLE IF NOT EXISTS trust_keys (
                   fingerprint TEXT PRIMARY KEY, profile TEXT NOT NULL, expires_at INTEGER NOT NULL
                )",
                None,
            )?;
            sql.exec(
                "DELETE FROM trust_keys WHERE expires_at <= ?",
                vec![now.into()],
            )?;
            for fingerprint in &registration.fingerprints {
                if sql
                    .exec(
                        "SELECT fingerprint FROM trust_keys WHERE fingerprint = ? AND profile != ?",
                        vec![
                            fingerprint.as_str().into(),
                            registration.profile.as_str().into(),
                        ],
                    )?
                    .count()
                    != 0
                {
                    conflict.set(true);
                    return Ok(());
                }
            }
            for fingerprint in &registration.fingerprints {
                // Earlier snapshots of the same source can still be warm on
                // another isolate. Reserve their keys until their own deadline.
                sql.exec(
                    "INSERT INTO trust_keys (fingerprint, profile, expires_at) VALUES (?, ?, ?)
                     ON CONFLICT(fingerprint) DO UPDATE SET expires_at = max(excluded.expires_at, expires_at)",
                    vec![fingerprint.as_str().into(), registration.profile.as_str().into(), expires_at.into()],
                )?;
            }
            Ok(())
        })?;
        if conflict.get() {
            error_response("trust key overlaps another profile", 409)
        } else {
            Response::ok("")
        }
    }
}

pub(crate) fn internal_trust_path(path: &str) -> bool {
    matches!(path, TRUST_PATH | REGISTRY_PATH)
}

async fn refresh(profile: &TrustProfile, source: &TrustSource) -> Result<(TrustKeys, Snapshot)> {
    let controller = AbortController::default();
    let signal = controller.signal();
    let fetch = async {
        let url = match source {
            TrustSource::Oidc { discovery_url, .. } => profile
                .discovery_jwks_url(&document(discovery_url, &signal).await?)
                .map_err(identity_error)?,
            TrustSource::SpiFFE { bundle_url } => bundle_url.clone(),
        };
        let document = document(&url, &signal).await?;
        let keys = profile.trust_keys(&document).map_err(identity_error)?;
        Ok((
            keys,
            Snapshot {
                document,
                fetched_at: unix_seconds(),
            },
        ))
    };
    let timeout = Delay::from(Duration::from_secs(TRUST_FETCH_TIMEOUT_SECONDS));
    pin_mut!(fetch, timeout);
    match future::select(fetch, timeout).await {
        future::Either::Left((result, _)) => result,
        future::Either::Right(_) => {
            controller.abort();
            Err(Error::from("Trust fetch timed out"))
        }
    }
}

fn identity_error(error: tixology_identity::Error) -> Error {
    Error::from(error.to_string())
}

async fn document(url: &str, signal: &AbortSignal) -> Result<String> {
    let init = RequestInit {
        redirect: RequestRedirect::Error,
        ..RequestInit::default()
    };
    let request = Request::new_with_init(url, &init)?;
    let mut response = Fetch::Request(request).send_with_signal(signal).await?;
    if !(200..300).contains(&response.status_code()) {
        return Err(Error::from("Invalid trust document response"));
    }
    let mut bytes = Vec::new();
    let mut stream = response.stream()?;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if chunk.len() > MAX_TRUST_DOCUMENT_BYTES - bytes.len() {
            return Err(Error::from("Trust document too large"));
        }
        bytes.extend_from_slice(&chunk);
    }
    String::from_utf8(bytes).map_err(|_| Error::from("Invalid trust document encoding"))
}
