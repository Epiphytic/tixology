use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    time::Duration,
};

use futures_util::{StreamExt, future, lock::Mutex, pin_mut};
use serde::{Deserialize, Serialize};
use tixology_identity::{
    FederatedConfig, MAX_TRUST_DOCUMENT_BYTES, TRUST_CACHE_MAX_AGE_SECONDS,
    TRUST_FETCH_TIMEOUT_SECONDS, TrustCache, TrustKeys, TrustProfile, TrustSource,
};
use wasm_bindgen::JsValue;
use worker::*;

use crate::{Project, error_response, unix_seconds};

thread_local! {
    static CONFIG: OnceCell<std::result::Result<Option<FederatedConfig>, ()>> = const { OnceCell::new() };
    static LOCAL: RefCell<HashMap<String, (i64, TrustKeys)>> = RefCell::new(HashMap::new());
}

fn configured(env: &Env) -> std::result::Result<Option<FederatedConfig>, ()> {
    let value = js_sys::Reflect::get(env, &JsValue::from_str("TIXOLOGY_FEDERATED_AUTH_CONFIG"))
        .map_err(|_| ())?;
    if value.is_undefined() {
        return Ok(None);
    }
    let config = match value.as_string() {
        Some(config) => config,
        None => js_sys::JSON::stringify(&value)
            .map_err(|_| ())?
            .as_string()
            .ok_or(())?,
    };
    FederatedConfig::from_json(&config)
        .map(Some)
        .map_err(|_| ())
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
                    .and_then(|config| config.profile(name))
                    .cloned()
            })
    })
}

fn permits_snapshot(name: &str, keys: &TrustKeys) -> bool {
    CONFIG.with(|config| {
        matches!(
            config.get(),
            Some(Ok(Some(config))) if config.permits_snapshot(name, keys)
        )
    })
}

const TRUST_PATH: &str = "/_trust";

fn object_name(name: &str) -> String {
    // Public project IDs cannot use this prefix or contain a slash.
    format!("~trust/{name}")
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
        .map_err(|error| Error::from(error.to_string()))?;
    let now = unix_seconds();
    if let Some(keys) = LOCAL.with(|local| {
        let local = local.borrow();
        let (fetched_at, keys) = local.get(name)?;
        (fresh(*fetched_at, now) && kid.as_deref().is_none_or(|kid| keys.contains_key(kid)))
            .then(|| keys.clone())
    }) {
        return Ok(Some(keys));
    }

    let init = RequestInit {
        method: Method::Post,
        body: Some(JsValue::from_str(&serde_json::to_string(&KeyRequest {
            profile: name.to_owned(),
            kid,
        })?)),
        ..RequestInit::default()
    };
    let request = Request::new_with_init(&format!("https://project.internal{TRUST_PATH}"), &init)?;
    let mut reply = env
        .durable_object("PROJECTS")?
        .id_from_name(&object_name(name))?
        .get_stub()?
        .fetch_with_request(request)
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
        .map_err(|error| Error::from(error.to_string()))?;
    if !permits_snapshot(name, &keys) {
        return Err(Error::from("Trust key overlaps another profile"));
    }
    LOCAL.with(|local| {
        let mut local = local.borrow_mut();
        if local
            .get(name)
            .is_none_or(|(fetched_at, _)| snapshot.fetched_at >= *fetched_at)
        {
            local.insert(name.to_owned(), (snapshot.fetched_at, keys.clone()));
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
        let input: KeyRequest = request.json().await?;
        let Ok(Some(profile)) = profile(&self.env, &input.profile) else {
            return error_response("route not found", 404);
        };
        let Some(source) = profile.source() else {
            return error_response("route not found", 404);
        };
        let projects = self.env.durable_object("PROJECTS")?;
        if self.state.id() != projects.id_from_name(&object_name(&input.profile))? {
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
                cache.replace(snapshot.fetched_at, (keys, snapshot));
            }
        }
        // Send the new snapshot even if it removed the requested key.
        match cache.lookup(unix_seconds(), None, lookup) {
            Some((_, snapshot)) => Response::from_json(snapshot),
            None => error_response("trust snapshot unavailable", 503),
        }
    }
}

pub(crate) fn internal_trust_path(path: &str) -> bool {
    path == TRUST_PATH
}

async fn refresh(profile: &TrustProfile, source: &TrustSource) -> Result<(TrustKeys, Snapshot)> {
    let controller = AbortController::default();
    let signal = controller.signal();
    let fetch = async {
        let url = match source {
            TrustSource::Oidc { discovery_url, .. } => profile
                .discovery_jwks_url(&document(discovery_url, &signal).await?)
                .map_err(|error| Error::from(error.to_string()))?,
            TrustSource::SpiFFE { bundle_url } => bundle_url.clone(),
        };
        let document = document(&url, &signal).await?;
        let keys = profile
            .trust_keys(&document)
            .map_err(|error| Error::from(error.to_string()))?;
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
