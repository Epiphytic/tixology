//! Run the Geas QA transcript through the native router without a listener.

use std::{fs, time::Instant};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, header},
};
use serde::{Deserialize, Serialize};
use tower::ServiceExt;

use super::{Server, Store, handle, relay};

#[derive(Deserialize)]
struct Transcript {
    origin: String,
    operator: String,
    requests: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    label: String,
    target: String,
    authorization: String,
    body: String,
}

#[derive(Serialize)]
struct Receipt {
    label: String,
    status: u16,
    mime: String,
    version: Option<String>,
    body: String,
    elapsed_ms: f64,
}

#[tokio::test]
#[ignore = "run via qa/geas_qualification.py for a freshly signed transcript"]
async fn signed_fixture() {
    let transcript: Transcript =
        serde_json::from_slice(&fs::read(std::env::var_os("TIX_GEAS_VECTORS").unwrap()).unwrap())
            .unwrap();
    let state = tempfile::tempdir().unwrap();
    let router = Router::new().fallback(handle).with_state(Server {
        store: Store::with_authority(state.path().canonicalize().unwrap(), None).unwrap(),
        cold_mode: false,
        origin: transcript.origin,
        operator: transcript.operator,
        jwt: None,
        federation: None,
        relay: relay::Hub::default(),
    });
    let mut receipts = Vec::with_capacity(transcript.requests.len());
    for vector in transcript.requests {
        let request = Request::post(vector.target)
            .header(header::AUTHORIZATION, vector.authorization)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(vector.body))
            .unwrap_or_else(|_| panic!("invalid signed QA request for {}", vector.label));
        let start = Instant::now();
        let (parts, body) = router.clone().oneshot(request).await.unwrap().into_parts();
        let body = to_bytes(body, 2 * 1024 * 1024).await.unwrap();
        receipts.push(Receipt {
            label: vector.label,
            status: parts.status.as_u16(),
            mime: parts.headers[header::CONTENT_TYPE].to_str().unwrap().into(),
            version: parts
                .headers
                .get("tixology-graph-version")
                .map(|version| version.to_str().unwrap().to_owned()),
            body: String::from_utf8(body.to_vec()).unwrap(),
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
        });
    }
    fs::write(
        std::env::var_os("TIX_GEAS_RESULTS").unwrap(),
        serde_json::to_vec(&receipts).unwrap(),
    )
    .unwrap();
}
