mod store;

use std::{
    error::Error,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::to_bytes,
    extract::{Request, State},
    http::{StatusCode, Uri},
    response::IntoResponse,
};
use tixology::validate_id;

use store::Store;

const USAGE: &str = "Usage: tixology-native [--port PORT] [--db-dir DIRECTORY]\n\
    Default: 127.0.0.1:8787, database directory ./tixology-data";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error>> {
    let mut port = 8787;
    let mut directory = PathBuf::from("tixology-data");
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--port") => {
                port = args
                    .next()
                    .and_then(|value| value.into_string().ok())
                    .and_then(|value| value.parse().ok())
                    .ok_or("--port needs an integer in 0..=65535")?
            }
            Some("--db-dir") => directory = args.next().ok_or("--db-dir needs a directory")?.into(),
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => return Err(format!("unknown argument {arg:?}\n{USAGE}").into()),
        }
    }

    std::fs::create_dir_all(&directory)?;
    let directory = directory.canonicalize()?;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let address = listener.local_addr()?;
    let origin = match std::env::var("TIXOLOGY_ORIGIN") {
        Ok(origin) => origin,
        Err(std::env::VarError::NotPresent) => format!("http://{address}"),
        Err(error) => return Err(error.into()),
    };
    let uri: Uri = origin.parse()?;
    let (Some(scheme @ ("http" | "https")), Some(authority)) = (uri.scheme_str(), uri.authority())
    else {
        return Err("TIXOLOGY_ORIGIN must be an HTTP(S) origin".into());
    };
    if origin != format!("{scheme}://{authority}") || authority.as_str().contains('@') {
        return Err("TIXOLOGY_ORIGIN must contain only scheme and authority".into());
    }
    let app = Router::new().fallback(handle).with_state(Server {
        store: Store::new(directory)?,
        origin,
        operator: std::env::var("TIXOLOGY_OPERATOR").unwrap_or_default(),
    });

    println!("{address}");
    axum::serve(listener, app).await?;
    Ok(())
}

#[derive(Clone)]
struct Server {
    store: Store,
    origin: String,
    operator: String,
}

async fn handle(State(server): State<Server>, request: Request) -> impl IntoResponse {
    let (parts, body) = request.into_parts();
    let unauthorized = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "unauthorized"})),
    );
    let Some(header) = parts
        .headers
        .get("authorization")
        .and_then(|header| header.to_str().ok())
    else {
        return unauthorized;
    };
    if server.operator.is_empty() {
        return unauthorized;
    }

    let Some(target) = parts.uri.path_and_query() else {
        return error(StatusCode::BAD_REQUEST, "missing request target");
    };
    // Workerd's URL parser resolves literal and percent-encoded dot segments.
    // Reject those path spellings before matching the signed target.
    if target.path().split('/').any(|segment| {
        [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"]
            .iter()
            .any(|dot| segment.eq_ignore_ascii_case(dot))
    }) {
        return unauthorized;
    }
    let body = match to_bytes(body, 64 * 1024).await {
        Ok(body) => body,
        Err(err)
            if err
                .source()
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>()) =>
        {
            return error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
        }
        Err(_) => return error(StatusCode::BAD_REQUEST, "invalid request body"),
    };
    let now = unix_seconds();
    let url = format!("{}{target}", server.origin);
    let Ok(verified) = tixology_identity::verify(header, &url, parts.method.as_str(), &body, now)
    else {
        return unauthorized;
    };

    let Some((project, route)) = target
        .as_str()
        .strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'))
    else {
        return error(StatusCode::NOT_FOUND, "route not found");
    };
    if validate_id(project).is_err() {
        return error(StatusCode::BAD_REQUEST, "invalid project id");
    }

    let project = project.to_owned();
    let request = tixology_domain::Request {
        method: parts.method.as_str().to_owned(),
        route: format!("/{route}"),
        body: body.to_vec(),
        principal: verified.principal,
        event_id: verified.event_id,
        valid_until: verified.valid_until,
        now,
        operator: server.operator,
    };
    match tokio::task::spawn_blocking(move || server.store.request(&project, request)).await {
        Ok(Ok(result)) => {
            let (status, body) = match result {
                Ok(reply) => (reply.status, reply.body),
                Err(failure) => (failure.status, failure.body),
            };
            (
                StatusCode::from_u16(status).expect("valid domain HTTP status"),
                Json(body),
            )
        }
        Ok(Err(failure)) => internal_error(failure),
        Err(failure) => internal_error(failure),
    }
}

fn error(status: StatusCode, message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (status, Json(serde_json::json!({"error": message})))
}

fn internal_error(failure: impl std::fmt::Display) -> (StatusCode, Json<serde_json::Value>) {
    eprintln!("{failure}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
