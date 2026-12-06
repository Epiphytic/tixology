mod federation;
mod relay;
mod store;
mod watch;
mod x509;

use std::{
    error::Error,
    future::IntoFuture,
    path::PathBuf,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::{Request, State},
    http::{StatusCode, Uri},
    response::IntoResponse,
};
use tixology::validate_id;
use tixology_domain::{
    MAX_BODY_BYTES, PoolEvidence, RdfRequest, SecretTransport, is_nostr_principal, is_read_only,
};
use tixology_identity::{CredentialMechanism, FederatedEvidence, JwtConfig, PendingVerification};

use store::Store;

const USAGE: &str = "Usage: tixology-native [--port PORT] [--db-dir DIRECTORY]\n\
    Default: 127.0.0.1:8787, database directory ./tixology-data";

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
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
    let cold_root = match std::env::var("TIXOLOGY_COLD_ROOT") {
        Ok(root) if is_nostr_principal(&root) => Some(root),
        Ok(_) => return Err("TIXOLOGY_COLD_ROOT must be a lowercase hex Nostr public key".into()),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let operator = if cold_root.is_some() {
        String::new()
    } else {
        match std::env::var("TIXOLOGY_OPERATOR") {
            Ok(operator) if is_nostr_principal(&operator) => operator,
            Ok(_) => {
                return Err("TIXOLOGY_OPERATOR must be a lowercase hex Nostr public key".into());
            }
            Err(std::env::VarError::NotPresent) => String::new(),
            Err(error) => return Err(error.into()),
        }
    };
    let jwt = match std::env::var("TIXOLOGY_JWT_CONFIG") {
        Ok(config) => Some(Arc::new(JwtConfig::from_json(&config)?)),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let federation = match std::env::var("TIXOLOGY_FEDERATED_AUTH_CONFIG") {
        Ok(config) => Some(Arc::new(federation::Federation::new(&config, jwt.clone())?)),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let x509 = match std::env::var("TIXOLOGY_X509_CONFIG") {
        Ok(config) => Some(x509::Listener::new(&config).await?),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let app = Router::new().fallback(handle).with_state(Server {
        store: Store::with_authority(directory, cold_root.clone())?,
        cold_mode: cold_root.is_some(),
        origin,
        operator,
        jwt,
        federation,
        relay: relay::Hub::default(),
    });

    println!("{address}");
    if let Some(x509) = x509 {
        println!("TLS {}", x509.address()?);
        tokio::try_join!(
            axum::serve(listener, app.clone()).into_future(),
            x509.serve(app)
        )?;
    } else {
        axum::serve(listener, app).await?;
    }
    Ok(())
}

#[derive(Clone)]
struct Server {
    store: Store,
    cold_mode: bool,
    origin: String,
    operator: String,
    jwt: Option<Arc<JwtConfig>>,
    federation: Option<Arc<federation::Federation>>,
    relay: relay::Hub,
}

async fn read_request_body(body: Body, limit: usize) -> Result<Bytes, axum::response::Response> {
    match to_bytes(body, limit).await {
        Ok(body) => Ok(body),
        Err(err)
            if err
                .source()
                .is_some_and(|source| source.is::<http_body_util::LengthLimitError>()) =>
        {
            Err(error(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ))
        }
        Err(_) => Err(error(StatusCode::BAD_REQUEST, "invalid request body")),
    }
}

async fn handle(State(server): State<Server>, request: Request) -> axum::response::Response {
    let (parts, body) = request.into_parts();
    let unauthorized = (
        StatusCode::UNAUTHORIZED,
        Json(serde_json::json!({"error": "unauthorized"})),
    );
    if [
        "authorization",
        "dpop",
        "tixology-auth-profile",
        "tixology-issued-at",
        "tixology-mutation-id",
    ]
    .iter()
    .any(|name| parts.headers.get_all(*name).iter().nth(1).is_some())
    {
        return unauthorized.into_response();
    }
    let header = parts
        .headers
        .get("authorization")
        .and_then(|header| header.to_str().ok());
    if !server.cold_mode && server.operator.is_empty() {
        return unauthorized.into_response();
    }

    let Some(target) = parts.uri.path_and_query().cloned() else {
        return error(StatusCode::BAD_REQUEST, "missing request target");
    };
    // Workerd's URL parser resolves literal and percent-encoded dot segments.
    // Reject those path spellings before matching the signed target.
    if target.path().split('/').any(|segment| {
        [".", "..", "%2e", ".%2e", "%2e.", "%2e%2e"]
            .iter()
            .any(|dot| segment.eq_ignore_ascii_case(dot))
    }) {
        return unauthorized.into_response();
    }
    let selection = target
        .as_str()
        .strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'));
    let (project, route) = selection.unwrap_or_default();
    let valid_project = validate_id(project).is_ok();
    let deployment =
        target.as_str() == "/v1/deployment" || target.as_str().starts_with("/v1/deployment/");
    let relative_route = if deployment {
        target.as_str()["/v1/deployment".len()..].to_owned()
    } else {
        format!("/{route}")
    };
    let limit = if valid_project {
        RdfRequest::body_limit(parts.method.as_str(), &relative_route)
    } else {
        MAX_BODY_BYTES
    };
    // Keep ordinary ingress behavior. Expanded RDF reads first authenticate
    // the request headers, then verify the exact body before dispatch.
    let (mut body, expanded_body) = if limit == MAX_BODY_BYTES {
        match read_request_body(body, limit).await {
            Ok(body) => (body, None),
            Err(response) => return response,
        }
    } else {
        (Bytes::new(), Some(body))
    };
    let mut now = unix_seconds();
    let url = format!("{}{target}", server.origin);
    if deployment && !server.cold_mode {
        return error(StatusCode::NOT_FOUND, "route not found");
    }
    let proof = match parts
        .headers
        .get("dpop")
        .map(|header| header.to_str())
        .transpose()
    {
        Ok(proof) => proof,
        Err(_) => return unauthorized.into_response(),
    };
    let selected_profile = match parts
        .headers
        .get("tixology-auth-profile")
        .map(|header| header.to_str())
        .transpose()
    {
        Ok(profile) => profile,
        Err(_) => return unauthorized.into_response(),
    };
    let peer = parts.extensions.get::<x509::Peer>();
    if (deployment && (selected_profile.is_some() || peer.is_some()))
        || (peer.is_some()
            && (parts.headers.contains_key("authorization")
                || proof.is_some()
                || selected_profile.is_some()))
    {
        return unauthorized.into_response();
    }
    let method = parts.method.as_str();
    let (principal, event_id, valid_until, mechanism, credential_expires_at, evidence) =
        if method == "GET" && target.as_str() == "/v1/deployment" && body.is_empty() {
            (
                String::new(),
                String::new(),
                i64::MAX,
                CredentialMechanism::Nostr,
                None,
                None,
            )
        } else {
            let read_only = is_read_only(method, &relative_route);
            let verified = if let Some(peer) = peer {
                peer.authenticate(project, &parts.headers, now, read_only)
                    .map(PendingVerification::from_transport)
                    .ok_or(tixology_identity::Error::Header)
            } else {
                let Some(header) = header else {
                    return unauthorized.into_response();
                };
                if let Some(name) = selected_profile {
                    let Some(federation) = &server.federation else {
                        return unauthorized.into_response();
                    };
                    let Some(profile) = federation.config.profile(name) else {
                        return unauthorized.into_response();
                    };
                    let Ok(keys) = federation.keys(name, profile, header).await else {
                        return unauthorized.into_response();
                    };
                    profile.authenticate_http(
                        keys.as_ref(),
                        header,
                        proof,
                        project,
                        &url,
                        method,
                        unix_seconds(),
                        read_only,
                    )
                } else {
                    tixology_identity::authenticate_http(
                        header,
                        proof,
                        if deployment {
                            None
                        } else {
                            server.jwt.as_deref()
                        },
                        project,
                        &url,
                        method,
                        now,
                        read_only,
                    )
                }
            };
            let Ok(pending) = verified else {
                return unauthorized.into_response();
            };
            if let Some(stream) = expanded_body {
                body = match read_request_body(stream, limit).await {
                    Ok(body) => body,
                    Err(response) => return response,
                };
                now = unix_seconds();
            }
            let Ok(verified) = pending.finish(&body, now) else {
                return unauthorized.into_response();
            };
            (
                verified.principal,
                verified.event_id,
                verified.valid_until,
                verified.mechanism,
                verified.credential_expires_at,
                verified.evidence.map(|evidence| match evidence {
                    FederatedEvidence::Spiffe { id } => PoolEvidence::Spiffe { id },
                    FederatedEvidence::Oidc {
                        issuer,
                        audience,
                        claims,
                    } => PoolEvidence::Oidc {
                        issuer,
                        audience,
                        groups: claims,
                    },
                }),
            )
        };

    if !deployment {
        if selection.is_none() {
            return error(StatusCode::NOT_FOUND, "route not found");
        }
        if !valid_project {
            return error(StatusCode::BAD_REQUEST, "invalid project id");
        }
    }

    let project_db = project.to_owned();
    let request = tixology_domain::Request {
        method: parts.method.as_str().to_owned(),
        route: relative_route,
        body: body.to_vec(),
        principal,
        event_id,
        valid_until,
        now,
        operator: server.operator,
    };
    if !deployment && request.method == "GET" && request.route.split('?').next() == Some("/watch") {
        return watch::upgrade(
            parts,
            server.store,
            project_db,
            request,
            credential_expires_at,
            evidence,
        )
        .await;
    }
    let project_url = format!("{}/projects/{project}", server.origin);
    if !deployment && request.method == "GET" && request.route == "/secrets/relay" {
        if mechanism != CredentialMechanism::Nostr {
            return error(StatusCode::FORBIDDEN, "permission denied");
        }
        return relay::upgrade(
            parts,
            server.store,
            server.relay,
            project_db,
            project_url,
            request,
        )
        .await;
    }
    match tokio::task::spawn_blocking(move || {
        if deployment {
            server.store.deployment_request(request)
        } else {
            server.store.bound_request(
                &project_db,
                request,
                credential_expires_at,
                Some(SecretTransport::Http {
                    deployment: &project_url,
                }),
                evidence.as_ref(),
                mechanism,
            )
        }
    })
    .await
    {
        Ok(Ok(result)) => {
            let (status, body) = match result {
                Ok(reply) => {
                    if route.split('?').next() == Some("exports/turtle")
                        && let Some(turtle) = reply.body["turtle"].as_str()
                    {
                        let mut response = (
                            [(axum::http::header::CONTENT_TYPE, "text/turtle")],
                            turtle.to_owned(),
                        )
                            .into_response();
                        if let Some(version) = reply.body["version"].as_i64() {
                            response.headers_mut().insert(
                                "tixology-graph-version",
                                axum::http::HeaderValue::from(version),
                            );
                        }
                        return response;
                    }
                    if let Some(format) = route
                        .split('?')
                        .next()
                        .and_then(|r| r.strip_prefix("exports/"))
                    {
                        return match tixology_ontology::render(format, project, &reply.body) {
                            Ok((mime, data)) => {
                                ([(axum::http::header::CONTENT_TYPE, mime)], data).into_response()
                            }
                            Err(failure) => internal_error(failure),
                        };
                    }
                    (reply.status, reply.body)
                }
                Err(failure) => return domain_error(failure),
            };
            (
                StatusCode::from_u16(status).expect("valid domain HTTP status"),
                Json(body),
            )
                .into_response()
        }
        Ok(Err(failure)) => internal_error(failure),
        Err(failure) => internal_error(failure),
    }
}

fn domain_error(failure: tixology_domain::Failure) -> axum::response::Response {
    (
        StatusCode::from_u16(failure.status).expect("valid domain HTTP status"),
        Json(failure.body),
    )
        .into_response()
}

fn error(status: StatusCode, message: &str) -> axum::response::Response {
    (status, Json(serde_json::json!({"error": message}))).into_response()
}

fn internal_error(failure: impl std::fmt::Display) -> axum::response::Response {
    eprintln!("{failure}");
    error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

fn unix_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
