mod ci_archive;
mod federation;
mod mirror;
mod relay;
mod store;
mod watch;
mod x509;

#[cfg(test)]
#[path = "../../../qa/geas-native.rs"]
mod geas_qualification;

use std::{
    error::Error,
    future::IntoFuture,
    path::PathBuf,
    sync::Arc,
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
use tixology_domain::{PoolEvidence, SecretTransport, is_nostr_principal, is_read_only};
use tixology_identity::{CredentialMechanism, FederatedEvidence, JwtConfig};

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
    let archive_directory = std::env::var_os("TIXOLOGY_LOCAL_CI_ARCHIVE_DIR");
    let x509 = match std::env::var("TIXOLOGY_X509_CONFIG") {
        Ok(config) => Some(x509::Listener::new(&config, archive_directory.is_some()).await?),
        Err(std::env::VarError::NotPresent) => None,
        Err(error) => return Err(error.into()),
    };
    let archive = archive_directory
        .map(|path| {
            if !address.ip().is_loopback()
                || scheme != "http"
                || !matches!(uri.host(), Some("localhost" | "127.0.0.1"))
            {
                return Err(std::io::Error::other(
                    "local CI archive requires a loopback HTTP origin",
                ));
            }
            ci_archive::Archive::open(std::path::Path::new(&path), &directory)
        })
        .transpose()?;
    let store = Store::with_authority_archive(directory, cold_root.clone(), archive)?;
    mirror::start(store.clone())?;
    if cold_root.is_some() {
        let maintenance = store.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(2));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let store = maintenance.clone();
                match tokio::task::spawn_blocking(move || store.maintain_conversation_attachments())
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => eprintln!(
                        "conversation attachment maintenance failed: {}",
                        error.status
                    ),
                    Err(error) => {
                        eprintln!("conversation attachment maintenance interrupted: {error}")
                    }
                }
            }
        });
    }
    let app = Router::new().fallback(handle).with_state(Server {
        store,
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
            axum::serve(
                listener,
                app.clone()
                    .into_make_service_with_connect_info::<std::net::SocketAddr>()
            )
            .into_future(),
            x509.serve(app)
        )?;
    } else {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await?;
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

async fn handle(State(server): State<Server>, request: Request) -> axum::response::Response {
    let path = request.uri().path();
    let private_project = path
        .strip_prefix("/projects/")
        .and_then(|suffix| suffix.split_once('/'))
        .is_some_and(|(project, route)| {
            tixology_domain::is_human_home_project(project)
                || route.starts_with("workspace/mount/")
                || route.starts_with("agent-session/")
        });
    if private_project
        || path
            .strip_prefix("/v1/deployment")
            .is_some_and(tixology_domain::iam_requests::is_private_route)
    {
        let mut response = handle_request(server, request).await;
        response.headers_mut().insert(
            axum::http::header::CACHE_CONTROL,
            axum::http::HeaderValue::from_static("private, no-store"),
        );
        return response;
    }
    if !tixology_domain::is_dashboard_web_target(request.uri().path()) {
        return handle_request(server, request).await;
    }
    let mut response =
        if request.method() != axum::http::Method::POST || request.uri().query().is_some() {
            error(StatusCode::NOT_FOUND, "route not found")
        } else {
            handle_request(server, request).await
        };
    response.headers_mut().insert(
        axum::http::header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        axum::http::header::REFERRER_POLICY,
        axum::http::HeaderValue::from_static("no-referrer"),
    );
    response
}

async fn handle_request(server: Server, request: Request) -> axum::response::Response {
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
    let method = parts.method.as_str();
    let limit = tixology_domain::request_body_limit(method, target.as_str());
    if tixology_domain::workspace_uploads::chunk_target(method, target.as_str())
        && let Some(value) = parts.headers.get("content-length")
        && value
            .to_str()
            .ok()
            .and_then(|size| size.parse::<u64>().ok())
            .is_some_and(|size| size > limit as u64)
    {
        return error(StatusCode::PAYLOAD_TOO_LARGE, "request body too large");
    }
    // Authentication binds the entire body of this request. For streaming
    // uploads one request carries at most one bounded raw archive chunk.
    let body = match to_bytes(body, limit).await {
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
    if (server.cold_mode || tixology_domain::iam_browser::artifact_target(target.as_str()))
        && parts.method == axum::http::Method::GET
        && let Some((content_type, asset)) = tixology_domain::iam_browser::asset(target.as_str())
    {
        return (
            [
                ("content-type", content_type),
                ("content-security-policy", tixology_domain::iam_browser::CSP),
                ("cache-control", "private, no-store"),
                ("referrer-policy", "no-referrer"),
                ("x-content-type-options", "nosniff"),
            ],
            asset,
        )
            .into_response();
    }
    if target.as_str() == "/passkeys" && parts.method == axum::http::Method::GET {
        return (
            [
                ("content-type", "text/html; charset=utf-8"),
                ("content-security-policy", tixology_domain::PASSKEY_CSP),
                ("cache-control", "no-store"),
            ],
            tixology_domain::PASSKEY_ASSET,
        )
            .into_response();
    }
    if let Some(route) = target.as_str().strip_prefix("/v1/passkeys/") {
        let header = |name| {
            parts
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
        };
        if parts
            .headers
            .get_all("origin")
            .iter()
            .any(|value| value.as_bytes() != server.origin.as_bytes())
        {
            return error(StatusCode::FORBIDDEN, "permission denied");
        }
        let mut request = tixology_domain::PasskeyRequest {
            method: parts.method.to_string(),
            route: format!("/{route}"),
            body: body.to_vec(),
            origin: server.origin.clone(),
            now,
            signed_account: None,
            session_authorization: None,
            session: None,
            client: parts
                .extensions
                .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
                .map(|peer| passkey_socket_bucket(peer.0.ip())),
        };
        if parts.headers.get_all("authorization").iter().count() <= 1 {
            request.verified_account(header("authorization"));
        }
        if parts.headers.get_all("cookie").iter().count() <= 1 {
            request.read_cookie(header("cookie"));
        }
        if request.route.starts_with("/conversations/")
            && request.route.ends_with("/attachment-model/read")
        {
            let result = tokio::task::spawn_blocking(move || {
                server
                    .store
                    .attachment_model_read(&request, &server.operator)
            })
            .await;
            return match result {
                Ok(Ok(body)) => {
                    ([("cache-control", "private, no-store")], Json(body)).into_response()
                }
                Ok(Err(failure)) => domain_error(failure),
                Err(error) => internal_error(error),
            };
        }
        use tixology_domain::iam_conversation_attachments;
        if iam_conversation_attachments::route(&request.route) {
            let result = iam_conversation_attachments::coordinate(&request, |step| {
                let store = server.store.clone();
                let request = request.clone();
                async move {
                    tokio::task::spawn_blocking(move || store.attachment_step(&request, step))
                        .await
                        .unwrap_or_else(|_| {
                            Err(tixology_domain::Failure {
                                status: 503,
                                body: serde_json::json!({"error":"attachment storage unavailable"}),
                            })
                        })
                }
            })
            .await;
            return match result {
                Ok(reply) => {
                    ([("cache-control", "private, no-store")], Json(reply.body)).into_response()
                }
                Err(failure) => domain_error(failure),
            };
        }
        return match tokio::task::spawn_blocking(move || {
            server.store.passkey_request(&request, &server.operator)
        })
        .await
        {
            Ok(Ok(Ok(reply))) => {
                let mut response = axum::Json(reply.body).into_response();
                response.headers_mut().insert(
                    "cache-control",
                    axum::http::HeaderValue::from_static("no-store"),
                );
                if let Some(cookie) = reply.cookie {
                    response.headers_mut().insert(
                        "set-cookie",
                        axum::http::HeaderValue::from_str(&cookie).expect("ASCII passkey cookie"),
                    );
                }
                response
            }
            Ok(Ok(Err(failure))) => (
                StatusCode::from_u16(failure.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                [("cache-control", "no-store")],
                axum::Json(failure.body),
            )
                .into_response(),
            _ => error(
                StatusCode::SERVICE_UNAVAILABLE,
                "passkey storage unavailable",
            ),
        };
    }
    let url = format!("{}{target}", server.origin);
    let selection = target
        .as_str()
        .strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'));
    let (project, route) = selection.unwrap_or_default();
    let deployment =
        target.as_str() == "/v1/deployment" || target.as_str().starts_with("/v1/deployment/");
    if deployment && !server.cold_mode {
        return error(StatusCode::NOT_FOUND, "route not found");
    }
    let relative_route = if deployment {
        target.as_str()["/v1/deployment".len()..].to_owned()
    } else {
        format!("/{route}")
    };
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
                    profile.verify_http(
                        keys.as_ref(),
                        header,
                        proof,
                        project,
                        &url,
                        method,
                        &body,
                        unix_seconds(),
                        read_only,
                    )
                } else {
                    tixology_identity::verify_http(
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
                        &body,
                        now,
                        read_only,
                    )
                }
            };
            let Ok(verified) = verified else {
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
        if validate_id(project).is_err() {
            return error(StatusCode::BAD_REQUEST, "invalid project id");
        }
    }

    let agent_session =
        !deployment && tixology_domain::agent_session_route(&relative_route).is_some();
    if !deployment && !agent_session && tixology_domain::is_human_home_project(project) {
        let store = server.store.clone();
        let project = project.to_owned();
        let actor = principal.clone();
        match tokio::task::spawn_blocking(move || store.authorize_home(&project, &actor)).await {
            Ok(Ok(())) => {}
            Ok(Err(failure)) => {
                return (
                    StatusCode::from_u16(failure.status)
                        .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
                    Json(failure.body),
                )
                    .into_response();
            }
            Err(_) => {
                return error(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "deployment authority unavailable",
                );
            }
        }
    }

    let session_signature = agent_session.then(|| header.unwrap_or_default().to_owned());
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
    if !deployment
        && request.method == "GET"
        && tixology_domain::WatchFilter::is_route(&request.route)
    {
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
    use tixology_domain::iam_attachment_delegations;
    if !deployment && iam_attachment_delegations::route(&request.route) {
        if mechanism != CredentialMechanism::Nostr {
            return error(StatusCode::FORBIDDEN, "permission denied");
        }
        let result = iam_attachment_delegations::coordinate(&request, |step| {
            let store = server.store.clone();
            let origin = server.origin.clone();
            let project = project_db.clone();
            let request = request.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    store.attachment_delegation_step(&origin, &project, &request, step)
                })
                .await
                .unwrap_or_else(|_| {
                    Err(tixology_domain::Failure {
                        status: 503,
                        body: serde_json::json!({"error":"attachment storage unavailable"}),
                    })
                })
            }
        })
        .await;
        return match result {
            Ok(reply) => {
                ([("cache-control", "private, no-store")], Json(reply.body)).into_response()
            }
            Err(failure) => domain_error(failure),
        };
    }
    use tixology_domain::{
        artifact_links,
        artifact_retention_audit::{self, AuditStep},
    };
    let retention_audit =
        artifact_retention_audit::route(&request.method, &request.route).is_some();
    if !deployment && artifact_links::private_route(&request.route) {
        return error(StatusCode::NOT_FOUND, "route not found");
    }
    if !deployment
        && (retention_audit
            || artifact_links::route(&request.route)
            || (mechanism == CredentialMechanism::Nostr
                && artifact_links::retention_read(&request.method, &request.route)))
    {
        if mechanism != CredentialMechanism::Nostr {
            return error(StatusCode::FORBIDDEN, "permission denied");
        }
        let dispatch = |step: AuditStep| {
            let store = server.store.clone();
            let request = request.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    let step = match step {
                        AuditStep::Project(step) => step,
                        AuditStep::ChatFence {
                            project,
                            artifacts,
                            operation,
                            action,
                        } => {
                            return Ok(store
                                .fence_conversation_source(
                                    &project, &artifacts, &operation, &action,
                                )
                                .map(|()| tixology_domain::Reply {
                                    status: 200,
                                    body: serde_json::json!({}),
                                }));
                        }
                        AuditStep::Chat { project, artifact } => {
                            return Ok(store
                                .observe_conversation_source(&project, &artifact, request.now)
                                .map(|observation| tixology_domain::Reply {
                                    status: 200,
                                    body: serde_json::json!(observation),
                                }));
                        }
                    };
                    let target = step.project.clone();
                    let internal = step.request(&request);
                    store.bound_request(
                        &target,
                        internal,
                        None,
                        None,
                        None,
                        CredentialMechanism::Nostr,
                    )
                })
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or_else(|| {
                    Err(tixology_domain::Failure {
                        status: 503,
                        body: serde_json::json!({"error": "artifact link project unavailable"}),
                    })
                })
            }
        };
        let result = if retention_audit {
            artifact_retention_audit::coordinate(&request, project, dispatch).await
        } else {
            artifact_links::coordinate(&request, project, |step| dispatch(AuditStep::Project(step)))
                .await
        };
        let (status, body) = match result {
            Ok(reply) => (reply.status, reply.body),
            Err(failure) => (failure.status, failure.body),
        };
        return (
            StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR),
            [(axum::http::header::CACHE_CONTROL, "private, no-store")],
            Json(body),
        )
            .into_response();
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
    if !deployment
        && tixology_domain::workspace_uploads::route(&request.method, &request.route).is_some()
    {
        use tixology_domain::workspace_uploads::Output;
        return match tokio::task::spawn_blocking(move || {
            server.store.streaming_request(
                &project_db,
                &project_url,
                request,
                credential_expires_at,
            )
        })
        .await
        {
            Ok(Ok(Ok(Output::Bytes(bytes)))) => (
                [
                    ("content-type", "application/octet-stream"),
                    ("cache-control", "private, no-store"),
                    ("x-content-type-options", "nosniff"),
                ],
                bytes,
            )
                .into_response(),
            Ok(Ok(Ok(Output::Metadata(metadata)))) => {
                ([("cache-control", "private, no-store")], Json(metadata)).into_response()
            }
            Ok(Ok(Err(failure))) => domain_error(failure),
            Ok(Err(failure)) => internal_error(failure),
            Err(failure) => internal_error(failure),
        };
    }
    let source = parts
        .extensions
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|peer| peer.0.ip());
    let private_archive_response = !deployment
        && (ci_archive::Archive::matches(&request)
            || tixology_domain::is_build_evidence_route(&request.route)
            || tixology_domain::is_artifact_retention_route(&request.route)
            || tixology_domain::workspace_artifacts::matches(&request.method, &request.route));
    match tokio::task::spawn_blocking(move || {
        if deployment {
            server
                .store
                .deployment_request(request, &server.origin, source)
        } else if agent_session {
            if mechanism != CredentialMechanism::Nostr {
                return Ok(Err(tixology_domain::Failure {
                    status: 403,
                    body: serde_json::json!({"error":"permission denied"}),
                }));
            }
            server.store.agent_session_request(
                &server.origin,
                &project_db,
                request,
                session_signature.as_deref().unwrap_or_default(),
            )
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
            let mut response = (
                StatusCode::from_u16(status).expect("valid domain HTTP status"),
                Json(body),
            )
                .into_response();
            if private_archive_response {
                response.headers_mut().insert(
                    axum::http::header::CACHE_CONTROL,
                    axum::http::HeaderValue::from_static("private, no-store"),
                );
            }
            response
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

fn passkey_socket_bucket(ip: std::net::IpAddr) -> String {
    match ip.to_canonical() {
        std::net::IpAddr::V4(ip) => format!("socket:{ip}"),
        std::net::IpAddr::V6(ip) => {
            let network = std::net::Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64));
            format!("socket:{network}/64")
        }
    }
}

#[cfg(test)]
mod passkey_quota_tests {
    use super::passkey_socket_bucket;

    #[test]
    fn socket_bucket_groups_ipv6_prefixes_and_canonicalizes_mapped_addresses() {
        let bucket = |ip: &str| passkey_socket_bucket(ip.parse().unwrap());
        assert_eq!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:2:aaaa::2"));
        assert_ne!(bucket("2001:db8:1:2::1"), bucket("2001:db8:1:3::1"));
        assert_eq!(bucket("192.0.2.1"), bucket("::ffff:192.0.2.1"));
        assert_ne!(bucket("192.0.2.1"), bucket("192.0.2.2"));
    }
}
