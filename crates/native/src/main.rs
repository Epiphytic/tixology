mod store;

use std::{error::Error, path::PathBuf};

use axum::{
    Json, Router,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
    routing::{get, post},
};
use tixology::{Node, ValidationError, validate_id};

use store::{Store, StoreError};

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
    let app = Router::new()
        .route("/projects/{project}/nodes", post(create_node))
        .route("/projects/{project}/nodes/{id}", get(get_node))
        .with_state(Store::new(directory));

    println!("{}", listener.local_addr()?);
    axum::serve(listener, app).await?;
    Ok(())
}

type ApiError = (StatusCode, &'static str);

async fn create_node(
    State(store): State<Store>,
    Path(project): Path<String>,
    payload: Result<Json<Node>, JsonRejection>,
) -> Result<(StatusCode, Json<Node>), ApiError> {
    validate_id(&project).map_err(invalid_input)?;
    let Json(node) = payload.map_err(|_| (StatusCode::BAD_REQUEST, "invalid node JSON"))?;
    node.validate().map_err(invalid_input)?;

    let node = tokio::task::spawn_blocking(move || store.create(&project, node))
        .await
        .map_err(internal_error)?
        .map_err(store_error)?;
    Ok((StatusCode::CREATED, Json(node)))
}

async fn get_node(
    State(store): State<Store>,
    Path((project, id)): Path<(String, String)>,
) -> Result<Json<Node>, ApiError> {
    validate_id(&project).map_err(invalid_input)?;
    validate_id(&id).map_err(invalid_input)?;

    let node = tokio::task::spawn_blocking(move || store.get(&project, &id))
        .await
        .map_err(internal_error)?
        .map_err(store_error)?
        .ok_or((StatusCode::NOT_FOUND, "node not found"))?;
    Ok(Json(node))
}

fn invalid_input(error: ValidationError) -> ApiError {
    let message = match error {
        ValidationError::Id => "invalid id",
        ValidationError::Path => "invalid node path",
        ValidationError::Title => "invalid node title",
    };
    (StatusCode::BAD_REQUEST, message)
}

fn store_error(error: StoreError) -> ApiError {
    match error {
        StoreError::Conflict => (StatusCode::CONFLICT, "node id or path already exists"),
        StoreError::Io(error) => internal_error(error),
        StoreError::Sql(error) => internal_error(error),
        StoreError::Version(version) => {
            internal_error(format_args!("unsupported schema version {version}"))
        }
    }
}

fn internal_error(error: impl std::fmt::Display) -> ApiError {
    eprintln!("{error}");
    (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}
