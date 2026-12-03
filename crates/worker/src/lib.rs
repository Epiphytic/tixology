use std::cell::Cell;

use serde::Deserialize;
use tixology::{MIGRATION_V1, Node, validate_id};
use wasm_bindgen::prelude::*;
use worker::*;

#[cfg(feature = "storage-probe")]
mod probe;

#[event(fetch)]
async fn fetch(request: Request, env: Env, _ctx: Context) -> Result<Response> {
    if !env
        .var("TIXOLOGY_LOCAL_SPIKE")
        .is_ok_and(|value| value.to_string() == "1")
        || !matches!(
            request.url()?.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]")
        )
    {
        return Response::error("Not found", 404);
    }

    let path = request.path();
    let (project, _) = match route(&path, request.method()) {
        Some(route) => route,
        None => return Response::error("Not found", 404),
    };
    if validate_id(project).is_err() {
        return Response::error("Invalid project ID", 400);
    }

    let namespace = env.durable_object("PROJECTS")?;
    namespace
        .id_from_name(project)?
        .get_stub()?
        .fetch_with_request(request)
        .await
}

enum Operation<'a> {
    Create,
    Read(&'a str),
    #[cfg(feature = "storage-probe")]
    Probe,
}

fn route(path: &str, method: Method) -> Option<(&str, Operation<'_>)> {
    let mut segments = path.strip_prefix("/projects/")?.split('/');
    let project = segments.next()?;
    let operation = match (method, segments.next()?, segments.next()) {
        (Method::Post, "nodes", None) => Operation::Create,
        (Method::Get, "nodes", Some(id)) => Operation::Read(id),
        #[cfg(feature = "storage-probe")]
        (Method::Get, "_storage-probe", None) => Operation::Probe,
        _ => return None,
    };
    segments.next().is_none().then_some((project, operation))
}

#[durable_object]
pub struct Project {
    storage: Storage,
    initialized: Cell<bool>,
}

impl DurableObject for Project {
    fn new(state: State, _env: Env) -> Self {
        Self {
            storage: state.storage(),
            initialized: Cell::new(false),
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let path = request.path();
        let Some((_, operation)) = route(&path, request.method()) else {
            return Response::error("Not found", 404);
        };
        let sql = self.storage.sql();
        match operation {
            Operation::Create => {
                let node: Node = match request.json().await {
                    Ok(node) => node,
                    Err(_) => return Response::error("Invalid node JSON", 400),
                };
                if let Err(error) = node.validate() {
                    return Response::error(error.to_string(), 400);
                }
                self.initialize(&sql)?;
                let inserted = sql
                    .exec(
                        "INSERT INTO nodes (id, path, title) VALUES (?, ?, ?) \
                         ON CONFLICT DO NOTHING RETURNING id, path, title",
                        vec![node.id.into(), node.path.into(), node.title.into()],
                    )?
                    .to_array::<Node>()?;
                match inserted.first() {
                    Some(node) => Ok(Response::from_json(node)?.with_status(201)),
                    None => Response::error("Node ID or path already exists", 409),
                }
            }
            Operation::Read(id) => {
                if validate_id(id).is_err() {
                    return Response::error("Invalid node ID", 400);
                }
                self.initialize(&sql)?;
                let rows = sql
                    .exec(
                        "SELECT id, path, title FROM nodes WHERE id = ?",
                        vec![id.into()],
                    )?
                    .to_array::<Node>()?;
                match rows.first() {
                    Some(node) => Response::from_json(node),
                    None => Response::error("Node not found", 404),
                }
            }
            #[cfg(feature = "storage-probe")]
            Operation::Probe => {
                self.initialize(&sql)?;
                match probe::run(&self.storage, &sql) {
                    Ok(response) => Ok(response),
                    Err(error) => Response::error(error.to_string(), 500),
                }
            }
        }
    }
}

#[derive(Deserialize)]
struct Migration {
    version: u32,
}

impl Project {
    fn initialize(&self, sql: &SqlStorage) -> Result<()> {
        if self.initialized.get() {
            return Ok(());
        }

        transaction_sync(&self.storage, || {
            sql.exec(
                "CREATE TABLE IF NOT EXISTS tixology_schema (version INTEGER PRIMARY KEY)",
                None,
            )?;
            let versions = sql
                .exec("SELECT version FROM tixology_schema", None)?
                .to_array::<Migration>()?;
            match versions.as_slice() {
                [] => {
                    sql.exec(MIGRATION_V1, None)?;
                    sql.exec("INSERT INTO tixology_schema (version) VALUES (1)", None)?;
                }
                [Migration { version: 1 }] => {}
                _ => return Err(Error::from("Unexpected project schema version")),
            }
            Ok(())
        })?;
        self.initialized.set(true);
        Ok(())
    }
}

// workers-rs exposes the async storage transaction API. SQLite's synchronous
// transaction has a separate entry point that rolls back when the callback throws.
#[wasm_bindgen]
extern "C" {
    type SqliteDurableStorage;

    #[wasm_bindgen(method, catch, js_name = transactionSync)]
    fn transaction_sync_raw(
        this: &SqliteDurableStorage,
        callback: &js_sys::Function,
    ) -> std::result::Result<(), JsValue>;
}

fn transaction_sync(storage: &Storage, action: impl Fn() -> Result<()>) -> Result<()> {
    let callback = || action().map_err(JsValue::from);
    let callback = ScopedClosure::borrow_assert_unwind_safe(&callback);
    storage
        .as_raw()
        .unchecked_ref::<SqliteDurableStorage>()
        .transaction_sync_raw(callback.as_ref().unchecked_ref())
        .map_err(Error::from)
}
