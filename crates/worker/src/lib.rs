use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tixology::{MIGRATION_V1, validate_id};
use tixology_domain::{
    Db, Failure, MIGRATION_V2, MIGRATION_V3, dispatch, next_deadline, parse_root_recipient,
    reap_expired,
};
use wasm_bindgen::prelude::*;
use worker::*;

#[cfg(feature = "storage-probe")]
mod probe;

#[derive(Serialize, Deserialize)]
struct AuthenticatedRequest {
    project: String,
    method: String,
    route: String,
    body: Vec<u8>,
    principal: String,
    event_id: String,
    valid_until: i64,
    operator: String,
    #[cfg(feature = "storage-probe")]
    probe: bool,
    #[cfg(feature = "storage-probe")]
    fail_alarm: bool,
}

#[event(fetch)]
async fn fetch(mut request: Request, env: Env, _ctx: Context) -> Result<Response> {
    let config = |key| {
        env.var(key)
            .ok()
            .map(|value| value.to_string())
            .filter(|value| !value.is_empty())
    };
    let (Some(origin), Some(operator), Some(header)) = (
        config("TIXOLOGY_ORIGIN"),
        config("TIXOLOGY_OPERATOR"),
        request.headers().get("authorization")?,
    ) else {
        return error_response("unauthorized", 401);
    };

    let parsed_origin = Url::parse(&origin).ok();
    if !parsed_origin.is_some_and(|url| {
        matches!(url.scheme(), "http" | "https")
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !origin.ends_with('/')
    }) {
        return error_response("unauthorized", 401);
    }

    let request_url = request.inner().url();
    let target = request_url
        .split_once("://")
        .and_then(|(_, authority_and_target)| authority_and_target.split_once('/'))
        .map(|(_, target)| format!("/{target}"))
        .ok_or_else(|| Error::from("Missing request target"))?;
    let method = request.method().to_string();
    let mut body = Vec::new();
    if request.inner().body().is_some() {
        let mut stream = request.stream()?;
        while let Some(chunk) = stream.next().await {
            let Ok(chunk) = chunk else {
                return error_response("invalid request body", 400);
            };
            if chunk.len() > 64 * 1024 - body.len() {
                return error_response("request body too large", 413);
            }
            body.extend(chunk);
        }
    }
    let now = unix_seconds();
    let Ok(verified) =
        tixology_identity::verify(&header, &format!("{origin}{target}"), &method, &body, now)
    else {
        return error_response("unauthorized", 401);
    };

    let Some((project, route)) = target
        .strip_prefix("/projects/")
        .and_then(|rest| rest.split_once('/'))
    else {
        return Response::error("Not found", 404);
    };
    if validate_id(project).is_err() {
        return Response::error("Invalid project ID", 400);
    }

    // This envelope is sent only through the private PROJECTS binding.
    #[cfg(feature = "storage-probe")]
    let probe = config("TIXOLOGY_LOCAL_SPIKE").as_deref() == Some("1")
        && matches!(
            request.url()?.host_str(),
            Some("127.0.0.1" | "localhost" | "[::1]")
        )
        && verified.principal == operator;
    let payload = AuthenticatedRequest {
        project: project.to_owned(),
        method,
        route: format!("/{route}"),
        body,
        #[cfg(feature = "storage-probe")]
        probe,
        #[cfg(feature = "storage-probe")]
        fail_alarm: probe
            && request
                .headers()
                .get("x-tixology-test-fail-alarm")?
                .as_deref()
                == Some("1"),
        principal: verified.principal,
        event_id: verified.event_id,
        valid_until: verified.valid_until,
        operator,
    };
    let mut init = RequestInit::new();
    init.with_method(Method::Post)
        .with_body(Some(JsValue::from_str(&serde_json::to_string(&payload)?)));
    let internal = Request::new_with_init("https://project.internal/", &init)?;
    env.durable_object("PROJECTS")?
        .id_from_name(project)?
        .get_stub()?
        .fetch_with_request(internal)
        .await
}

fn error_response(message: &str, status: u16) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"error": message}))?.with_status(status))
}

#[durable_object]
pub struct Project {
    storage: Rc<Storage>,
    initialized: Cell<bool>,
}

impl DurableObject for Project {
    fn new(state: State, _env: Env) -> Self {
        Self {
            storage: Rc::new(state.storage()),
            initialized: Cell::new(false),
        }
    }

    async fn fetch(&self, mut request: Request) -> Result<Response> {
        let input: AuthenticatedRequest = request.json().await?;
        let now = unix_seconds();
        if now > input.valid_until {
            return error_response("authentication event expired", 401);
        }
        let sql = self.storage.sql();
        if !self.initialized.get()
            && sql
                .exec(
                    "SELECT name FROM sqlite_schema WHERE name = 'tixology_schema'",
                    None,
                )?
                .count()
                == 0
        {
            let bootstrap = input.method == "POST"
                && input.route.split('?').next() == Some("/bootstrap")
                && input.principal == input.operator;
            if !bootstrap {
                return match input.method.as_str() {
                    "POST" | "PUT" | "PATCH" => error_response("permission denied", 403),
                    _ => error_response("project not found", 404),
                };
            }
            if let Err(failure) = parse_root_recipient(&input.body) {
                return Ok(Response::from_json(&failure.body)?.with_status(failure.status));
            }
        }
        self.initialize(&sql)?;
        #[cfg(feature = "storage-probe")]
        if input.probe && input.method == "GET" && input.route == "/_storage-probe" {
            return probe::run(&self.storage, &sql);
        }
        #[cfg(feature = "storage-probe")]
        let fail_alarm = input.fail_alarm;
        let project = input.project;
        let mut input = tixology_domain::Request {
            method: input.method,
            route: input.route,
            body: input.body,
            principal: input.principal,
            event_id: input.event_id,
            valid_until: input.valid_until,
            now,
            operator: input.operator,
        };
        let result = Rc::new(RefCell::new(None));
        let outcome = Rc::clone(&result);
        let storage = Rc::clone(&self.storage);
        // The SQLite-backed async transaction covers both SQL and alarm writes.
        // A rejected alarm write rolls back the lease and its consumed event.
        let transaction = self
            .storage
            .transaction(move |_| async move {
                input.now = unix_seconds();
                if input.now > input.valid_until {
                    outcome.replace(Some(Ok(error_response(
                        "authentication event expired",
                        401,
                    )?)));
                    return Ok(());
                }
                let db = Sqlite(&sql);
                let reply = match dispatch(&db, &input) {
                    Ok(reply) => reply,
                    Err(failure) => {
                        outcome.replace(Some(Err(failure)));
                        return Err(Error::from("Request rejected"));
                    }
                };
                let export = input
                    .route
                    .split('?')
                    .next()
                    .and_then(|r| r.strip_prefix("/exports/"));
                let response = if let Some(format) = export {
                    let (mime, data) = tixology_ontology::render(format, &project, &reply.body)
                        .map_err(|failure| Error::from(failure.to_string()))?;
                    let mut response = Response::ok(data)?;
                    response.headers_mut().set("Content-Type", &mime)?;
                    response
                } else {
                    Response::from_json(&reply.body)?.with_status(reply.status)
                };
                if input.method != "GET" && export.is_none() {
                    let deadline = next_deadline(&db).map_err(database_error)?;
                    #[cfg(feature = "storage-probe")]
                    let deadline = if fail_alarm { Some(0) } else { deadline };
                    rearm(&storage, deadline).await?;
                }
                outcome.replace(Some(Ok(response)));
                Ok(())
            })
            .await;
        let outcome = result.borrow_mut().take();
        match (transaction, outcome) {
            (Ok(()), Some(Ok(response))) => Ok(response),
            (Err(_), Some(Err(failure))) => {
                Ok(Response::from_json(&failure.body)?.with_status(failure.status))
            }
            (Err(error), _) => Err(error),
            _ => Err(Error::from("Missing transaction result")),
        }
    }

    async fn alarm(&self) -> Result<Response> {
        let sql = self.storage.sql();
        self.initialize(&sql)?;
        let storage = Rc::clone(&self.storage);
        self.storage
            .transaction(move |_| async move {
                let db = Sqlite(&sql);
                reap_expired(&db, unix_seconds()).map_err(database_error)?;
                let deadline = next_deadline(&db).map_err(database_error)?;
                rearm(&storage, deadline).await
            })
            .await?;
        Response::ok("")
    }
}

fn database_error(failure: Failure) -> Error {
    Error::from(failure.body.to_string())
}

struct Sqlite<'a>(&'a SqlStorage);

impl Db for Sqlite<'_> {
    fn query(&self, sql: &str, args: &[Value]) -> std::result::Result<Vec<Value>, String> {
        let args = args
            .iter()
            .map(sql_value)
            .collect::<Result<Vec<_>>>()
            .map_err(|e| e.to_string())?;
        self.0
            .exec(sql, args)
            .and_then(|cursor| cursor.to_array())
            .map_err(|e| e.to_string())
    }
}

fn sql_value(value: &Value) -> Result<SqlStorageValue> {
    match value {
        Value::Null => Ok(SqlStorageValue::Null),
        Value::Bool(value) => Ok(i32::from(*value).into()),
        Value::Number(number) if number.is_i64() => {
            SqlStorageValue::try_from_i64(number.as_i64().unwrap())
        }
        Value::Number(number) if number.is_f64() => Ok(number.as_f64().unwrap().into()),
        Value::String(value) => Ok(value.as_str().into()),
        _ => Err(Error::from("Unsupported SQLite parameter")),
    }
}

#[derive(Deserialize)]
struct Migration {
    version: u32,
}

fn unix_seconds() -> i64 {
    (js_sys::Date::now() / 1000.0) as i64
}

async fn rearm(storage: &Storage, deadline: Option<i64>) -> Result<()> {
    match deadline {
        Some(deadline) => {
            let date = js_sys::Date::new(&JsValue::from_f64(deadline as f64 * 1000.0));
            storage.set_alarm(ScheduledTime::new(date)).await
        }
        None => storage.delete_alarm().await,
    }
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
            let version = match versions.as_slice() {
                [] => {
                    sql.exec(MIGRATION_V1, None)?;
                    sql.exec("INSERT INTO tixology_schema (version) VALUES (1)", None)?;
                    1
                }
                [
                    Migration {
                        version: version @ (1 | 2),
                    },
                ] => *version,
                [Migration { version: 3 }] => return Ok(()),
                _ => return Err(Error::from("Unexpected project schema version")),
            };
            if version < 2 {
                sql.exec(MIGRATION_V2, None)?;
            }
            sql.exec(MIGRATION_V3, None)?;
            sql.exec("UPDATE tixology_schema SET version = 3", None)?;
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
