use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

struct Server {
    child: Child,
    address: String,
}

impl Server {
    fn start(dir: &Path) -> Self {
        Self::start_configured(dir, None, None)
    }

    fn start_with_jwt(dir: &Path, jwt: Option<Value>) -> Self {
        Self::start_configured(dir, jwt, None)
    }

    fn start_configured(dir: &Path, jwt: Option<Value>, cold_root: Option<&str>) -> Self {
        let (child, address) = Self::launch(dir, jwt, cold_root);
        let server = Self { child, address };
        assert!(
            server.address.starts_with("127.0.0.1:"),
            "{}",
            server.address
        );
        server
    }

    fn launch(dir: &Path, jwt: Option<Value>, cold_root: Option<&str>) -> (Child, String) {
        let mut command = Self::command(dir);
        if let Some(jwt) = jwt {
            command.env("TIXOLOGY_JWT_CONFIG", jwt.to_string());
        }
        if let Some(cold_root) = cold_root {
            command.env("TIXOLOGY_COLD_ROOT", cold_root);
        }
        let mut child = command.spawn().unwrap();
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        (child, address.trim().to_owned())
    }

    fn command(dir: &Path) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tixology-native"));
        command
            .arg("--db-dir")
            .arg(dir)
            .args(["--port", "0"])
            .env("TIXOLOGY_OPERATOR", OPERATOR)
            .env_remove("TIXOLOGY_ORIGIN")
            .env_remove("TIXOLOGY_JWT_CONFIG")
            .env_remove("TIXOLOGY_COLD_ROOT")
            .env_remove("TIXOLOGY_FEDERATED_AUTH_CONFIG")
            .env_remove("TIXOLOGY_X509_CONFIG")
            .env_remove("TIXOLOGY_LOCAL_CI_ARCHIVE_DIR")
            .stdout(Stdio::piped());
        command
    }

    fn request(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        self.request_as(SECRET, method, path, body)
    }

    fn request_as(&self, secret: &str, method: &str, path: &str, body: &str) -> (u16, String) {
        let header = self.sign_as(secret, method, path, body);
        self.send(method, path, body, &format!("Authorization: {header}\r\n"))
    }

    fn sign(&self, method: &str, path: &str, body: &str) -> String {
        self.sign_as(SECRET, method, path, body)
    }

    fn sign_as(&self, secret: &str, method: &str, path: &str, body: &str) -> String {
        static NONCE: AtomicU64 = AtomicU64::new(0);
        tixology_identity::sign(
            secret,
            &format!("http://{}{path}", self.address),
            method,
            body.as_bytes(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs() as i64,
            &NONCE.fetch_add(1, Ordering::Relaxed).to_string(),
        )
        .unwrap()
    }

    fn send(&self, method: &str, path: &str, body: &str, headers: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}",
            self.address,
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        let status = headers.split_whitespace().nth(1).unwrap().parse().unwrap();
        (status, body.to_owned())
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const SECRET: &str = "0000000000000000000000000000000000000000000000000000000000000001";
const OPERATOR: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
const NODE: &str = r#"{"id":"n1","path":"/task/parser/","title":"Café parser"}"#;

fn bootstrap(server: &Server, project: &str) {
    let (status, body) = server.request(
        "POST",
        &format!("/projects/{project}/bootstrap"),
        &json!({"recipient": OPERATOR}).to_string(),
    );
    assert_eq!(status, 201, "{body}");
}

fn node_fields(body: &str) -> Value {
    let value: Value = serde_json::from_str(body).unwrap();
    json!({"id": value["id"], "path": value["path"], "title": value["title"]})
}

fn database_files(dir: &Path) -> Vec<PathBuf> {
    dir.read_dir()
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "sqlite3")
        })
        .collect()
}

#[test]
fn cold_mode_rejects_legacy_bootstrap_without_allocating_storage() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start_configured(dir.path(), None, Some(OPERATOR));
    let (status, body) = server.request(
        "POST",
        "/projects/legacy/bootstrap",
        &json!({"recipient": OPERATOR}).to_string(),
    );
    assert_eq!(status, 403, "{body}");
    assert_eq!(
        database_files(dir.path()),
        [dir.path().join("deployment-authority.sqlite3")]
    );
}

fn cold_project(dir: &Path) -> (Server, String) {
    let server = Server::start_configured(dir, None, Some(OPERATOR));
    let epoch_secret = format!("{:064x}", 2);
    let recipient = tixology_identity::public_key(&epoch_secret).unwrap();
    let (status, body) = server.request(
        "POST",
        "/v1/deployment/epochs",
        &json!({"id": "epoch", "recipient": recipient}).to_string(),
    );
    assert_eq!(status, 201, "{body}");
    let (status, body) = server.request_as(&epoch_secret, "POST", "/projects/alpha/bootstrap", "");
    assert_eq!(status, 201, "{body}");
    (server, epoch_secret)
}

#[test]
fn concurrent_deployment_role_revocations_keep_a_superuser() {
    let directory = tempfile::tempdir().unwrap();
    let server = Server::start_configured(directory.path(), None, Some(OPERATOR));
    for (id, key) in [("primary", 2), ("recovery", 3)] {
        let recipient = tixology_identity::public_key(&format!("{key:064x}")).unwrap();
        let (status, body) = server.request(
            "POST",
            "/v1/deployment/roles",
            &json!({"id":id,"recipient":recipient,"role":"deployment-superuser"}).to_string(),
        );
        assert_eq!(status, 201, "{body}");
    }
    let mut statuses = std::thread::scope(|scope| {
        let revoke =
            |id| server.request("POST", &format!("/v1/deployment/grants/{id}/revoke"), "{}");
        let first = scope.spawn(move || revoke("primary"));
        let second = scope.spawn(move || revoke("recovery"));
        [first.join().unwrap().0, second.join().unwrap().0]
    });
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 409]);

    let ledger = Connection::open(directory.path().join("deployment-authority.sqlite3")).unwrap();
    let mut audit = ledger
        .prepare("SELECT action FROM deployment_role_audit ORDER BY rowid")
        .unwrap();
    let actions = audit
        .query_map([], |row| row.get::<_, String>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(actions, ["bootstrap", "recover"]);
    let revocations: i64 = ledger
        .query_row(
            "SELECT count(*) FROM deployment_grant_revocations",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(revocations, 1);
}

#[test]
fn cold_authority_outage_blocks_cached_project_permissions_until_restored() {
    let dir = tempfile::tempdir().unwrap();
    let (server, epoch_secret) = cold_project(dir.path());
    let (status, body) = server.request_as(&epoch_secret, "POST", "/projects/alpha/nodes", NODE);
    assert_eq!(status, 201, "{body}");

    let read = || server.request_as(&epoch_secret, "GET", "/projects/alpha/nodes/n1", "");
    let ledger = dir.path().join("deployment-authority.sqlite3");
    let unavailable = dir.path().join("deployment-authority.offline");
    std::fs::rename(&ledger, &unavailable).unwrap();
    assert_eq!(read().0, 503);
    assert_eq!(server.send("GET", "/v1/deployment", "", "").0, 503);
    assert!(!ledger.exists());

    std::fs::rename(&unavailable, &ledger).unwrap();
    let (status, body) = read();
    assert_eq!(status, 200, "{body}");
    assert_eq!(node_fields(&body), node_fields(NODE));
}

#[test]
fn startup_rejects_a_missing_ledger_after_cold_permissions_were_projected() {
    let dir = tempfile::tempdir().unwrap();
    let (server, _) = cold_project(dir.path());
    drop(server);

    std::fs::remove_file(dir.path().join("deployment-authority.sqlite3")).unwrap();
    let (mut child, address) = Server::launch(dir.path(), None, Some(OPERATOR));
    if !address.is_empty() {
        child.kill().unwrap();
    }
    assert!(!child.wait().unwrap().success());
    assert!(address.is_empty(), "server unexpectedly bound {address}");
    assert!(!dir.path().join("deployment-authority.sqlite3").exists());
}

#[test]
fn revoked_request_persists_authority_projection_and_releases_its_lease() {
    let dir = tempfile::tempdir().unwrap();
    let (server, epoch_secret) = cold_project(dir.path());
    let (status, body) = server.request_as(&epoch_secret, "POST", "/projects/alpha/nodes", NODE);
    assert_eq!(status, 201, "{body}");
    let (status, body) = server.request_as(
        &epoch_secret,
        "POST",
        "/projects/alpha/tasks/n1/claim",
        r#"{"lease_seconds":60}"#,
    );
    assert_eq!(status, 200, "{body}");

    let recipient = tixology_identity::public_key(&epoch_secret).unwrap();
    let (status, body) = server.request(
        "POST",
        &format!("/v1/deployment/keys/{recipient}/revoke"),
        "",
    );
    assert_eq!(status, 200, "{body}");
    let (status, body) = server.request_as(&epoch_secret, "GET", "/projects/alpha/nodes/n1", "");
    assert_eq!(status, 403, "{body}");
    let db = database_files(dir.path())
        .into_iter()
        .find(|path| path.file_name().unwrap() != "deployment-authority.sqlite3")
        .unwrap();
    let count: i64 = Connection::open(db)
        .unwrap()
        .query_row(
            "SELECT COUNT(*) FROM task_leases WHERE task_id = 'n1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
}

#[test]
fn cold_projection_catches_up_before_serving_a_local_grant() {
    let dir = tempfile::tempdir().unwrap();
    let (server, epoch) = cold_project(dir.path());
    let (status, body) = server.request_as(&epoch, "POST", "/projects/alpha/bootstrap", "");
    assert_eq!(status, 201, "{body}");
    let root = serde_json::from_str::<Value>(&body).unwrap()["grants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|grant| grant["tree"] == "task")
        .unwrap()["id"]
        .clone();
    let reader = format!("{:064x}", 3);
    let public = tixology_identity::public_key(&reader).unwrap();
    let (status, body) = server.request_as(
        &epoch,
        "POST",
        "/projects/alpha/grants",
        &json!({"id":"reader","parent_id":root,"recipient":public,"branch":"/task/",
            "actions":["read"]})
        .to_string(),
    );
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        server
            .request_as(&epoch, "POST", "/projects/alpha/nodes", NODE)
            .0,
        201
    );
    let read = || {
        server
            .request_as(&reader, "GET", "/projects/alpha/nodes/n1", "")
            .0
    };
    assert_eq!(read(), 200);
    let ledger = Connection::open(dir.path().join("deployment-authority.sqlite3")).unwrap();
    ledger
        .execute_batch(
            "BEGIN IMMEDIATE;
         WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n < 512)
         INSERT INTO deployment_revisions
         SELECT version+n, lower(hex(randomblob(32))) FROM deployment_version, numbers;
         INSERT INTO deployment_revocations
         SELECT printf('%064x', version+10000), 1, version FROM deployment_revisions
         WHERE version > (SELECT version FROM deployment_version);
         UPDATE deployment_version SET version=version+512;
         COMMIT;",
        )
        .unwrap();
    assert_eq!(
        server
            .request("POST", &format!("/v1/deployment/keys/{public}/revoke"), "")
            .0,
        200
    );
    assert_eq!(read(), 503);
    let revision: String = ledger
        .query_row(
            "SELECT revision FROM deployment_revisions ORDER BY version DESC LIMIT 1",
            [],
            |row| row.get(0),
        )
        .unwrap();
    ledger
        .execute(
            "UPDATE deployment_revisions SET revision = lower(hex(randomblob(32)))
         WHERE version = (SELECT version FROM deployment_version)",
            [],
        )
        .unwrap();
    assert_eq!(read(), 409);
    ledger
        .execute(
            "UPDATE deployment_revisions SET revision = ?1
         WHERE version = (SELECT version FROM deployment_version)",
            [&revision],
        )
        .unwrap();
    assert_eq!(read(), 403);
    let bootstrap = || {
        server
            .request_as(&epoch, "POST", "/projects/new/bootstrap", "")
            .0
    };
    assert_eq!(bootstrap(), 503);
    assert_eq!(bootstrap(), 201);
}

#[test]
fn node_survives_a_server_process_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    let (status, body) = server.request("POST", "/projects/alpha/nodes", NODE);
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        node_fields(&body),
        json!({
            "id": "n1", "path": "/task/parser/", "title": "Café parser"
        })
    );
    drop(server);

    let server = Server::start(dir.path());
    let (status, body) = server.request("GET", "/projects/alpha/nodes/n1", "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        node_fields(&body),
        json!({
            "id": "n1", "path": "/task/parser/", "title": "Café parser"
        })
    );
}

#[test]
fn project_database_names_preserve_case_and_reject_invalid_ids() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "Alpha");
    assert_eq!(server.request("POST", "/projects/Alpha/nodes", NODE).0, 201);
    assert_eq!(server.request("GET", "/projects/alpha/nodes/n1", "").0, 404);
    bootstrap(&server, "alpha");
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    assert_eq!(
        server.request("POST", "/projects/bad.name/nodes", NODE).0,
        400
    );
    assert_eq!(database_files(dir.path()).len(), 2);
}

#[test]
fn invalid_and_duplicate_nodes_return_client_errors() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    let route = "/projects/alpha/nodes";
    assert_eq!(server.request("POST", route, "{").0, 400);
    assert_eq!(
        server
            .request(
                "POST",
                route,
                r#"{"id":"n1","path":"/task/../","title":"Title"}"#
            )
            .0,
        400
    );
    assert_eq!(server.request("POST", route, NODE).0, 201);
    assert_eq!(server.request("POST", route, NODE).0, 409);
    let duplicate_path = r#"{"id":"n2","path":"/task/parser/","title":"Other parser"}"#;
    assert_eq!(server.request("POST", route, duplicate_path).0, 409);
    assert_eq!(
        server.request("GET", "/projects/alpha/nodes/missing", "").0,
        404
    );
}

#[test]
fn migration_installs_saved_schema_with_fts_and_foreign_keys() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    let connection = Connection::open(&database_files(dir.path())[0]).unwrap();
    let version: i32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version as usize, tixology_domain::MIGRATIONS.len());
    connection
        .execute_batch(
            "CREATE TRIGGER check_connection AFTER INSERT ON nodes BEGIN
         INSERT INTO edges(from_id, to_id, kind) VALUES (new.id, 'absent', 'references'); END;",
        )
        .unwrap();
    let other = r#"{"id":"n2","path":"/task/other/","title":"Other"}"#;
    assert_eq!(
        server.request("POST", "/projects/alpha/nodes", other).0,
        500
    );
    assert_eq!(server.request("GET", "/projects/alpha/nodes/n2", "").0, 404);
    connection
        .execute("INSERT INTO node_fts (title) VALUES ('Café')", [])
        .unwrap();
    let matches: i32 = connection
        .query_row(
            "SELECT count(*) FROM node_fts WHERE node_fts MATCH 'cafe'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(matches, 1);
}

fn legacy_database(dir: &Path) -> Connection {
    use sha2::{Digest, Sha256};

    let digest: String = Sha256::digest("alpha")
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let project = format!("{digest}.sqlite3");
    let connection = Connection::open(dir.join(project)).unwrap();
    connection.execute_batch(tixology::MIGRATION_V1).unwrap();
    connection
        .execute_batch(
            "PRAGMA user_version = 1;
             INSERT INTO nodes (id, path, title) VALUES
               ('v1', '/task/legacy/', 'Legacy task'),
               ('v1-spec', '/spec/legacy/', 'Legacy specification');
             INSERT INTO edges (from_id, to_id) VALUES ('v1', 'v1-spec');",
        )
        .unwrap();
    connection
}

#[test]
fn migration_keeps_phase_one_nodes_and_edges() {
    let dir = tempfile::tempdir().unwrap();
    let connection = legacy_database(dir.path());
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    let (status, body) = server.request("GET", "/projects/alpha/nodes/v1", "");
    assert_eq!(status, 200, "{body}");
    let node: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(node["title"], "Legacy task");
    assert_eq!(node["version"], 1);
    assert!(node["document"].is_null());
    let kind: String = connection
        .query_row("SELECT kind FROM edges WHERE from_id = 'v1'", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(kind, "references");
}

#[test]
fn failed_migration_rolls_back_its_ddl_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let connection = legacy_database(dir.path());
    let server = Server::start(dir.path());
    connection
        .execute_batch("CREATE TABLE grants (conflict TEXT);")
        .unwrap();

    assert_eq!(
        server
            .request(
                "POST",
                "/projects/alpha/bootstrap",
                &json!({"recipient": OPERATOR}).to_string()
            )
            .0,
        500
    );
    let version: i32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 1);
    let new_columns: i32 = connection
        .query_row(
            "SELECT count(*) FROM pragma_table_info('nodes') WHERE name IN ('version', 'document')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(new_columns, 0);
    let edges: i32 = connection
        .query_row(
            "SELECT count(*) FROM edges WHERE from_id = 'v1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(edges, 1);
}

#[test]
fn bundled_sqlite_supports_strict_returning_and_json() {
    let connection = Connection::open_in_memory().unwrap();
    println!("SQLite {}", rusqlite::version());
    connection
        .execute_batch("CREATE TABLE probe (id INTEGER PRIMARY KEY, payload TEXT NOT NULL) STRICT")
        .unwrap();
    assert!(
        connection
            .execute("INSERT INTO probe VALUES ('bad', 'payload')", [])
            .is_err()
    );
    let value: i32 = connection.query_row(
        r#"INSERT INTO probe (payload) VALUES ('{"value":4}') RETURNING json_extract(payload, '$.value')"#,
        [],
        |row| row.get(0)
    ).unwrap();
    assert_eq!(value, 4);
}

#[test]
fn unsigned_requests_cannot_create_project_databases() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    assert_eq!(
        server.send("POST", "/projects/alpha/nodes", NODE, "").0,
        401
    );
    assert!(database_files(dir.path()).is_empty());
}

#[test]
fn validates_exact_query_and_ignores_forwarded_origin() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let target = "/projects/alpha/bootstrap?mode=1";
    let body = json!({"recipient": OPERATOR}).to_string();
    let auth = server.sign("POST", target, &body);
    let headers = format!("Authorization: {auth}\r\nX-Forwarded-Host: malicious.example\r\n");
    assert_eq!(
        server
            .send("POST", "/projects/alpha/bootstrap?mode=2", &body, &headers)
            .0,
        401
    );

    let target = "/projects/alpha/bootstrap";
    let auth = server.sign("POST", target, &body);
    let headers = format!("Authorization: {auth}\r\nX-Forwarded-Host: ignored.example\r\n");
    assert_eq!(server.send("POST", target, &body, &headers).0, 201);
}

#[test]
fn request_body_is_bounded_before_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let body = "x".repeat(64 * 1024 + 1);
    assert_eq!(
        server.request("POST", "/projects/alpha/bootstrap", &body).0,
        413
    );
    assert!(database_files(dir.path()).is_empty());
}

#[test]
fn signed_requests_to_unknown_projects_do_not_create_database_files() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    assert_eq!(server.request("GET", "/projects/alpha/nodes/n1", "").0, 404);
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 403);
    assert!(database_files(dir.path()).is_empty());
}

#[test]
fn rejects_signed_dot_segments_and_accepts_query_escapes() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    for target in [
        "/projects/alpha/./nodes/n1",
        "/projects/alpha/nodes/../nodes/n1",
        "/projects/alpha/%2E/nodes/n1",
        "/projects/alpha/nodes/.%2e/nodes/n1",
    ] {
        assert_eq!(server.request("GET", target, "").0, 401, "{target}");
    }
    assert_eq!(
        server
            .request("GET", "/projects/alpha/nodes/n1?ref=a%2Fb", "")
            .0,
        200
    );
}

#[test]
fn malformed_bootstrap_does_not_create_a_database_file() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    for body in ["{", r#"{"recipient":"invalid"}"#] {
        assert_eq!(
            server.request("POST", "/projects/alpha/bootstrap", body).0,
            400
        );
        assert!(database_files(dir.path()).is_empty());
    }
}

#[test]
fn malformed_chunked_body_is_a_bad_request() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let route = "/projects/alpha/bootstrap";
    let auth = server.sign("POST", route, "");
    let mut stream = TcpStream::connect(&server.address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "POST {route} HTTP/1.1\r\nHost: {}\r\nAuthorization: {auth}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\ninvalid\r\n",
        server.address,
    ).unwrap();
    let mut status_line = String::new();
    BufReader::new(stream).read_line(&mut status_line).unwrap();
    assert!(status_line.starts_with("HTTP/1.1 400 "), "{status_line}");
}

#[test]
fn task_leases_expire_without_http_traffic() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    let (status, body) = server.request(
        "POST",
        "/projects/alpha/tasks/n1/claim",
        r#"{"lease_seconds":1}"#,
    );
    assert_eq!(status, 200, "{body}");

    let connection = Connection::open(&database_files(dir.path())[0]).unwrap();
    assert_reaped(&connection);
}

#[test]
fn failed_task_migration_rolls_back_new_tables() {
    let dir = tempfile::tempdir().unwrap();
    let connection = legacy_database(dir.path());
    connection
        .execute_batch(tixology_domain::MIGRATION_V2)
        .unwrap();
    connection
        .execute_batch("PRAGMA user_version = 2; CREATE TABLE task_handoffs (conflict TEXT);")
        .unwrap();
    let server = Server::start(dir.path());
    assert_eq!(
        server
            .request(
                "POST",
                "/projects/alpha/bootstrap",
                &json!({"recipient": OPERATOR}).to_string(),
            )
            .0,
        500
    );
    let version: i32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 2);
    let tables: i32 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name IN ('task_state', 'task_leases')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0);
}

#[test]
fn startup_scan_recovers_persisted_leases_without_http_traffic() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    let (status, body) = server.request(
        "POST",
        "/projects/alpha/tasks/n1/claim",
        r#"{"lease_seconds":60}"#,
    );
    assert_eq!(status, 200, "{body}");
    drop(server);

    let connection = Connection::open(&database_files(dir.path())[0]).unwrap();
    let updated = connection
        .execute("UPDATE task_leases SET expires_at = unixepoch() - 1", [])
        .unwrap();
    assert_eq!(updated, 1);
    let _server = Server::start(dir.path());
    assert_reaped(&connection);
}

fn assert_reaped(connection: &Connection) {
    connection.busy_timeout(Duration::from_secs(1)).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let leases: i64 = connection
            .query_row("SELECT count(*) FROM task_leases", [], |row| row.get(0))
            .unwrap();
        if leases == 0 {
            break;
        }
        assert!(std::time::Instant::now() < deadline, "lease was not reaped");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn export_reads_the_committed_snapshot_while_a_writer_holds_a_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    let writer = Connection::open(&database_files(dir.path())[0]).unwrap();
    writer
        .execute_batch("BEGIN IMMEDIATE; UPDATE nodes SET title = 'uncommitted';")
        .unwrap();
    let (status, body) = server.request(
        "POST",
        "/projects/alpha/exports/yaml",
        r#"{"mode":"forest"}"#,
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("Café parser"));
    assert!(!body.contains("uncommitted"));
}

#[test]
fn online_backup_restores_nodes_grants_and_the_search_index() {
    let source = tempfile::tempdir().unwrap();
    let restored = tempfile::tempdir().unwrap();
    let snapshots = tempfile::tempdir().unwrap();
    let live = Server::start(source.path());
    assert_eq!(
        live.request(
            "POST",
            "/projects/demo/bootstrap",
            &format!(r#"{{"recipient":"{OPERATOR}"}}"#)
        )
        .0,
        201
    );
    assert_eq!(
        live.request(
            "POST",
            "/projects/demo/nodes",
            r#"{"id":"format","path":"/spec/format/","title":"Delimited text"}"#
        )
        .0,
        201
    );
    let project = database_files(source.path()).remove(0);
    let snapshot = snapshots.path().join("snapshot.sqlite3");
    assert!(
        Command::new("sqlite3")
            .args(["-bail", "-cmd", ".timeout 5000"])
            .arg(&project)
            .arg(format!(".backup '{}'", snapshot.display()))
            .status()
            .unwrap()
            .success()
    );
    assert_eq!(
        live.request(
            "POST",
            "/projects/demo/nodes",
            r#"{"id":"later","path":"/spec/later/","title":"Later"}"#
        )
        .0,
        201
    );
    let destination = restored.path().join(project.file_name().unwrap());
    assert!(
        Command::new("sqlite3")
            .arg("-bail")
            .arg(&destination)
            .arg(format!(".restore '{}'", snapshot.display()))
            .status()
            .unwrap()
            .success()
    );
    let copy = Server::start(restored.path());
    assert_eq!(
        copy.request("GET", "/projects/demo/nodes/format", "").0,
        200
    );
    assert_eq!(copy.request("GET", "/projects/demo/nodes/later", "").0, 404);
    let (status, body) = copy.request("POST", "/projects/demo/search", r#"{"query":"delimited"}"#);
    assert_eq!(status, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap()[0]["id"],
        "format"
    );
}

const JWT_ISSUER: &str = "https://issuer.example";
const JWT_AUDIENCE: &str = "urn:tixology:native-test";

fn jwt_key(private: u8) -> SigningKey {
    let mut bytes = [0; 32];
    bytes[31] = private;
    SigningKey::from_slice(&bytes).unwrap()
}

fn jwt_jwk(key: &SigningKey) -> Value {
    let point = key.verifying_key().to_encoded_point(false);
    json!({"crv":"P-256","kty":"EC","x":B64.encode(point.x().unwrap()),"y":B64.encode(point.y().unwrap())})
}

fn jwt_server(dir: &Path) -> Server {
    let mut jwk = jwt_jwk(&jwt_key(1));
    jwk["kid"] = json!("fixture");
    let server = Server::start_with_jwt(
        dir,
        Some(json!({"issuer":JWT_ISSUER,"audience":JWT_AUDIENCE,"jwks":{"keys":[jwk]}})),
    );
    let recipient = tixology_identity::jwt_principal(JWT_ISSUER, "native-test", "alpha");
    assert_eq!(
        server
            .request(
                "POST",
                "/projects/alpha/bootstrap",
                &json!({"recipient":recipient}).to_string()
            )
            .0,
        201,
    );
    server
}

fn jwt_token(now: i64, expires: i64, bound: bool) -> String {
    let header = json!({"typ":"at+jwt","alg":"ES256","kid":"fixture"});
    let mut claims =
        json!({"iss":JWT_ISSUER,"aud":JWT_AUDIENCE,"sub":"native-test","iat":now,"exp":expires});
    if bound {
        let proof = jwt_jwk(&jwt_key(2));
        claims["cnf"] = json!({"jkt":B64.encode(Sha256::digest(proof.to_string()))});
    }
    let input = format!(
        "{}.{}",
        B64.encode(header.to_string()),
        B64.encode(claims.to_string())
    );
    let sig: Signature = jwt_key(1).sign(input.as_bytes());
    format!("{input}.{}", B64.encode(sig.to_bytes()))
}

fn epoch_seconds() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn rejects_repeated_authorization_headers() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let path = "/projects/alpha/bootstrap";
    let body = json!({"recipient":OPERATOR}).to_string();
    let auth = server.sign("POST", path, &body);
    let duplicate = format!("Authorization: {auth}\r\nAuthorization: invalid\r\n");
    assert_eq!(server.send("POST", path, &body, &duplicate).0, 401);
    assert_eq!(
        server
            .send("POST", path, &body, &format!("Authorization: {auth}\r\n"))
            .0,
        201
    );
}

#[test]
fn rejects_repeated_dpop_proof_headers() {
    let dir = tempfile::tempdir().unwrap();
    let server = jwt_server(dir.path());
    let path = "/projects/alpha/nodes";
    let now = epoch_seconds();
    let token = jwt_token(now, now + 30, true);
    let proof = tixology_identity::sign_dpop(
        &format!("{:064x}", 2),
        &token,
        "POST",
        &format!("http://{}{path}", server.address),
        NODE.as_bytes(),
        now,
        "test-proof",
    )
    .unwrap();
    let headers = format!("Authorization: DPoP {token}\r\nDPoP: {proof}\r\n");
    let duplicate = format!("{headers}DPoP: invalid\r\n");
    assert_eq!(server.send("POST", path, NODE, &duplicate).0, 401);
    assert_eq!(server.send("POST", path, NODE, &headers).0, 201);
}

#[test]
fn idle_jwt_watch_closes_when_its_credential_expires() {
    let dir = tempfile::tempdir().unwrap();
    let server = jwt_server(dir.path());
    let now = epoch_seconds();
    let expires = now + 3;
    let token = jwt_token(now, expires, false);
    let mut stream = TcpStream::connect(&server.address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "GET /projects/alpha/watch?branch=/task/ HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
        server.address,
    ).unwrap();
    assert_watch_expires(BufReader::new(stream), expires);
}

fn assert_watch_expires(mut reader: impl BufRead, expires: i64) {
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(line.starts_with("HTTP/1.1 101 "), "{line}");
    loop {
        line.clear();
        assert_ne!(reader.read_line(&mut line).unwrap(), 0);
        if line == "\r\n" {
            break;
        }
    }
    let mut frame = [0; 4];
    reader.read_exact(&mut frame).unwrap();
    let [kind, length, high, low] = frame;
    assert_eq!(kind, 0x88, "expected a complete WebSocket close frame");
    assert!(
        (2..126).contains(&length),
        "expected an unmasked close frame"
    );
    assert_eq!(u16::from_be_bytes([high, low]), 4003);
    assert!(
        epoch_seconds() >= expires,
        "watch closed before its credential expired"
    );
}

#[test]
fn signed_rdf_import_survives_restart_and_exports_as_turtle() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    let route = "/projects/alpha/imports";
    let import = json!({
        "destination": "/spec/imports/",
        "source": "fixture",
        "format": "turtle",
        "content": "<urn:fixture:s> <urn:fixture:p> <urn:fixture:o> ."
    });
    let body = import.to_string();
    let signed = server.sign("POST", route, &body);
    let headers = format!("Authorization: {signed}\r\n");
    let mut modified = import;
    modified["content"] = json!("<urn:changed:s> <urn:fixture:p> <urn:fixture:o> .");
    assert_eq!(
        server
            .send("POST", route, &modified.to_string(), &headers)
            .0,
        401
    );
    let (status, reply) = server.send("POST", route, &body, &headers);
    assert_eq!(status, 200, "{reply}");
    drop(server);

    let server = Server::start(dir.path());
    let (status, reply) = server.request(
        "POST",
        "/projects/alpha/exports/turtle",
        &json!({
            "mode": "import",
            "destination": "/spec/imports/",
            "source": "fixture"
        })
        .to_string(),
    );
    assert_eq!(status, 200, "{reply}");
    assert!(
        reply.contains("<urn:fixture:s> <urn:fixture:p> <urn:fixture:o> ."),
        "{reply}"
    );
}

#[test]
fn imported_beads_fixture_materializes_closed_dependency_chain_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    let body = json!({
        "destination": "/task/imports/",
        "source": "beads-fixture",
        "format": "beads",
        "content": include_str!("../../../qa/fixtures/initial-issues.jsonl")
    })
    .to_string();
    for expected in [
        json!({"created": 7, "updated": 0, "skipped": 0}),
        json!({"created": 0, "updated": 0, "skipped": 7}),
    ] {
        let (status, reply) = server.request("POST", "/projects/alpha/imports", &body);
        assert_eq!(status, 200, "{reply}");
        assert_eq!(serde_json::from_str::<Value>(&reply).unwrap(), expected);
    }
    let (status, reply) = server.request("GET", "/projects/alpha/tasks/ready", "");
    assert_eq!((status, reply.as_str()), (200, "[]"));

    let db = Connection::open(database_files(dir.path()).pop().unwrap()).unwrap();
    let edges: i64 = db
        .query_row(
            "SELECT count(*) FROM edges WHERE kind = 'depends_on'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(edges, 6);
    let completed: Vec<String> = db
        .prepare(
            "SELECT strftime('%Y-%m-%dT%H:%M:%SZ', completed_at, 'unixepoch')
         FROM task_state ORDER BY completed_at",
        )
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut original: Vec<String> = include_str!("../../../qa/fixtures/initial-issues.jsonl")
        .lines()
        .map(|line| {
            serde_json::from_str::<Value>(line).unwrap()["closed_at"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect();
    original.sort();
    assert_eq!(completed, original);
}

#[test]
fn beads_import_rejects_ambiguous_json_identifiers() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    bootstrap(&server, "alpha");
    for content in [
        "  \n\t",
        r#"{"id":"first","id":"second","title":"Ambiguous","status":"open"}"#,
        r#"{"id":"first","title":"Ambiguous","status":"open","dependencies":[{"depends_on_id":"missing","depends_on_id":"other","type":"blocks"}]}"#,
    ] {
        let body = json!({
            "destination": "/task/imports/",
            "source": "ambiguous",
            "format": "beads",
            "content": content
        });
        let (status, reply) = server.request("POST", "/projects/alpha/imports", &body.to_string());
        assert_eq!(status, 400, "{reply}");
    }
}

#[test]
fn unknown_profile_cannot_fall_back_to_legacy_jwt() {
    let dir = tempfile::tempdir().unwrap();
    let server = jwt_server(dir.path());
    let now = epoch_seconds();
    let token = jwt_token(now, now + 30, false);
    let headers = format!("Authorization: Bearer {token}\r\n");
    let path = "/projects/alpha/tasks/ready";
    assert_eq!(server.send("GET", path, "", &headers).0, 200);
    let selected = format!("{headers}Tixology-Auth-Profile: unknown\r\n");
    assert_eq!(server.send("GET", path, "", &selected).0, 401);
    let repeated = format!("{selected}Tixology-Auth-Profile: unknown\r\n");
    assert_eq!(server.send("GET", path, "", &repeated).0, 401);
}

#[test]
fn x509_listener_requires_peer_proof_and_consumes_each_mutation_once() {
    use rcgen::{
        BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa,
        KeyPair, KeyUsagePurpose, SanType,
    };
    use rustls::{
        ClientConfig, ClientConnection, RootCertStore, StreamOwned,
        pki_types::{PrivateKeyDer, ServerName},
    };

    let dir = tempfile::tempdir().unwrap();
    let mut ca = CertificateParams::default();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca = CertifiedIssuer::self_signed(ca, KeyPair::generate().unwrap()).unwrap();
    let server_key = KeyPair::generate().unwrap();
    let mut server_cert = CertificateParams::new(vec!["localhost".into()]).unwrap();
    server_cert.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let server_cert = server_cert.signed_by(&server_key, &ca).unwrap();
    let peer_id = "spiffe://example.org/agents/w1";
    let client_key = KeyPair::generate().unwrap();
    let mut client_cert = CertificateParams::default();
    client_cert.is_ca = IsCa::ExplicitNoCa;
    client_cert.subject_alt_names = vec![SanType::URI(peer_id.try_into().unwrap())];
    client_cert.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    client_cert.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ClientAuth,
        ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let sibling_id = "spiffe://example.org/agents/w2";
    let sibling_key = KeyPair::generate().unwrap();
    let mut sibling_params = client_cert.clone();
    sibling_params.subject_alt_names = vec![SanType::URI(sibling_id.try_into().unwrap())];
    let sibling_cert = sibling_params.signed_by(&sibling_key, &ca).unwrap();
    let renewed_key = KeyPair::generate().unwrap();
    let renewed_cert = client_cert.signed_by(&renewed_key, &ca).unwrap();
    let expires_at = epoch_seconds() + 8;
    client_cert.not_after = time::OffsetDateTime::from_unix_timestamp(expires_at).unwrap();
    let client_cert = client_cert.signed_by(&client_key, &ca).unwrap();
    let path = |name| dir.path().join(name);
    std::fs::write(path("server.pem"), server_cert.pem()).unwrap();
    std::fs::write(path("server-key.pem"), server_key.serialize_pem()).unwrap();
    std::fs::write(path("ca.pem"), ca.pem()).unwrap();
    let tls_address = {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.local_addr().unwrap()
    };
    let config = json!({
        "listen": tls_address.to_string(),
        "server_cert": path("server.pem"),
        "server_key": path("server-key.pem"),
        "trust_domains": {"example.org": path("ca.pem")},
    });
    let mut child = Server::command(dir.path())
        .env("TIXOLOGY_X509_CONFIG", config.to_string())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut address = String::new();
    output.read_line(&mut address).unwrap();
    let server = Server {
        child,
        address: address.trim().to_owned(),
    };
    assert!(
        TcpStream::connect(tls_address).is_ok(),
        "configured TLS listener is bound"
    );

    let principal = tixology_identity::spiffe_principal(peer_id, "alpha").unwrap();
    assert_eq!(
        server
            .request(
                "POST",
                "/projects/alpha/bootstrap",
                &json!({"recipient": principal}).to_string()
            )
            .0,
        201
    );
    let mut roots = RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    let client = ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(
            vec![client_cert.der().clone()],
            PrivateKeyDer::try_from(client_key.serialize_der()).unwrap(),
        )
        .unwrap();
    let renewed = ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(
            vec![renewed_cert.der().clone()],
            PrivateKeyDer::try_from(renewed_key.serialize_der()).unwrap(),
        )
        .unwrap();
    let sibling = ClientConfig::builder()
        .with_root_certificates(roots.clone())
        .with_client_auth_cert(
            vec![sibling_cert.der().clone()],
            PrivateKeyDer::try_from(sibling_key.serialize_der()).unwrap(),
        )
        .unwrap();
    let anonymous = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let post = |config: ClientConfig, issued_at| -> std::io::Result<u16> {
        let tcp = TcpStream::connect(tls_address)?;
        tcp.set_read_timeout(Some(Duration::from_secs(3)))?;
        let connection = ClientConnection::new(
            std::sync::Arc::new(config),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        let mut socket = StreamOwned::new(connection, tcp);
        write!(
            socket,
            "POST /projects/alpha/nodes HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\nTixology-Mutation-Id: mutation-1\r\nTixology-Issued-At: {issued_at}\r\n\r\n{NODE}",
            NODE.len(),
        )?;
        let mut status = String::new();
        BufReader::new(socket).read_line(&mut status)?;
        Ok(status.split_whitespace().nth(1).unwrap().parse().unwrap())
    };
    let forged = format!(
        "X-SPIFFE-ID: {peer_id}\r\nTixology-Mutation-Id: mutation-1\r\nTixology-Issued-At: {}\r\n",
        epoch_seconds()
    );
    assert_eq!(
        server
            .send("POST", "/projects/alpha/nodes", NODE, &forged)
            .0,
        401
    );
    assert!(post(anonymous, epoch_seconds()).is_err());
    assert_eq!(post(client.clone(), epoch_seconds() - 61).unwrap(), 401);
    let issued_at = epoch_seconds();
    assert_eq!(post(client.clone(), issued_at).unwrap(), 201);
    assert_eq!(post(client.clone(), issued_at).unwrap(), 409);
    let tcp = TcpStream::connect(tls_address).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(12))).unwrap();
    let connection = ClientConnection::new(
        std::sync::Arc::new(client.clone()),
        ServerName::try_from("localhost").unwrap(),
    )
    .unwrap();
    let mut watch = StreamOwned::new(connection, tcp);
    watch.write_all(
        b"GET /projects/alpha/watch?branch=/task/ HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
    ).unwrap();
    assert_watch_expires(BufReader::new(watch), expires_at);
    while epoch_seconds() <= expires_at {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(post(client, issued_at).is_err());
    assert_eq!(post(renewed.clone(), issued_at).unwrap(), 409);
    exercise_mtls_ticket_pool(
        &server,
        tls_address,
        [(peer_id, renewed.clone()), (sibling_id, sibling)],
    );
    if std::env::var_os("TIXOLOGY_PROFILE_X509").is_some() {
        let tcp = TcpStream::connect(tls_address).unwrap();
        tcp.set_nodelay(true).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let connection = ClientConnection::new(
            std::sync::Arc::new(renewed),
            ServerName::try_from("localhost").unwrap(),
        )
        .unwrap();
        profile_x509(&server, BufReader::new(StreamOwned::new(connection, tcp)));
    }
}

fn exercise_mtls_ticket_pool(
    server: &Server,
    address: std::net::SocketAddr,
    peers: [(&str, rustls::ClientConfig); 2],
) {
    use rustls::{ClientConnection, StreamOwned, pki_types::ServerName};
    let project = "team";
    bootstrap(server, project);
    let admin = |path: &str, body: Value| {
        let (status, text) =
            server.request("POST", &format!("/projects/team{path}"), &body.to_string());
        assert_eq!(status, 201, "{path}: {text}");
    };
    admin(
        "/nodes",
        json!({"id":"spec","path":"/spec/shared/","title":"Shared"}),
    );
    admin(
        "/grants",
        json!({"id":"spec-read","recipient":"pool:workers","parent_id":"root-spec","branch":"/spec/","actions":["read"],"delegable":false}),
    );
    for ((id, _), ticket) in peers.iter().zip(["one", "two"]) {
        admin(
            "/pool-bindings",
            json!({"id":ticket,"pool":"workers","membership":{"kind":"spiffe","id":id}}),
        );
        let branch = format!("/task/{ticket}/");
        admin("/nodes", json!({"id":ticket,"path":branch,"title":ticket}));
        admin(
            "/grants",
            json!({"id":ticket,"recipient":tixology_identity::spiffe_principal(id,project).unwrap(),"parent_id":"root-task","branch":branch,"actions":["claim","read","write"],"delegable":false}),
        );
    }
    let mut seq = 0;
    for ((_, config), (own, other)) in peers.into_iter().zip([("one", "two"), ("two", "one")]) {
        let config = std::sync::Arc::new(config);
        let mut call = |method: &str, route: &str, body: &str| {
            seq += 1;
            let connection =
                ClientConnection::new(config.clone(), ServerName::try_from("localhost").unwrap())
                    .unwrap();
            let stream = TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut socket = StreamOwned::new(connection, stream);
            write!(socket,"{method} /projects/team{route} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\nTixology-Mutation-Id: pool-{seq}\r\nTixology-Issued-At: {}\r\n\r\n{body}",body.len(),epoch_seconds()).unwrap();
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            let status = line
                .split_whitespace()
                .nth(1)
                .unwrap()
                .parse::<u16>()
                .unwrap();
            let mut size = 0;
            loop {
                line.clear();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.strip_prefix("content-length: ") {
                    size = v.trim().parse().unwrap();
                }
            }
            let mut data = vec![0; size];
            reader.read_exact(&mut data).unwrap();
            (status, serde_json::from_slice::<Value>(&data).unwrap())
        };
        assert_eq!(call("GET", "/nodes/spec", "").0, 200);
        assert!(matches!(
            call(
                "POST",
                &format!("/tasks/{other}/claim"),
                r#"{"lease_seconds":60}"#
            )
            .0,
            403 | 404
        ));
        let (status, claim) = call("POST", "/tasks/claim-next", r#"{"lease_seconds":60}"#);
        assert_eq!(status, 200, "{claim}");
        assert_eq!(claim["task"]["id"], own);
        let child=json!({"id":format!("edit-{own}"),"path":format!("/task/{other}/sub/"),"title":"unexpected"}).to_string();
        assert!(matches!(call("POST", "/nodes", &child).0, 403 | 404));
    }
}

fn profile_x509(server: &Server, mut stream: BufReader<impl Read + Write>) {
    const REQUESTS: usize = 10_000;
    let mut elapsed = Vec::with_capacity(REQUESTS);
    let mut line = String::new();
    let mut body = Vec::new();
    for iteration in 0..=REQUESTS {
        let start = std::time::Instant::now();
        stream
            .get_mut()
            .write_all(b"GET /projects/alpha/nodes/n1 HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        stream.get_mut().flush().unwrap();
        line.clear();
        stream.read_line(&mut line).unwrap();
        assert!(line.starts_with("HTTP/1.1 200 "), "{line}");
        let mut content_length = 0;
        loop {
            line.clear();
            assert_ne!(stream.read_line(&mut line).unwrap(), 0);
            if line == "\r\n" {
                break;
            }
            if let Some(bytes) = line.strip_prefix("content-length: ") {
                content_length = bytes.trim().parse().unwrap();
            }
        }
        assert_ne!(content_length, 0);
        body.resize(content_length, 0);
        stream.read_exact(&mut body).unwrap();
        if iteration != 0 {
            elapsed.push(start.elapsed().as_micros());
        }
    }
    elapsed.sort_unstable();
    let rss = Command::new("ps")
        .args(["-o", "rss=", "-p", &server.child.id().to_string()])
        .output()
        .unwrap();
    println!(
        "native X.509 warm GET: {} requests, 1 TLS connection, p50={} µs, p95={} µs, RSS={} KiB",
        elapsed.len(),
        elapsed[REQUESTS / 2 - 1],
        elapsed[REQUESTS * 95 / 100 - 1],
        String::from_utf8_lossy(&rss.stdout).trim(),
    );
}

#[test]
fn selected_jwt_svid_uses_live_pool_membership_for_reads() {
    let dir = tempfile::tempdir().unwrap();
    let id = "spiffe://example.org/agents/w1";
    let mut jwk = jwt_jwk(&jwt_key(1));
    jwk["kid"] = json!("svid");
    jwk["use"] = json!("jwt-svid");
    let config = json!({"profiles":{"workload":{
        "kind":"jwt_svid","trust_domain":"example.org","audience":"workload",
        "jwks":{"keys":[jwk]}
    }}});
    let mut child = Server::command(dir.path())
        .env("TIXOLOGY_FEDERATED_AUTH_CONFIG", config.to_string())
        .spawn()
        .unwrap();
    let mut address = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut address)
        .unwrap();
    let server = Server {
        child,
        address: address.trim().to_owned(),
    };
    let api = "/projects/alpha";
    let setup = [
        ("/bootstrap", json!({"recipient": OPERATOR})),
        (
            "/nodes",
            json!({"id":"spec","path":"/spec/","title":"Spec"}),
        ),
        (
            "/grants",
            json!({
                "id":"read-workers","parent_id":"root-spec","recipient":"pool:workers",
                "branch":"/spec/","actions":["read"],"delegable":false,
            }),
        ),
    ];
    for (route, body) in setup {
        let reply = server.request("POST", &format!("{api}{route}"), &body.to_string());
        assert_eq!(reply.0, 201, "{route}: {}", reply.1);
    }
    let now = epoch_seconds();
    let token_header = json!({"typ":"JWT","alg":"ES256","kid":"svid"});
    let claims = json!({"aud":["workload"],"sub":id,"iat":now,"exp":now+30});
    let input = format!(
        "{}.{}",
        B64.encode(token_header.to_string()),
        B64.encode(claims.to_string())
    );
    let signature: Signature = jwt_key(1).sign(input.as_bytes());
    let auth = format!(
        "Authorization: Bearer {input}.{}\r\n",
        B64.encode(signature.to_bytes())
    );
    let selected = format!("{auth}Tixology-Auth-Profile: workload\r\n");
    let spec = format!("{api}/nodes/spec");
    assert_eq!(server.send("GET", &spec, "", &auth).0, 401);
    assert_eq!(server.send("GET", &spec, "", &selected).0, 404);
    let binding = json!({
        "id":"member","pool":"workers","membership":{"kind":"spiffe","id":id}
    });
    assert_eq!(
        server
            .request(
                "POST",
                &format!("{api}/pool-bindings"),
                &binding.to_string()
            )
            .0,
        201
    );
    let reply = server.send("GET", &spec, "", &selected);
    assert_eq!(reply.0, 200, "{}", reply.1);
    assert_eq!(
        server
            .send("POST", &format!("{api}/nodes"), NODE, &selected)
            .0,
        401
    );
    assert_eq!(
        server
            .request("POST", &format!("{api}/pool-bindings/member/remove"), "")
            .0,
        200
    );
    assert_eq!(server.send("GET", &spec, "", &selected).0, 404);
}

#[test]
fn local_ci_archive_refuses_non_loopback_listeners() {
    use std::os::unix::fs::PermissionsExt;
    let state = tempfile::tempdir().unwrap();
    let database = state.path().join("db");
    let archive = state.path().join("archive");
    std::fs::create_dir(&archive).unwrap();
    std::fs::set_permissions(&archive, std::fs::Permissions::from_mode(0o700)).unwrap();

    for listen in ["0.0.0.0:0", "[::]:0"] {
        let config = json!({
            "listen":listen,"server_cert":"missing-cert","server_key":"missing-key",
            "trust_domains":{"fixture.example":"missing-bundle"}
        });
        let output = Server::command(&database)
            .env("TIXOLOGY_LOCAL_CI_ARCHIVE_DIR", &archive)
            .env("TIXOLOGY_X509_CONFIG", config.to_string())
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(
            String::from_utf8_lossy(&output.stderr)
                .contains("local CI archive requires a loopback X.509 listener"),
            "{output:?}"
        );
        assert!(!archive.join("keys-v1").exists());
    }

    let output = Server::command(&database)
        .env("TIXOLOGY_LOCAL_CI_ARCHIVE_DIR", &archive)
        .env("TIXOLOGY_ORIGIN", "http://192.0.2.1")
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("local CI archive requires a loopback HTTP origin")
    );
    assert!(!archive.join("keys-v1").exists());
}
