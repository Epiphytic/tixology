use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Duration,
};

struct Server {
    child: Child,
    address: String,
}

impl Server {
    fn start(dir: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tixology-native"))
            .arg("--db-dir")
            .arg(dir)
            .args(["--port", "0"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut address = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut address)
            .unwrap();
        let server = Self {
            child,
            address: address.trim().to_owned(),
        };
        assert!(server.address.starts_with("127.0.0.1:"), "{address}");
        server
    }

    fn request(&self, method: &str, path: &str, body: &str) -> (u16, String) {
        let mut stream = TcpStream::connect(&self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            stream,
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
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

const NODE: &str = r#"{"id":"n1","path":"/task/parser/","title":"Café parser"}"#;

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
fn node_survives_a_server_process_restart() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let (status, body) = server.request("POST", "/projects/alpha/nodes", NODE);
    assert_eq!(status, 201, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({
            "id": "n1", "path": "/task/parser/", "title": "Café parser"
        })
    );
    drop(server);

    let server = Server::start(dir.path());
    let (status, body) = server.request("GET", "/projects/alpha/nodes/n1", "");
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        json!({
            "id": "n1", "path": "/task/parser/", "title": "Café parser"
        })
    );
}

#[test]
fn project_database_names_preserve_case_and_reject_invalid_ids() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    assert_eq!(server.request("POST", "/projects/Alpha/nodes", NODE).0, 201);
    assert_eq!(server.request("GET", "/projects/alpha/nodes/n1", "").0, 404);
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
    assert_eq!(server.request("POST", "/projects/alpha/nodes", NODE).0, 201);
    let connection = Connection::open(&database_files(dir.path())[0]).unwrap();
    let version: i32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 1);
    connection
        .execute_batch(
            "CREATE TRIGGER check_connection AFTER INSERT ON nodes BEGIN
         INSERT INTO edges(from_id, to_id) VALUES (new.id, 'absent'); END;",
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

#[test]
fn failed_migration_rolls_back_its_ddl_and_version() {
    let dir = tempfile::tempdir().unwrap();
    let server = Server::start(dir.path());
    let route = "/projects/alpha/nodes";
    assert_eq!(server.request("POST", route, NODE).0, 201);
    let connection = Connection::open(&database_files(dir.path())[0]).unwrap();
    connection
        .execute_batch("DROP TABLE edges; DROP TABLE nodes; PRAGMA user_version = 0;")
        .unwrap();

    assert_eq!(server.request("POST", route, NODE).0, 500);

    let version: i32 = connection
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap();
    assert_eq!(version, 0);
    let tables: i32 = connection
        .query_row(
            "SELECT count(*) FROM sqlite_schema WHERE name IN ('nodes', 'edges')",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(tables, 0);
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
