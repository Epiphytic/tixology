use std::io::Write;
use std::process::{Command, Stdio};

use tixology::{MIGRATION_V1, Node, ValidationError, validate_id};

fn node(path: &str) -> Node {
    Node {
        id: "Task_01".into(),
        path: path.into(),
        title: "Résumé".into(),
    }
}

#[test]
fn validates_url_safe_ids() {
    for id in ["", "x/y", "%2f", "a b", ".", "é", &"a".repeat(129)] {
        assert_eq!(validate_id(id), Err(ValidationError::Id), "{id:?}");
    }
    assert_eq!(validate_id(&"a".repeat(128)), Ok(()));
    assert_eq!(validate_id("Task_01-foo"), Ok(()));
}

#[test]
fn validates_canonical_paths() {
    for path in [
        "/",
        "/other/",
        "/task",
        "task/",
        "//task/",
        "/task//",
        "/task/../",
        "/spec/./",
        "/task/%61/",
        "/history/A/",
        "/history/é/",
        &format!("/task/{}/", "a".repeat(1018)),
    ] {
        assert_eq!(
            node(path).validate(),
            Err(ValidationError::Path),
            "{path:?}"
        );
    }
    for path in ["/task/", "/spec/one-two_3/", "/history/2026/dec/"] {
        assert_eq!(node(path).validate(), Ok(()), "{path:?}");
    }
    assert_eq!(
        node(&format!("/task/{}/", "a".repeat(1017))).validate(),
        Ok(())
    );
}

#[test]
fn validates_title_without_changing_it() {
    let mut node = node("/task/");
    for title in ["", "  ", "a\nb", "a\0b", &"é".repeat(257)] {
        node.title = title.into();
        assert_eq!(node.validate(), Err(ValidationError::Title), "{title:?}");
    }
    node.title = "é".repeat(256);
    assert_eq!(node.validate(), Ok(()));
    node.id.clear();
    assert_eq!(node.validate(), Err(ValidationError::Id));
}

fn run_sql(sql: &str) -> std::process::Output {
    // The CLI gives these tests a real SQLite engine without adding native build dependencies.
    let mut process = Command::new("sqlite3")
        .args(["-batch", "-bail", "-init", "/dev/null", ":memory:"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("sqlite3 with FTS5 is required for migration tests");
    process
        .stdin
        .take()
        .unwrap()
        .write_all(sql.as_bytes())
        .unwrap();
    process.wait_with_output().unwrap()
}

fn sql_stdout(sql: &str) -> String {
    let result = run_sql(sql);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    String::from_utf8(result.stdout).unwrap()
}

#[test]
fn applies_migration_inside_a_rollbackable_transaction() {
    assert_eq!(
        sql_stdout(&format!(
            "BEGIN; {MIGRATION_V1} ROLLBACK;
             SELECT count(*) FROM sqlite_schema WHERE name IN ('nodes', 'edges', 'node_fts');"
        )),
        "0\n"
    );

    assert_eq!(
        sql_stdout(&format!(
            "BEGIN; {MIGRATION_V1} COMMIT;
             BEGIN; INSERT INTO nodes VALUES ('x', '/task/x/', 'x'); ROLLBACK;
             SELECT count(*) FROM nodes;"
        )),
        "0\n"
    );
}

#[test]
fn rejects_edges_with_missing_endpoints() {
    for (from, to) in [("x", "missing"), ("missing", "x")] {
        let result = run_sql(&format!(
            "PRAGMA foreign_keys = ON;
             {MIGRATION_V1}
             INSERT INTO nodes VALUES ('x', '/task/x/', 'Node X');
             INSERT INTO edges (from_id, to_id) VALUES ('{from}', '{to}');"
        ));
        assert!(!result.status.success());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("FOREIGN KEY constraint failed"),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
}

#[test]
fn fts5_tokenizer_matches_unicode_text_without_diacritics() {
    assert_eq!(
        sql_stdout(&format!(
            "{MIGRATION_V1}
             INSERT INTO nodes VALUES ('x', '/task/x/', 'Document');
             SELECT count(*) FROM node_fts;
             INSERT INTO node_fts (title) VALUES ('Résumé — ΔΟΚΙΜΉ');
             SELECT title FROM node_fts WHERE node_fts MATCH 'resume';"
        )),
        "0\nRésumé — ΔΟΚΙΜΉ\n"
    );
}

#[test]
fn incoming_edges_use_an_index() {
    let output = run_sql(&format!(
        "{MIGRATION_V1}\nEXPLAIN QUERY PLAN SELECT from_id FROM edges WHERE to_id = 'target';"
    ));
    assert!(output.status.success());
    let plan = String::from_utf8(output.stdout).unwrap();
    assert!(plan.contains("SEARCH edges"), "{plan}");
}
