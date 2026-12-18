use super::*;

fn dependency_request() -> (Connection, Value) {
    let mut conn = migrated();
    request(
        &mut conn,
        "bootstrap",
        "/bootstrap",
        json!({"recipient":"a".repeat(64)}),
    )
    .unwrap();
    request(&mut conn,"reviewer","/grants",json!({"id":"reviewer","parent_id":"root-task","recipient":"b".repeat(64),"branch":"/task/","actions":["read","approve","write"]})).unwrap();
    for id in ["old", "new", "child"] {
        request(
            &mut conn,
            id,
            "/nodes",
            json!({"id":id,"path":format!("/task/{id}/"),"title":id}),
        )
        .unwrap();
    }
    request(
        &mut conn,
        "edge",
        "/edges",
        json!({"kind":"depends_on","from_id":"child","to_id":"old"}),
    )
    .unwrap();
    let changes = json!([{"op":"remove","kind":"depends_on","from":"child","to":"old"},{"op":"add","kind":"depends_on","from":"child","to":"new"}]);
    let preview = request(
        &mut conn,
        "preview",
        "/graph/check",
        json!({"changes":changes}),
    )
    .unwrap();
    assert!(preview["dependency_revision"].is_string());
    (
        conn,
        json!({"kind":"dependency_edit","changes":changes,"expected_revision":preview["dependency_revision"]}),
    )
}

#[test]
fn dependency_guard_rolls_back_approval_receipt_and_version() {
    let (mut conn, change) = dependency_request();
    let proposal = request(&mut conn, "suggest", "/proposals", change).unwrap();
    let path = format!("/proposals/{}/approve", proposal["id"].as_str().unwrap());
    // Introduce a cycle only after review, inside the guard's transaction.
    conn.execute_batch(
        "CREATE TEMP TRIGGER concurrent_edge AFTER UPDATE OF version ON nodes WHEN NEW.id='child'
    BEGIN INSERT INTO edges(from_id,to_id,kind) VALUES ('new','child','depends_on'); END;",
    )
    .unwrap();
    let failure = request_as(&mut conn, "review", &path, json!({}), "b").unwrap_err();
    assert_eq!(failure.status, 409);
    assert_eq!(
        conn.query_row("SELECT outcome FROM proposals", [], |row| row
            .get::<_, String>(0))
            .unwrap(),
        "pending"
    );
    assert_eq!(
        conn.query_row("SELECT version FROM nodes WHERE id='child'", [], |row| row
            .get::<_, i64>(
            0
        ))
        .unwrap(),
        1
    );
    assert_eq!(
        conn.query_row(
            "SELECT group_concat(to_id) FROM edges WHERE kind='depends_on'",
            [],
            |row| row.get::<_, String>(0)
        )
        .unwrap(),
        "old"
    );
    conn.execute_batch("DROP TRIGGER concurrent_edge").unwrap();
    assert_eq!(
        request_as(&mut conn, "review", &path, json!({}), "b").unwrap()["outcome"],
        "approved"
    );
}

#[test]
fn dependency_review_excludes_imports_and_staged_children() {
    let (mut conn, change) = dependency_request();
    conn.execute_batch(
        "INSERT INTO import_tasks(destination, source, external_id,task_id,baseline)
        VALUES('/task/','beads','child','child','{}')",
    )
    .unwrap();
    let preview = request(
        &mut conn,
        "after-import",
        "/graph/check",
        json!({"changes":change["changes"]}),
    )
    .unwrap();
    assert!(preview.get("dependency_revision").is_none());
    assert_eq!(
        request(&mut conn, "import", "/proposals", change.clone())
            .unwrap_err()
            .status,
        409
    );
    // Isolate staged ownership from the separate lifecycle gates of a staged approval.
    conn.execute_batch(
        "DELETE FROM import_tasks;
        CREATE TEMP TABLE workflow_staged_follow_up_approvals(result_task_id TEXT,parent_id TEXT);
        INSERT INTO temp.workflow_staged_follow_up_approvals VALUES('child','old');",
    )
    .unwrap();
    assert_eq!(
        request(&mut conn, "staged", "/proposals", change)
            .unwrap_err()
            .status,
        409
    );
}

#[test]
fn dependency_review_explains_snapshot_bound() {
    let (mut conn, change) = dependency_request();
    conn.execute_batch("WITH RECURSIVE s(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM s WHERE i<498)
       INSERT INTO nodes(id,path,title,task_open,accepted_at) SELECT 'extra-'||i,'/task/extra-'||i||'/','Extra',1,1 FROM s").unwrap();
    let failure = request(&mut conn, "overflow", "/proposals", change).unwrap_err();
    assert_eq!(failure.status, 409);
    assert!(
        failure.body["error"]
            .as_str()
            .unwrap()
            .contains("snapshot limit")
    );
}

#[test]
fn dependency_review_rejects_impossible_projected_completion() {
    let (mut conn, change) = dependency_request();
    conn.execute_batch(
        "UPDATE nodes SET task_open=0 WHERE id='new';
        INSERT INTO task_resolution_events VALUES
        ('new',1,'old-event','fixture','obsolete',NULL,'Historical outcome','[]',1,'fixture',1);",
    )
    .unwrap();
    let failure = request(&mut conn, "unsafe", "/proposals", change).unwrap_err();
    assert_eq!(failure.status, 409);
    assert!(
        failure.body["error"]
            .as_str()
            .unwrap()
            .contains("infeasible")
    );
}
