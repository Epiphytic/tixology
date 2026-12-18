use super::*;
use serde_json::json;

fn node(id: &str, path: &str) -> Value {
    json!({"id":id, "tree":"task", "title":id, "path":path, "document":{"private":"no"}})
}

fn empty_commands(task: &str) -> ReadResult {
    Ok(
        json!({"graph":{"@id":format!("urn:tixology:command-executions:project:{task}"),"@graph":[]},"next_cursor":null}),
    )
}

fn exported_node(id: &str, path: &str) -> Value {
    json!({
        "@id":format!("urn:tixology:node:project:{id}"),
        "http://www.w3.org/1999/02/22-rdf-syntax-ns#type":[{"@id":"urn:tixology:vocab:Node"}],
        "urn:tixology:vocab:id":[{"@value":id}],
        "urn:tixology:vocab:title":[{"@value":id}],
        "urn:tixology:vocab:path":[{"@value":path}],
        "urn:tixology:vocab:tree":[{"@value":"task"}],
        "urn:tixology:vocab:document":[{"@value":"private"}]
    })
}

#[test]
fn phase_prefers_one_enriched_status_and_only_falls_back_for_ordinary_status() {
    let root = node("phase", "/task/phase/");
    let status = json!({"id":"phase","path":"/task/phase/","status":"open"});
    let graph = json!({"@graph":[exported_node("phase","/task/phase/")]});
    let entry = json!({
        "@id":"urn:tixology:command-executions:project:phase:run:event",
        "@type":"CommandExecution","command":"cargo test","completed_at_ms":123,"exit_code":7
    });
    let expected = json!({"command":"cargo test","completed_at_ms":123,"exit_code":7});
    let legacy_page = json!({
        "graph":{"@id":"urn:tixology:command-executions:project:phase","@graph":[entry]},
        "next_cursor":null,
    });
    let mut viewer = Projection::new("project", "phase");
    for (enrichment, fallback, recheck, unavailable, latest) in [
        (
            Some(json!({"entry":entry})),
            None,
            None,
            false,
            expected.clone(),
        ),
        (Some(json!({"entry":null})), None, None, false, Value::Null),
        (Some(Value::Null), None, None, true, Value::Null),
        (Some(json!({"entry":{}})), None, None, true, Value::Null),
        (None, Some(Ok(legacy_page.clone())), None, false, expected),
        (
            None,
            Some(Err(404)),
            Some(Ok(status.clone())),
            true,
            Value::Null,
        ),
        (
            None,
            Some(empty_commands("phase")),
            None,
            false,
            Value::Null,
        ),
        (None, Some(Err(404)), Some(Err(404)), true, Value::Null),
    ] {
        let mut calls = Vec::new();
        let mut enriched = status.clone();
        if let Some(value) = enrichment {
            enriched["latest_command_execution"] = value;
        }
        let outcome = viewer.view("phase", |request| {
            calls.push(request.route.clone());
            match request.route.as_str() {
                "/nodes/phase" => Ok(root.clone()),
                "/exports/jsonld" => Ok(graph.clone()),
                "/tasks/phase/status?include=latest-command" => Ok(enriched.clone()),
                "/tasks/phase/status" => recheck.clone().unwrap_or_else(|| Ok(status.clone())),
                "/tasks/phase/command-executions/latest" => {
                    fallback.clone().expect("unexpected fallback")
                }
                path => panic!("unexpected phase request: {path}"),
            }
        });
        assert_eq!(calls[2], "/tasks/phase/status?include=latest-command");
        if recheck == Some(Err(404)) {
            assert_eq!(outcome, Err(404));
            assert_eq!(calls.len(), 5);
            continue;
        }
        let expected_reads = match &fallback {
            None => 4,
            Some(Err(404)) => 6,
            Some(_) => 5,
        };
        assert_eq!(calls.len(), expected_reads, "{calls:?}");
        let output = outcome.unwrap();
        assert_eq!(
            output["nodes"][0]["latest_command_unavailable"],
            unavailable
        );
        assert_eq!(output["nodes"][0]["latest_command"], latest);
    }
}

#[test]
fn phase_legacy_latest_errors_preserve_scope_and_read_budget() {
    let root = node("phase", "/task/phase/");
    let graph = json!({"@graph":[
        exported_node("phase", "/task/phase/"),
        exported_node("child", "/task/phase/child/")
    ]});
    for error in [503, 410, 403, 401] {
        let mut calls = Vec::new();
        let outcome = Projection::new("project", "phase").view("phase", |request| {
            calls.push(request.route.clone());
            match request.route.as_str() {
                "/nodes/phase" => Ok(root.clone()),
                "/exports/jsonld" => Ok(graph.clone()),
                "/tasks/phase/status?include=latest-command" => Ok(json!({
                    "id":"phase","path":"/task/phase/","status":"open",
                    "latest_command_execution":{"entry":null}
                })),
                "/tasks/child/status?include=latest-command" | "/tasks/child/status" => {
                    Ok(json!({"id":"child","path":"/task/phase/child/","status":"open"}))
                }
                "/tasks/child/command-executions/latest" => Err(error),
                route => panic!("unexpected read: {route}"),
            }
        });
        assert_eq!(calls.len(), if error == 401 { 5 } else { 6 }, "{calls:?}");
        if error == 401 {
            assert_eq!(outcome, Err(401));
        } else {
            let output = outcome.unwrap();
            if error == 403 {
                assert_eq!(output["counts"]["total"], 1);
                assert!(!output.to_string().contains("child"));
            } else {
                assert_eq!(output["counts"]["total"], 2);
                assert_eq!(output["nodes"][1]["latest_command_unavailable"], true);
                assert!(output["nodes"][1]["latest_command"].is_null());
            }
        }
    }
}

#[test]
fn phase_counts_and_dependencies_use_readable_subtree_nodes() {
    let root = node("phase", "/task/phase/");
    let graph = json!({"@graph":[
        exported_node("phase","/task/phase/"),
        exported_node("task","/task/phase/task/"),
        exported_node("before","/task/phase/before/"),
        exported_node("elsewhere","/task/elsewhere/"),
        {"@id":"urn:tixology:boundary:project:hidden-boundary","urn:tixology:vocab:id":[{"@value":"hidden-boundary"}]}
    ]});
    let mut graph = graph;
    graph["@graph"][1]["urn:tixology:relation:depends_on"] = json!([
        {"@id":"urn:tixology:node:project:before"},
        {"@id":"urn:tixology:node:project:elsewhere"}
    ]);
    let result = Projection::new("project", "phase")
        .view("phase", |request| match request.route.as_str() {
            "/nodes/phase" => Ok(root.clone()),
            "/exports/jsonld" => Ok(graph.clone()),
            "/tasks/phase/status?include=latest-command" => {
                Ok(json!({"id":"phase","path":"/task/phase/","status":"open","latest_command_execution":{"entry":null}}))
            }
            "/tasks/task/status?include=latest-command" => {
                Ok(json!({"id":"task","path":"/task/phase/task/","status":"open","latest_command_execution":{"entry":null}}))
            }
            "/tasks/before/status?include=latest-command" => {
                Ok(json!({"id":"before","path":"/task/phase/before/","status":"claimed","latest_command_execution":{"entry":null}}))
            }
            path => panic!("unexpected phase request: {path}"),
        })
        .unwrap();
    assert_eq!(
        result["counts"],
        json!({"total":3,"open":2,"claimed":1,"completed":0})
    );
    assert_eq!(
        result["dependencies"],
        json!([{"task":"task","prerequisite":"before","unmet":true}])
    );
    let browser = result.to_string();
    for hidden in ["elsewhere", "hidden-boundary", "private"] {
        assert!(!browser.contains(hidden));
    }
}

fn accepted_action(run: &str, generation: &str, kind: &str, payload: Value) -> Value {
    json!({"binding":{
        "project":"project","task":"task","run_id":run,"generation":generation,
        "reporter":"agent","host":"codex","worktree_id":"0123456789abcdef0123456789abcdef",
        "local_path":"/hidden/worktree"
    },"event_id":kind,"cursor":format!("{:032x}", if run == "first" {1} else {2}),
    "type":kind,"version":1,"payload":payload,"observed_at":90,"received_at":100})
}

#[test]
fn timeline_keeps_persisted_comments_and_independent_historic_runs() {
    let root = node("phase", "/task/phase/");
    let task = node("task", "/task/phase/task/");
    let first = accepted_action(
        "first",
        "old",
        "git_command",
        json!({"operation":"checkout","head":"oldoid","ref":null,"secret":"no"}),
    );
    let second = accepted_action(
        "second",
        "new",
        "file_batch",
        json!({"changes":[{"path":"src/a.rs","operation":"modify","contents":"no"}]}),
    );
    let latest = "comment <img src=x>";
    let result = Projection::new("project","phase").view("task/task", |request| match request.route.as_str() {
        "/nodes/phase" => Ok(root.clone()),
        "/nodes/task" => Ok(task.clone()),
        "/tasks/task/status" => Ok(json!({"id":"task","path":"/task/phase/task/","status":"claimed"})),
        "/tasks/task/turns?after=0" => Ok(json!({"updates":[
            {"kind":"comment","task_id":"task","comment":latest,"owner":"reviewer","recorded_at":99,"sequence":1},
            {"kind":"turn","task_id":"task","comment":"not an accepted comment","owner":"reviewer","recorded_at":101,"sequence":2}
        ],"cursor":2,"next_cursor":null})),
        "/tasks/task/actions?limit=100" => Ok(json!({"actions":[first,second],"next_cursor":"00000000000000000000000000000002","has_more":false})),
        "/tasks/task/command-executions?limit=20" => empty_commands("task"),
        path => panic!("unexpected task request: {path}"),
    }).unwrap();
    assert!(result["claim"].is_null());
    assert_eq!(result["latest_comment"]["text"], latest);
    assert_eq!(result["latest_comment"]["author"], "reviewer");
    assert_eq!(result["latest_comment"]["received_at"], 99);
    assert_eq!(result["runs"].as_array().unwrap().len(), 2);
    assert_eq!(result["runs"][0]["run_id"], "first");
    assert_eq!(result["runs"][0]["head"], "oldoid");
    assert_eq!(result["runs"][0]["branch_state"], "detached");
    assert_eq!(result["runs"][1]["paths"], json!(["src/a.rs"]));
    let browser = result.to_string();
    for private in [
        "/hidden/worktree",
        "not an accepted comment",
        "contents",
        "secret",
    ] {
        assert!(!browser.contains(private));
    }
}

#[test]
fn denial_before_or_during_refresh_clears_evidence_and_returns_not_found() {
    let mut viewer = Projection::new("project", "phase");
    for deny_on in [1, 2] {
        let mut checks = 0;
        let mut evidence = 0;
        let outcome = viewer.view("task/task", |request| match request.route.as_str() {
            "/nodes/phase" => Ok(node("phase", "/task/phase/")),
            "/nodes/task" => Ok(node("task", "/task/phase/task/")),
            "/tasks/task/status" => {
                checks += 1;
                if checks == deny_on {
                    return Err(404);
                }
                Ok(json!({"id":"task","path":"/task/phase/task/","status":"open"}))
            }
            "/tasks/task/turns?after=0" => {
                evidence += 1;
                Ok(json!({"updates":[],"cursor":0,"next_cursor":null}))
            }
            "/tasks/task/actions?limit=100" => {
                evidence += 1;
                Ok(json!({"actions":[],"next_cursor":null,"has_more":false}))
            }
            "/tasks/task/command-executions?limit=20" => empty_commands("task"),
            path => panic!("unexpected request after denial: {path}"),
        });
        assert_eq!(outcome, Err(404));
        assert_eq!(evidence, if deny_on == 1 { 0 } else { 2 });
    }
}

#[test]
fn only_a_current_matching_run_can_contribute_pending_report_metadata() {
    let action = |run, generation| accepted_action(run, generation, "run_start", json!({}));
    let history = action("first", "old");
    let current = action("second", "new");
    let mut requested = Vec::new();
    let mut projected = Projection::new("project", "phase");
    let data = projected.view_with_pending("task/task", |request| match request.route.as_str() {
        "/nodes/phase" => Ok(node("phase","/task/phase/")),
        "/nodes/task" => Ok(node("task","/task/phase/task/")),
        "/tasks/task/status" => Ok(json!({"id":"task","path":"/task/phase/task/","status":"claimed","claimant":"agent","generation":"new"})),
        "/tasks/task/turns?after=0" => Ok(json!({"updates":[],"cursor":0,"next_cursor":null})),
        "/tasks/task/actions?limit=100" => Ok(json!({"actions":[history,current],"next_cursor":"00000000000000000000000000000002","has_more":false})),
        "/tasks/task/command-executions?limit=20" => empty_commands("task"),
        path => panic!("unexpected request: {path}"),
    }, |run| {
        requested.push(run.run_id.to_owned());
        Some(Pending { reports: 2 })
    }).unwrap();
    assert_eq!(requested, ["second"]);
    assert!(data["runs"][0]["pending"].is_null());
    assert_eq!(
        data["runs"][1]["pending"],
        json!({"delivery":"pending","reports":2})
    );
    assert_eq!(data["actions"][1]["delivery"], "accepted");
}

#[test]
fn expired_action_cursor_clears_previously_read_history() {
    let mut projected = Projection::new("project", "phase");
    let wire = |request: Request| match request.route.as_str() {
        "/nodes/phase" => Ok(node("phase", "/task/phase/")),
        "/nodes/task" => Ok(node("task", "/task/phase/task/")),
        "/tasks/task/status" => Ok(json!({"id":"task","path":"/task/phase/task/","status":"open"})),
        "/tasks/task/turns?after=0" => Ok(json!({"updates":[],"cursor":0,"next_cursor":null})),
        "/tasks/task/command-executions?limit=20" => empty_commands("task"),
        path => panic!("unexpected request: {path}"),
    };
    let first = projected.view("task/task", |request| {
        if request.route == "/tasks/task/actions?limit=100" {
            let row = accepted_action("first","old","run_start",json!({}));
            Ok(json!({"actions":[row],"next_cursor":"00000000000000000000000000000001","has_more":false}))
        } else { wire(request) }
    }).unwrap();
    assert_eq!(first["runs"].as_array().unwrap().len(), 1);
    let second = projected
        .view("task/task", |request| match request.route.as_str() {
            "/tasks/task/actions?after=00000000000000000000000000000001&limit=1" => Err(410),
            "/tasks/task/actions?limit=100" => {
                Ok(json!({"actions":[],"next_cursor":null,"has_more":false}))
            }
            _ => wire(request),
        })
        .unwrap();
    assert!(second["actions"].as_array().unwrap().is_empty());
    assert!(second["runs"].as_array().unwrap().is_empty());
    assert_eq!(second["instrumentation"], "unavailable");
}

#[test]
fn pending_reports_disappear_if_the_verified_claim_changes_during_local_inspection() {
    let mut statuses = 0;
    let fixture = accepted_action("second", "new", "run_start", json!({}));
    let mut viewer = Projection::new("project", "phase");
    let data = viewer.view_with_pending("task/task", |request| match request.route.as_str() {
        "/nodes/phase" => Ok(node("phase","/task/phase/")),
        "/nodes/task" => Ok(node("task","/task/phase/task/")),
        "/tasks/task/status" => {
            statuses += 1;
            let generation = if statuses < 3 { "new" } else { "different" };
            Ok(json!({"id":"task","path":"/task/phase/task/","status":"claimed","claimant":"agent","generation":generation}))
        }
        "/tasks/task/turns?after=0" => Ok(json!({"updates":[],"cursor":0,"next_cursor":null})),
        "/tasks/task/actions?limit=100" => Ok(json!({"actions":[fixture],"next_cursor":"00000000000000000000000000000002","has_more":false})),
        "/tasks/task/command-executions?limit=20" => empty_commands("task"),
        path => panic!("unexpected request: {path}"),
    }, |_| Some(Pending {reports:2})).unwrap();
    assert_eq!(data["claim"]["generation"], "different");
    assert_eq!(data["runs"][0]["current_claim"], false);
    assert!(data["runs"][0]["pending"].is_null());
}

#[test]
fn the_final_root_authorization_check_can_discard_a_task_view() {
    let mut roots = 0;
    let mut viewer = Projection::new("project", "phase");
    let outcome = viewer.view("task/task", |request| match request.route.as_str() {
        "/nodes/phase" => {
            roots += 1;
            if roots == 2 {
                return Err(404);
            }
            Ok(node("phase", "/task/phase/"))
        }
        "/nodes/task" => Ok(node("task", "/task/phase/task/")),
        "/tasks/task/status" => Ok(json!({"id":"task","path":"/task/phase/task/","status":"open"})),
        "/tasks/task/turns?after=0" => Ok(json!({"updates":[],"cursor":0,"next_cursor":null})),
        "/tasks/task/actions?limit=100" => {
            Ok(json!({"actions":[],"next_cursor":null,"has_more":false}))
        }
        "/tasks/task/command-executions?limit=20" => empty_commands("task"),
        path => panic!("unexpected request: {path}"),
    });
    assert_eq!(outcome, Err(404));
}

#[test]
fn an_unknown_action_version_does_not_display_its_payload() {
    let mut row = accepted_action(
        "first",
        "old",
        "file_batch",
        json!({"changes":[{"path":"unsupported/private"}]}),
    );
    row["version"] = json!(2);
    let projected = action(&row, "project", "task").unwrap();
    assert_eq!(projected["event"]["type"], "unknown");
    assert!(projected["event"]["payload"].is_null());
}

#[test]
fn managed_graph_clears_privileged_snapshot_on_revoked_observation_read() {
    let reporter = "a".repeat(64);
    let config = json!({
        "origin":"https://example.test", "project":"project", "root":"phase",
        "reporter":reporter, "observation_prefix":"/task/observations/", "reader":"obs-reader", "supervisor":"obs-supervisor", "operator":"obs-operator"
    });
    let mut projection = Projection::new("project", "phase");
    projection.managed_graph = Some(
        super::super::managed_graph::Config::parse(
            &config.to_string(),
            "https://example.test",
            "project",
            "phase",
            "/task/phase/",
        )
        .unwrap(),
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let ticket = format!("plan-{}", "d".repeat(64));
    let node_route = format!("/nodes/{ticket}");
    let status_route = format!("/tasks/{ticket}/status");
    let turns_route = format!("/tasks/{ticket}/turns?after=0");
    let commands_route = format!("/tasks/{ticket}/command-executions?limit=20");
    let actions_route = format!("/tasks/{ticket}/actions?limit=100");
    let ticket_path = format!("/task/phase/{ticket}/");
    for active in ["operator", "supervisor", "reader", "none"] {
        let view = projection
            .view(&format!("task/{ticket}"), |request| {
                match request.route.as_str() {
                    "/nodes/phase" => Ok(node("phase", "/task/phase/")),
                    path if path == node_route => Ok(node(&ticket, &ticket_path)),
                    path if path == status_route => {
                        Ok(json!({"id":ticket,"path":ticket_path,"status":"open"}))
                    }
                    path if path == turns_route => {
                        Ok(json!({"updates":[],"cursor":0,"next_cursor":null}))
                    }
                    path if path == commands_route => empty_commands(&ticket),
                    path if path == actions_route => {
                        Ok(json!({"actions":[],"next_cursor":null,"has_more":false}))
                    }
                    "/nodes/obs-operator" if active != "operator" => Err(404),
                    "/nodes/obs-supervisor" if active != "supervisor" => Err(404),
                    "/nodes/obs-reader" if active == "none" => Err(404),
                    "/nodes/obs-supervisor" => {
                        Ok(node("obs-supervisor", "/task/observations/obs-supervisor/"))
                    }
                    "/nodes/obs-operator" => {
                        Ok(node("obs-operator", "/task/observations/obs-operator/"))
                    }
                    "/nodes/obs-reader" => Ok(node("obs-reader", "/task/observations/obs-reader/")),
                    "/tasks/obs-operator/turns?after=0"
                    | "/tasks/obs-supervisor/turns?after=0"
                    | "/tasks/obs-reader/turns?after=0" => {
                        let obs = format!("obs-{active}");
                        let snapshot = json!({
                            "version":1, "ticket":ticket, "observedAtMs":now,
                            "nodes":[{"id":ticket,"kind":"ticket"}], "edges":[]
                        });
                        Ok(
                            json!({"updates":[{"task_id":obs,"kind":"comment","owner":reporter,
                    "sequence":1,"recorded_at":now/1000,"comment":snapshot.to_string()}],
                    "cursor":1,"next_cursor":null}),
                        )
                    }
                    other => panic!("unexpected request {other}"),
                }
            })
            .unwrap();
        if active == "none" {
            assert!(view.get("managedGraph").is_none());
        } else {
            assert_eq!(view["managedGraph"]["scope"], active);
        }
    }
}
