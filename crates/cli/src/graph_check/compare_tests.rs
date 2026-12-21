use super::*;
use clap::Parser;
use serde_json::{Value, json};

#[derive(Parser)]
struct Graph {
    #[command(subcommand)]
    command: Command,
}

#[test]
fn compare_accepts_two_tasks_and_optional_history() {
    assert!(Graph::try_parse_from(["graph", "compare", "alpha", "beta"]).is_ok());
    assert!(
        Graph::try_parse_from(["graph", "compare", "alpha", "beta", "--include-completed"]).is_ok()
    );
    assert!(Graph::try_parse_from(["graph", "compare", "alpha"]).is_err());
}

fn edge(task: &str, producer: &str) -> Value {
    json!({"kind":"depends_on","depth":1,"consumer":{"kind":"task","id":task,"completed":false},"producer":{"kind":"task","id":producer,"completed":false}})
}

fn page(task: &str, rows: Vec<Value>) -> Value {
    json!({"version":1,"visibility":"scoped","target":{"kind":"task","id":task,"completed":false},"direction":"upstream","depth":1,"include_completed":true,"truncated":false,"next_cursor":null,"rows":rows})
}

#[test]
fn compares_only_direct_edges_across_pages_with_visible_scope() {
    let mut calls = 0;
    let result = compare::report("alpha", "beta", true, |body| {
        calls += 1;
        let task = body["task"].as_str().unwrap();
        let cursor = if calls == 2 {
            json!("more")
        } else {
            Value::Null
        };
        assert_eq!(
            body,
            json!({
                "task":task, "direction":"upstream","depth":1,
                "include_completed":true,"limit":100,"cursor":cursor
            })
        );
        let mut history = edge(task, "done");
        history["producer"]["completed"] = json!(true);
        Ok(match calls {
            1 => {
                let mut advisory = edge(task, "beta");
                advisory["kind"] = json!("shared_prerequisite");
                let mut rows = vec![advisory; 99];
                rows.push(edge(task, "z"));
                let mut p = page("alpha", rows);
                p["next_cursor"] = json!("more");
                p
            }
            2 => page("alpha", vec![history]),
            3 => page("beta", vec![history, edge(task, "a")]),
            _ => panic!(),
        })
    })
    .unwrap();
    assert_eq!(
        result,
        json!({"version":1,"visibility":"scoped","include_completed":true,"task":{"id":"alpha","direct":["done","z"]},"other":{"id":"beta","direct":["a","done"]},"shared":["done"]})
    );
}

#[test]
fn rejects_partial_mismatched_or_unbounded_views() {
    for field in [
        "truncated",
        "visibility",
        "rows",
        "depth",
        "next_cursor",
        "consumer",
        "loop",
        "overflow",
        "scope",
    ] {
        let mut calls = 0;
        let result = compare::report("alpha", "beta", true, |body| {
            calls += 1;
            assert!(calls <= 6);
            let task = body["task"].as_str().unwrap();
            let mut p = page(task, vec![edge(task, "z")]);
            match field {
                "truncated" => p["truncated"] = json!(true),
                "consumer" => p["rows"][0]["consumer"]["id"] = json!("other"),
                "loop" | "overflow" => {
                    let mut advisory = edge(task, "peer");
                    advisory["kind"] = json!("shared_prerequisite");
                    p["rows"] = json!(vec![advisory; 100]);
                    p["next_cursor"] = if field == "loop" {
                        json!("more")
                    } else {
                        json!(calls.to_string())
                    };
                }
                "scope" => {
                    if calls == 2 {
                        p["visibility"] = json!("complete")
                    }
                }
                key => {
                    p.as_object_mut().unwrap().remove(key);
                }
            }
            Ok(p)
        });
        assert!(result.is_err(), "{field}");
    }
}
