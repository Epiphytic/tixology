mod common;
use common::{Project, pubkey};
use serde_json::json;

#[test]
fn each_format_respects_a_hidden_neighbor_and_an_independent_layer_depth() {
    let p = Project::new();
    p.bootstrap();
    for (id, path) in [
        ("design", "/spec/design/"),
        ("detail", "/spec/design/detail/"),
        ("secret", "/spec/secret/"),
        ("work", "/task/work/"),
    ] {
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":id,"path":path,"title":format!("Title {id}")})),
            201,
        );
    }
    for (from, to) in [("work", "design"), ("detail", "secret")] {
        p.check(
            1,
            "POST",
            "/edges",
            Some(json!({"from_id":from,"to_id":to,"kind":"references"})),
            201,
        );
    }
    for (id, tree, branch) in [
        ("design-read", "spec", "/spec/design/"),
        ("task-read", "task", "/task/work/"),
    ] {
        p.check(1,"POST","/grants",Some(json!({"id":id,"parent_id":format!("root-{tree}"),"branch":branch,"recipient":pubkey(2),"actions":["read"]})),201);
    }
    let body =
        json!({"mode":"neighborhood","roots":[{"id":"work","depth":0},{"id":"design","depth":2}]})
            .to_string();
    for format in ["jsonld", "yaml", "turtle"] {
        let target = format!("/exports/{format}");
        let header = p.signed(2, "POST", &target, body.as_bytes());
        let (status, data) = p.send("POST", &target, body.as_bytes(), Some(&header));
        assert_eq!(status, 200, "{format} {data}");
        assert!(!data.contains("secret"), "{format} leaked hidden node");
        for node in ["work", "design", "detail"] {
            assert!(
                data.contains(&format!("Title {node}")),
                "{format} missing {node}: {data}"
            );
        }
    }
}
