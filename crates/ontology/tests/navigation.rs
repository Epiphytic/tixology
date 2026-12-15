#![cfg(feature = "navigation")]

use serde_json::{Value, json};
use tixology_ontology::navigation::phase_graph;

#[test]
fn browser_graph_returns_only_bounded_visible_endpoints() {
    let graph: Value = serde_json::from_str(include_str!("fixtures/browser-phase.json")).unwrap();
    let got = phase_graph(&graph, "phase", "/task/phase/").unwrap();
    assert_eq!(
        serde_json::to_value(got).unwrap(),
        json!({
            "nodes":[{"id":"phase","path":"/task/phase/","title":"Synthetic phase"},
                     {"id":"task","path":"/task/phase/one/","title":"Synthetic task"}],
            "edges":[{"task":"phase","prerequisite":"task"}],
        })
    );
    assert!(phase_graph(&graph, "hidden", "/task/phase/").is_err());
}
