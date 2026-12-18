use tixology_agent_router::{Pin, Router, RoutingContext};

#[test]
fn new_router_starts_with_no_acknowledged_events() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let key = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let pin = Pin {
        project: "fleet".into(),
        task: "task".into(),
        publisher: key.clone(),
        reader: key,
        generation: 1,
        selector: RoutingContext {
            role: "worker".into(),
            project: "fleet".into(),
            workflow: None,
            task: "task".into(),
            supervisor: None,
            lifecycle: "ready".into(),
        },
    };
    let route = Router::create(&dir.path().join("inbox.db"), &pin).unwrap();
    assert_eq!(route.status().unwrap().sequence, 0);
    assert!(route.pending(10).unwrap().is_empty());
}
