use super::*;
use tixology_domain::{
    DEPLOYMENT_MIGRATION, MIGRATION_V7, deployment_snapshot, dispatch_deployment, dispatch_project,
    reconcile_deployment,
};

fn deployment_req(principal: &str, route: &str, body: Value, id: u8) -> Request {
    Request {
        method: "POST".into(),
        route: route.into(),
        body: serde_json::to_vec(&body).unwrap(),
        principal: principal.into(),
        event_id: format!("{id:064x}"),
        valid_until: 40,
        now: 10,
        operator: OP.into(),
    }
}

fn command(ledger: &mut Connection, cold: &str, req: &Request, expected: u16) {
    let tx = ledger.transaction().unwrap();
    match dispatch_deployment(&Sql(&tx, None), req, cold) {
        Ok(reply) => {
            assert_eq!(reply.status, expected, "{}", reply.body);
            tx.commit().unwrap();
        }
        Err(error) => assert_eq!(error.status, expected, "{}", error.body),
    }
}

#[test]
fn epochs_revoke_across_projects_keep_independent_chains_and_cold_never_revives() {
    let mut ledger = Connection::open_in_memory().unwrap();
    ledger.execute_batch(DEPLOYMENT_MIGRATION).unwrap();
    let cold = OP;
    let cold2 = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e1","recipient":ROOT}), 1),
        201,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e2","recipient":CHILD}), 2),
        201,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(ROOT, "/epochs", json!({"id":"forgery","recipient":ROOT}), 3),
        403,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(
            ROOT,
            "/grants",
            json!({"id":"g1","parent_id":"e1","recipient":GRANDCHILD}),
            4,
        ),
        201,
    );
    let mut red = Host::new();
    let mut blue = Host::new();
    for (project, host) in [("red", &mut red), ("blue", &mut blue)] {
        host.conn.execute_batch(MIGRATION_V7).unwrap();
        let snapshot = deployment_snapshot(&Sql(&ledger, None), cold, project, 10).unwrap();
        let tx = host.conn.transaction().unwrap();
        let db = Sql(&tx, None);
        reconcile_deployment(&db, &snapshot, 10).unwrap();
        let create = deployment_req(
            GRANDCHILD,
            "/nodes",
            json!({"id":"kept","path":"/task/kept/","title":"Kept"}),
            30,
        );
        assert_eq!(
            dispatch_project(&db, &create, project, 10_000_000)
                .unwrap()
                .status,
            201
        );
        tx.commit().unwrap();
    }
    command(
        &mut ledger,
        cold,
        &deployment_req(CHILD, &format!("/keys/{ROOT}/revoke"), json!({}), 5),
        403,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, &format!("/keys/{ROOT}/revoke"), json!({}), 6),
        200,
    );
    for (project, host) in [("red", &mut red), ("blue", &mut blue)] {
        let snapshot = deployment_snapshot(&Sql(&ledger, None), cold, project, 10).unwrap();
        let tx = host.conn.transaction().unwrap();
        let db = Sql(&tx, None);
        reconcile_deployment(&db, &snapshot, 10).unwrap();
        let mut get = deployment_req(GRANDCHILD, "/nodes/kept", Value::Null, 31);
        get.method = "GET".into();
        assert_eq!(
            dispatch_project(&db, &get, project, 10_000_000)
                .unwrap_err()
                .status,
            404
        );
        get.principal = CHILD.into();
        assert_eq!(
            dispatch_project(&db, &get, project, 10_000_000)
                .unwrap()
                .status,
            200
        );
        tx.commit().unwrap();
    }
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, &format!("/keys/{cold}/revoke"), json!({}), 7),
        200,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e3","recipient":ROOT}), 8),
        403,
    );
    command(
        &mut ledger,
        cold2,
        &deployment_req(cold2, "/epochs", json!({"id":"e3","recipient":CHILD}), 9),
        201,
    );
    command(
        &mut ledger,
        cold,
        &deployment_req(cold, "/epochs", json!({"id":"e4","recipient":CHILD}), 10),
        403,
    );
}
