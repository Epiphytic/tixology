use crate::{Failure, Operation};
use serde_json::json;

pub(super) fn original_unavailable() -> Failure {
    // A temporary error leaves a pending proposal review undecided.
    Failure::new(
        503,
        "original ticket document is archived and requires recovery",
    )
}

impl Operation<'_> {
    /// Call only after authorizing access to this document.
    pub(super) fn require_original_document(&self, id: &str) -> Result<(), Failure> {
        if !self
            .query(
                "SELECT 1 FROM ticket_archive_documents WHERE task_id=?1",
                &[json!(id)],
            )?
            .is_empty()
        {
            return Err(original_unavailable());
        }
        Ok(())
    }
}

#[cfg(any(test, feature = "archive-projection-fixture"))]
pub(super) fn qualify_exact_consumers(
    db: &dyn crate::Db,
    initial: &crate::Request,
) -> Result<(), Failure> {
    let request = |actor: &str, method: &str, route: &str, body: serde_json::Value| {
        crate::dispatch(
            db,
            &crate::Request {
                principal: actor.into(),
                method: method.into(),
                route: route.into(),
                body: body.to_string().into_bytes(),
                event_id: "2".repeat(64),
                now: initial.now,
                valid_until: initial.valid_until,
                operator: initial.operator.clone(),
            },
        )
    };
    let actor = &initial.principal;
    let cold = json!({"mode":"subtree","id":"projection-example"});
    for format in ["jsonld", "turtle", "yaml"] {
        for body in [
            cold.clone(),
            json!({"mode":"forest"}),
            json!({"mode":"neighborhood","roots":[{"id":"projection-example","depth":0}]}),
        ] {
            if request(actor, "POST", &format!("/exports/{format}"), body)
                .err()
                .is_none_or(|failure| failure.status != 503)
            {
                return Err(Failure::internal());
            }
        }
    }
    let unrelated = request(
        actor,
        "POST",
        "/exports/jsonld",
        json!({"mode":"subtree","id":"projection-reference"}),
    )?;
    let outsider = request(&"f".repeat(64), "POST", "/exports/jsonld", cold);
    let proposal = request(
        actor,
        "POST",
        "/proposals",
        json!({
            "kind":"ticket_edit", "target_id":"projection-example",
            "expected_version":3, "description":"replacement"
        }),
    );
    let status = request(
        actor,
        "GET",
        "/tasks/projection-example/status",
        json!(null),
    )?;
    if unrelated.body["nodes"][0]["id"] != "projection-reference"
        || outsider.err().is_none_or(|failure| failure.status != 404)
        || proposal.err().is_none_or(|failure| failure.status != 503)
        || status.body["status"] != "completed"
    {
        return Err(Failure::internal());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::{
        Db, MIGRATIONS, Request,
        authority::rdf_validation_tests::Sqlite,
        dispatch,
        ticket_archive_document::{
            ColdTicketDocument, projection_fixture_document, qualify_projection,
            ticket_document_digest,
        },
    };
    use rusqlite::Connection;
    use serde_json::{Value, json};

    const ACTOR: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    fn request(actor: &str, method: &str, route: &str, body: Value) -> Request {
        use std::sync::atomic::{AtomicU64, Ordering};
        static EVENT: AtomicU64 = AtomicU64::new(10);
        Request {
            method: method.into(),
            route: route.into(),
            body: body.to_string().into_bytes(),
            principal: actor.into(),
            event_id: format!("{:064x}", EVENT.fetch_add(1, Ordering::Relaxed)),
            now: 300,
            valid_until: 330,
            operator: ACTOR.into(),
        }
    }

    fn projected_fixture() -> Sqlite {
        let db = Sqlite(Connection::open_in_memory().unwrap());
        db.0.execute_batch("PRAGMA foreign_keys=ON;").unwrap();
        for migration in MIGRATIONS {
            db.0.execute_batch(migration).unwrap();
        }
        let original = projection_fixture_document();
        let cold = ColdTicketDocument {
            task_id: "projection-example".into(),
            node_version: 3,
            completed_at: 200,
            key_version: 1,
            object_key: format!("v1/{}", "a".repeat(64)),
            original_digest: ticket_document_digest(&original),
        };
        qualify_projection(&db, &original, &cold).unwrap();
        db
    }

    #[test]
    fn archive_interruption_leaves_the_proposal_pending_until_restore() {
        use crate::ticket_archive_document::restore_ticket_document;

        let db = projected_fixture();
        let original = projection_fixture_document();
        let cold = ColdTicketDocument {
            task_id: "projection-example".into(),
            node_version: 3,
            completed_at: 200,
            key_version: 1,
            object_key: format!("v1/{}", "a".repeat(64)),
            original_digest: ticket_document_digest(&original),
        };
        restore_ticket_document(&db, &cold, &original).unwrap();
        let proposer = "d".repeat(64);
        let grant = request(
            ACTOR,
            "POST",
            "/grants",
            json!({
                "id":"proposal-fixture", "parent_id":"root-task", "recipient":proposer,
                "branch":"/task/projection-example/", "actions":["read","suggest"], "delegable":false
            }),
        );
        dispatch(&db, &grant).unwrap();
        let proposal = dispatch(
            &db,
            &request(
                &proposer,
                "POST",
                "/proposals",
                json!({
                    "kind":"ticket_edit", "target_id":"projection-example",
                    "expected_version":3, "description":"replacement"
                }),
            ),
        )
        .unwrap();
        let id = proposal.body["id"].as_str().unwrap();
        crate::ticket_archive_document::compact_ticket_document(&db, &cold).unwrap();
        let route = format!("/proposals/{id}/approve");
        assert_eq!(
            dispatch(&db, &request(ACTOR, "POST", &route, json!({})))
                .err()
                .unwrap()
                .status,
            503
        );
        assert_eq!(
            db.query("SELECT outcome FROM proposals WHERE id=?1", &[json!(id)])
                .unwrap()[0]["outcome"],
            "pending"
        );
        restore_ticket_document(&db, &cold, &original).unwrap();
        assert_eq!(
            dispatch(&db, &request(ACTOR, "POST", &route, json!({})))
                .unwrap()
                .body["outcome"],
            "approved"
        );
    }

    #[test]
    fn exact_export_holds_only_on_selected_authorized_documents() {
        let db = projected_fixture();
        let export = |actor, body| dispatch(&db, &request(actor, "POST", "/exports/jsonld", body));
        let cold = json!({"mode":"subtree", "id":"projection-example"});
        for body in [
            json!({"mode":"forest"}),
            cold.clone(),
            json!({"mode":"neighborhood","roots":[{"id":"projection-example","depth":0}]}),
        ] {
            let error = export(ACTOR, body).err().unwrap();
            assert_eq!(error.status, 503);
        }
        let hot = export(
            ACTOR,
            json!({"mode":"subtree", "id":"projection-reference"}),
        )
        .unwrap();
        assert_eq!(hot.body["nodes"][0]["id"], "projection-reference");

        let neighborhood = |depth| json!({"mode":"neighborhood","roots":[{"id":"projection-reference","depth":depth}]});
        let boundary = export(ACTOR, neighborhood(0)).unwrap().body;
        assert_eq!(boundary["nodes"], hot.body["nodes"]);
        assert_eq!(boundary["boundaries"][0]["id"], "projection-example");
        assert_eq!(export(ACTOR, neighborhood(1)).err().unwrap().status, 503);
        let outsider = "f".repeat(64);
        assert_eq!(export(&outsider, cold).err().unwrap().status, 404);
        let cold_neighborhood =
            json!({"mode":"neighborhood","roots":[{"id":"projection-example","depth":0}]});
        assert_eq!(
            export(&outsider, cold_neighborhood).err().unwrap().status,
            404
        );
        let plan = db
            .query(
                &format!(
                    "EXPLAIN QUERY PLAN {}",
                    crate::export::selected_nodes_query()
                ),
                &[json!("[\"projection-reference\",\"projection-example\"]")],
            )
            .unwrap();
        assert!(plan.iter().any(|row| {
            row["detail"].as_str().is_some_and(|detail| {
                detail.contains("SEARCH cold") && detail.contains("task_id=?")
            })
        }));
    }

    #[test]
    #[ignore = "run explicitly to measure exact node export batches"]
    fn profile_exact_export_node_batches() {
        use std::time::Instant;

        let db = projected_fixture();
        db.0.execute_batch(
            "WITH RECURSIVE ids(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM ids WHERE i<511)
             INSERT INTO nodes(id,path,title)
             SELECT 'hot-candidate-' || i, '/task/hot-candidate-' || i || '/', 'Hot' FROM ids",
        )
        .unwrap();
        let ids = (0..512)
            .map(|i| format!("hot-candidate-{i}"))
            .collect::<Vec<_>>();
        let mut batch = ids.iter().map(String::as_str).collect::<Vec<_>>();
        let sql = crate::export::selected_nodes_query();
        let sample = |ids: &[&str], expected_archived: usize| {
            let start = Instant::now();
            for _ in 0..100 {
                let mut count = 0;
                let mut archived = 0;
                for batch in ids.chunks(128) {
                    let rows = db.query(&sql, &[json!(batch).to_string().into()]).unwrap();
                    count += rows.len();
                    archived += rows.iter().filter(|row| row["archived"] == 1).count();
                }
                assert_eq!(count, ids.len());
                assert_eq!(archived, expected_archived);
            }
            println!(
                "100 × 512 selected nodes ({expected_archived} archived per sample), 4 indexed queries per call: {:?}",
                start.elapsed()
            );
        };
        sample(&batch, 0);
        batch[511] = "projection-example";
        sample(&batch, 1);
    }
}
