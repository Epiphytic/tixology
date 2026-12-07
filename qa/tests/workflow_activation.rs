mod common;

use base64::{Engine, engine::general_purpose::STANDARD};
use common::{Project, pubkey};
use serde_json::{Value, json};

const ACTIVATIONS: &str = "/workflow/activations";
const TREE_IRI: &str = "https://tixology.dev/workflows/predetermined-tree";
const POOL_IRI: &str = "https://tixology.dev/workflows/suggestion-pool";
const TREE: &str = "a23e82757619c128e391360eac49c0105d5c7f0a9de81d1e2aafba3b420bba4c";
const POOL: &str = "f9752df057ff6eb1fe70015972269a9318abb5dd41117901364803cc04d54f36";

fn project() -> Project {
    let p = Project::new();
    p.bootstrap();
    p
}

fn post(p: &Project, actor: u8, route: &str, body: Value, status: u16) -> Value {
    p.check(actor, "POST", route, Some(body), status)
}

fn request(workflow: &str, digest: Option<&str>, generation: u64, key: &str) -> Value {
    json!({
        "workflow": workflow,
        "digest": digest,
        "expected_generation": generation,
        "idempotency_key": key,
    })
}

fn write(p: &Project, body: Value, status: u16) -> Value {
    post(p, 1, ACTIVATIONS, body, status)
}

fn current(p: &Project, iri: &str) -> Value {
    let rows = p.check(1, "GET", ACTIVATIONS, None, 200);
    let mut matches = rows
        .as_array()
        .expect("activation readback is a list of current records")
        .iter()
        .filter(|row| row["workflow"] == iri);
    let row = matches.next().expect("current activation record");
    assert!(matches.next().is_none(), "one current record per workflow");
    row.clone()
}

fn assert_record(record: &Value, iri: &str, digest: Option<&str>, generation: u64) {
    assert_eq!(record["workflow"], iri);
    assert_eq!(record["generation"], generation);
    assert_eq!(record.get("digest"), Some(&json!(digest)));
    assert_eq!(record["actor"], pubkey(1));
    assert!(record["recorded_at"].as_i64().unwrap() > 0);
    let event_id = record["event_id"].as_str().expect("signed event ID");
    assert_eq!(event_id.len(), 64);
    assert!(event_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
}

fn phase(p: &Project) {
    post(
        p,
        1,
        "/phases",
        json!({"id":"release","path":"/task/release/"}),
        201,
    );
}

fn task(p: &Project, id: &str, path: &str) {
    post(p, 1, "/nodes", json!({"id":id,"path":path,"title":id}), 201);
}

fn accept(p: &Project, id: &str, body: Value, status: u16) -> Value {
    post(p, 1, &format!("/tasks/{id}/accept"), body, status)
}

fn workflow(p: &Project, id: &str) -> Value {
    p.check(1, "GET", &format!("/tasks/{id}/workflow"), None, 200)
}

#[test]
fn activation_read_and_write_require_signed_project_authority() {
    let p = project();
    p.check(1, "GET", ACTIVATIONS, None, 200);
    let body = request(TREE_IRI, Some(TREE), 0, "activate");
    assert_eq!(p.send("GET", ACTIVATIONS, b"", None).0, 401);
    assert_eq!(
        p.send("POST", ACTIVATIONS, body.to_string().as_bytes(), None)
            .0,
        401
    );

    for (actor, id, branch) in [
        (2, "task-approver", "/task/release/managed/"),
        (3, "workflow-reviewer", "/task/release/"),
    ] {
        post(
            &p,
            1,
            "/grants",
            json!({"id":id,"parent_id":"root-task","recipient":pubkey(actor),
                   "branch":branch,"actions":["read","approve"]}),
            201,
        );
    }
    post(
        &p,
        1,
        "/workflow/review-authority",
        json!({"grant":"workflow-reviewer","stage":"ontology"}),
        201,
    );

    phase(&p);
    task(&p, "managed", "/task/release/managed/");
    for actor in [2, 3] {
        p.check(actor, "GET", "/nodes/managed", None, 200);
        p.check(actor, "GET", ACTIVATIONS, None, 403);
        post(&p, actor, ACTIVATIONS, body.clone(), 403);
    }

    let receipt = write(&p, body, 200);
    assert_record(&receipt, TREE_IRI, Some(TREE), 1);
    let readback = current(&p, TREE_IRI);
    assert_record(&readback, TREE_IRI, Some(TREE), 1);
    assert_eq!(readback["event_id"], receipt["event_id"]);
    assert_eq!(readback["version"], "1.0.0");
    let unsupported = readback["unadapted_transitions"].as_array().unwrap();
    for transition in [
        "https://tixology.dev/workflows/reviewed-build#integrate-transition",
        "https://tixology.dev/workflows/reviewed-build#closeout-transition",
    ] {
        assert!(
            unsupported.contains(&json!(transition)),
            "{transition} missing"
        );
    }
}

#[test]
fn activation_rejects_unknown_packages_and_mismatched_workflow_ids() {
    let p = project();
    let unknown_digest = "0".repeat(64);
    let unknown_iri = "https://tixology.dev/workflows/unknown";
    for (iri, digest, key) in [
        (TREE_IRI, Some(unknown_digest.as_str()), "unknown-version"),
        (TREE_IRI, Some(POOL), "different-builtin"),
        (unknown_iri, Some(TREE), "unknown-iri"),
        (unknown_iri, None, "unknown-deactivation"),
    ] {
        write(&p, request(iri, digest, 0, key), 400);
    }
    assert_eq!(p.check(1, "GET", ACTIVATIONS, None, 200), json!([]));
}

#[test]
fn missing_or_invalid_digest_cannot_deactivate_an_active_workflow() {
    let p = project();
    let active = write(&p, request(TREE_IRI, Some(TREE), 0, "activate"), 200);
    let deactivate = request(TREE_IRI, None, 1, "deactivate");
    let mut missing = deactivate.clone();
    missing.as_object_mut().unwrap().remove("digest");
    write(&p, missing, 400);
    for invalid in [
        json!(false),
        json!(123),
        json!([]),
        json!({}),
        json!(""),
        json!("A".repeat(64)),
    ] {
        let mut body = deactivate.clone();
        body["digest"] = invalid;
        write(&p, body, 400);
    }
    let malformed =
        br#"{"workflow":"https://tixology.dev/workflows/predetermined-tree","digest":null,"#;
    let auth = p.signed(1, "POST", ACTIVATIONS, malformed);
    let (status, response) = p.send("POST", ACTIVATIONS, malformed, Some(&auth));
    assert_eq!(
        status, 400,
        "malformed request returned {status}: {response}"
    );
    let mut extra = deactivate.clone();
    extra["unexpected"] = json!(true);
    write(&p, extra, 400);

    let readback = current(&p, TREE_IRI);
    assert_record(&readback, TREE_IRI, Some(TREE), 1);
    assert_eq!(readback["event_id"], active["event_id"]);
    let revoked = write(&p, deactivate, 200);
    assert_record(&revoked, TREE_IRI, None, 2);
}

#[test]
fn generations_reject_future_writes_and_fence_an_activate_deactivate_reactivate_cycle() {
    let p = project();
    write(&p, request(TREE_IRI, Some(TREE), 2, "future-first"), 409);
    let first = write(&p, request(TREE_IRI, Some(TREE), 0, "activate"), 200);
    assert_record(&first, TREE_IRI, Some(TREE), 1);
    write(&p, request(TREE_IRI, None, 0, "stale"), 409);
    write(&p, request(TREE_IRI, None, 2, "future"), 409);
    let second = write(&p, request(TREE_IRI, None, 1, "deactivate"), 200);
    assert_record(&second, TREE_IRI, None, 2);
    let third = write(&p, request(TREE_IRI, Some(TREE), 2, "restore"), 200);
    assert_record(&third, TREE_IRI, Some(TREE), 3);
    write(&p, request(TREE_IRI, None, 1, "aba"), 409);
    let readback = current(&p, TREE_IRI);
    assert_record(&readback, TREE_IRI, Some(TREE), 3);
    assert_eq!(readback["event_id"], third["event_id"]);
}

#[test]
fn a_fresh_signed_retry_returns_the_original_receipt_for_the_exact_body() {
    let p = project();
    let body = request(TREE_IRI, Some(TREE), 0, "activate");
    let bytes = body.to_string();
    let auth = p.signed(1, "POST", ACTIVATIONS, bytes.as_bytes());
    let encoded = auth.strip_prefix("Nostr ").unwrap();
    let signed_event: Value = serde_json::from_slice(&STANDARD.decode(encoded).unwrap()).unwrap();

    let (status, response) = p.send("POST", ACTIVATIONS, bytes.as_bytes(), Some(&auth));
    assert_eq!(
        status, 200,
        "POST {ACTIVATIONS} returned {status}: {response}"
    );
    let original: Value = serde_json::from_str(&response).unwrap();
    assert_record(&original, TREE_IRI, Some(TREE), 1);
    assert_eq!(original["event_id"], signed_event["id"]);

    let (status, response) = p.send("POST", ACTIVATIONS, bytes.as_bytes(), Some(&auth));
    assert_eq!(
        status, 409,
        "reused signed event returned {status}: {response}"
    );

    let revoked = write(&p, request(TREE_IRI, None, 1, "deactivate"), 200);
    assert_eq!(write(&p, body.clone(), 200), original);
    write(&p, request(TREE_IRI, Some(TREE), 2, "activate"), 409);
    let changed_bytes = serde_json::to_string_pretty(&body).unwrap();
    let auth = p.signed(1, "POST", ACTIVATIONS, changed_bytes.as_bytes());
    let (status, response) = p.send("POST", ACTIVATIONS, changed_bytes.as_bytes(), Some(&auth));
    assert_eq!(
        status, 409,
        "changed request bytes returned {status}: {response}"
    );

    let readback = current(&p, TREE_IRI);
    assert_record(&readback, TREE_IRI, None, 2);
    assert_eq!(readback["event_id"], revoked["event_id"]);
}

#[test]
fn activation_generations_and_operation_keys_are_project_local() {
    let first = project();
    let second = project();
    write(&first, request(TREE_IRI, None, 0, "first-change"), 200);
    assert_eq!(second.check(1, "GET", ACTIVATIONS, None, 200), json!([]));

    phase(&second);
    task(&second, "fresh", "/task/release/fresh/");
    let pin = accept(&second, "fresh", json!({"workflow_digest":TREE}), 200);
    assert_eq!(pin["workflow"]["digest"], TREE);
    let receipt = write(
        &second,
        request(TREE_IRI, Some(TREE), 0, "first-change"),
        200,
    );
    assert_record(&receipt, TREE_IRI, Some(TREE), 1);
    assert_record(&current(&first, TREE_IRI), TREE_IRI, None, 1);
}

#[test]
fn deactivation_fences_only_new_explicit_managed_pins_for_its_workflow() {
    let p = project();
    phase(&p);
    for id in ["managed", "reviewed", "fresh", "sibling", "legacy", "batch"] {
        task(&p, id, &format!("/task/release/{id}/"));
    }
    post(
        &p,
        1,
        "/grants",
        json!({"id":"phase-reviewer","parent_id":"root-task","recipient":pubkey(2),
               "branch":"/task/release/","actions":["read","approve"]}),
        201,
    );
    post(
        &p,
        1,
        "/phases/authority",
        json!({"grant":"phase-reviewer"}),
        201,
    );

    write(&p, request(TREE_IRI, Some(TREE), 0, "activate-tree"), 200);
    let sibling = write(&p, request(POOL_IRI, Some(POOL), 0, "activate-pool"), 200);
    let tree_selection = json!({"workflow_digest":TREE});
    let original = accept(&p, "managed", tree_selection.clone(), 200);
    assert_eq!(original["workflow"]["digest"], TREE);
    accept(&p, "reviewed", tree_selection.clone(), 200);
    let before = workflow(&p, "managed");
    let phase_review = |state: &Value| {
        json!({
            "idempotency_key":"phase-review",
            "workflow_digest":TREE,
            "transition":"https://tixology.dev/workflows/reviewed-build#accept-phase-transition",
            "expected_state":"https://tixology.dev/workflows/reviewed-build#phase-dependency-review",
            "expected_revision":state["work_revision"],
        })
    };
    let reviewed_route = "/tasks/reviewed/workflow/events";
    let prior_review = phase_review(&workflow(&p, "reviewed"));
    let prior_receipt = post(&p, 2, reviewed_route, prior_review.clone(), 200);
    let reviewed = workflow(&p, "reviewed");
    assert_eq!(reviewed["receipts"], json!([prior_receipt]));

    write(&p, request(TREE_IRI, None, 1, "deactivate"), 200);
    assert_eq!(workflow(&p, "reviewed"), reviewed);
    assert_eq!(
        post(&p, 2, reviewed_route, prior_review, 200),
        prior_receipt
    );
    assert_eq!(workflow(&p, "managed"), before);
    assert_eq!(accept(&p, "managed", tree_selection.clone(), 200), original);

    let review = phase_review(&before);
    let event_route = "/tasks/managed/workflow/events";
    let receipt = post(&p, 2, event_route, review.clone(), 200);
    assert_eq!(receipt["actor"], pubkey(2));
    assert_eq!(
        receipt["to_state"],
        "https://tixology.dev/workflows/reviewed-build#enrollment"
    );
    assert_eq!(post(&p, 2, event_route, review.clone(), 200), receipt);
    let after_review = workflow(&p, "managed");
    assert_eq!(after_review["workflow"]["digest"], TREE);
    assert_eq!(after_review["workflow"]["state"], receipt["to_state"]);
    assert_eq!(after_review["receipts"], json!([receipt]));

    accept(&p, "fresh", tree_selection.clone(), 409);
    assert!(workflow(&p, "fresh")["workflow"].is_null());
    let pool_readback = current(&p, POOL_IRI);
    assert_record(&pool_readback, POOL_IRI, Some(POOL), 1);
    assert_eq!(pool_readback["event_id"], sibling["event_id"]);
    let other_pin = accept(&p, "sibling", json!({"workflow_digest":POOL}), 200);
    assert_eq!(other_pin["workflow"]["digest"], POOL);

    accept(&p, "legacy", json!({}), 200);
    post(
        &p,
        1,
        "/phases/release/accept",
        json!({"tasks":["batch"]}),
        200,
    );
    task(&p, "standalone", "/task/standalone/");
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    let mut ids: Vec<_> = ready
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["id"].as_str().unwrap())
        .collect();
    ids.sort_unstable();
    assert_eq!(ids, ["batch", "legacy", "standalone"]);
    for id in ids {
        assert!(workflow(&p, id)["workflow"].is_null());
        let claim = post(
            &p,
            1,
            &format!("/tasks/{id}/claim"),
            json!({"lease_seconds":60}),
            200,
        );
        assert_eq!(claim["task"]["id"], id);
    }

    write(&p, request(TREE_IRI, Some(TREE), 2, "restore"), 200);
    assert_eq!(
        accept(&p, "fresh", tree_selection, 200)["workflow"]["digest"],
        TREE
    );
    assert_eq!(post(&p, 2, event_route, review, 200), receipt);
    assert_eq!(workflow(&p, "managed"), after_review);
}
