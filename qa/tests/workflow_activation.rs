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
    #[cfg(feature = "workflow-role-preview")]
    {
        let pin = accept(&second, "fresh", json!({"workflow_digest":TREE}), 200);
        assert_eq!(pin["workflow"]["digest"], TREE);
    }
    let receipt = write(
        &second,
        request(TREE_IRI, Some(TREE), 0, "first-change"),
        200,
    );
    assert_record(&receipt, TREE_IRI, Some(TREE), 1);
    assert_record(&current(&first, TREE_IRI), TREE_IRI, None, 1);
    #[cfg(not(feature = "workflow-role-preview"))]
    {
        let denied = accept(&second, "fresh", json!({"workflow_digest":TREE}), 409);
        assert_eq!(
            denied["error"],
            "new workflow pins require a workflow-role-preview host"
        );
        assert!(workflow(&second, "fresh")["workflow"].is_null());
    }
}

#[cfg(feature = "workflow-role-preview")]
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

const PACKAGES: &str = "/workflow/packages";
const CANARY_VERSION: &str = "1.0.1+project.canary";
const TREE_SOURCE: &str = include_str!("../../crates/workflow/packages/predetermined-tree.ttl");
const POOL_SOURCE: &str = include_str!("../../crates/workflow/packages/suggestion-pool.ttl");
#[cfg(feature = "workflow-role-preview")]
const BUILD: &str = "https://tixology.dev/workflows/reviewed-build#";

fn canonical_digest(turtle: &str) -> String {
    tixology_workflow::Package::parse_turtle(turtle)
        .expect("QA source must be a valid package")
        .digest()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn package_request(turtle: &str) -> Value {
    json!({"digest":canonical_digest(turtle),"turtle":turtle})
}

fn versioned(source: &str, version: &str) -> String {
    source.replace("w:version \"1.0.0\"", &format!("w:version \"{version}\""))
}

fn canary(source: &str) -> Value {
    let turtle = versioned(source, CANARY_VERSION);
    let original = tixology_workflow::Package::parse_turtle(source).unwrap();
    let alternate = tixology_workflow::Package::parse_turtle(&turtle).unwrap();
    assert_eq!(original.contract_digest(), alternate.contract_digest());
    assert_ne!(original.digest(), alternate.digest());
    package_request(&turtle)
}

fn signed_post(p: &Project, actor: u8, route: &str, body: &Value) -> (u16, String) {
    let body = body.to_string();
    let auth = p.signed(actor, "POST", route, body.as_bytes());
    p.send("POST", route, body.as_bytes(), Some(&auth))
}

#[test]
fn admission_is_admin_only_and_replays_the_original_canonical_receipt() {
    let p = project();
    let body = canary(TREE_SOURCE);
    let bytes = body.to_string();
    let auth = p.signed(1, "POST", PACKAGES, bytes.as_bytes());
    let signed_event: Value = serde_json::from_slice(
        &STANDARD
            .decode(auth.strip_prefix("Nostr ").unwrap())
            .unwrap(),
    )
    .unwrap();
    let (status, response) = p.send("POST", PACKAGES, bytes.as_bytes(), Some(&auth));
    assert_eq!(status, 200, "POST {PACKAGES} returned {status}: {response}");
    let receipt: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(receipt["workflow"], TREE_IRI);
    assert_eq!(receipt["version"], CANARY_VERSION);
    assert_eq!(receipt["digest"], body["digest"]);
    assert_eq!(receipt["actor"], pubkey(1));
    assert_eq!(receipt["event_id"], signed_event["id"]);
    assert!(receipt["recorded_at"].as_i64().unwrap() > 0);

    assert_eq!(p.send("POST", PACKAGES, bytes.as_bytes(), None).0, 401);
    post(
        &p,
        1,
        "/grants",
        json!({"id":"task-approver","parent_id":"root-task","recipient":pubkey(2),
               "branch":"/task/release/","actions":["read","approve"]}),
        201,
    );
    let denied = signed_post(&p, 2, PACKAGES, &body);
    assert_eq!(denied.0, 403, "{}", denied.1);
    assert_eq!(denied, signed_post(&p, 2, PACKAGES, &canary(POOL_SOURCE)));
    assert_eq!(post(&p, 1, PACKAGES, body.clone(), 200), receipt);

    let reformatted = package_request(&format!(
        "# Canonical replay with different signed bytes\n{}",
        body["turtle"].as_str().unwrap()
    ));
    assert_eq!(reformatted["digest"], body["digest"]);
    assert_ne!(reformatted["turtle"], body["turtle"]);
    assert_eq!(post(&p, 1, PACKAGES, reformatted, 200), receipt);
    assert_eq!(p.check(1, "GET", ACTIVATIONS, None, 200), json!([]));
}

#[test]
fn admission_rejects_changed_contract_invalid_version_and_invalid_request() {
    let p = project();
    let body = canary(TREE_SOURCE);
    let source = body["turtle"].as_str().unwrap();
    for (label, changed) in [
        (
            "guard",
            source.replacen("w:independentReviewer", "w:phaseReady", 1),
        ),
        (
            "operation",
            source.replacen("w:reviewPhaseDependencies", "w:reviewTix", 1),
        ),
        (
            "workflow IRI",
            source.replace(TREE_IRI, "https://tixology.dev/workflows/authored"),
        ),
        ("official version", versioned(TREE_SOURCE, "1.0.1")),
        ("empty label", versioned(TREE_SOURCE, "1.0.1+project.")),
        (
            "extra plus",
            versioned(TREE_SOURCE, "1.0.1+test+project.canary"),
        ),
    ] {
        let changed = package_request(&changed);
        assert_ne!(changed["digest"], body["digest"], "{label}");
        let (status, response) = signed_post(&p, 1, PACKAGES, &changed);
        assert_eq!(status, 400, "{label} returned {status}: {response}");
    }

    let mut spoofed = body.clone();
    spoofed["digest"] = json!(canonical_digest(POOL_SOURCE));
    post(&p, 1, PACKAGES, spoofed, 400);
    let mut extra = body.clone();
    extra["activate"] = json!(true);
    post(&p, 1, PACKAGES, extra, 400);
    post(&p, 1, PACKAGES, json!({"turtle":source}), 400);
    post(&p, 1, PACKAGES, json!({"digest":body["digest"]}), 400);

    let pad = |size| {
        let comment_bytes = "# \n".len() + 1; // The JSON encoding adds one byte for the newline.
        let padding = "x".repeat(size - body.to_string().len() - comment_bytes);
        let request = package_request(&format!("# {padding}\n{source}"));
        assert_eq!(request.to_string().len(), size);
        assert_eq!(request["digest"], body["digest"]);
        request
    };
    post(&p, 1, PACKAGES, pad(64 * 1024 + 1), 413);
    let receipt = post(&p, 1, PACKAGES, pad(64 * 1024), 200);
    assert_eq!(receipt["digest"], body["digest"]);
    assert_eq!(post(&p, 1, PACKAGES, body.clone(), 200), receipt);
}

#[test]
fn admitted_packages_and_selections_are_project_local() {
    let first = project();
    let second = project();
    let body = canary(POOL_SOURCE);
    let digest = body["digest"].as_str().unwrap();
    let first_receipt = post(&first, 1, PACKAGES, body.clone(), 200);
    assert_eq!(first_receipt["workflow"], POOL_IRI);
    assert_eq!(first_receipt["version"], CANARY_VERSION);
    assert_eq!(first_receipt["digest"], digest);
    let selection = request(POOL_IRI, Some(digest), 0, "select-canary");
    write(&first, selection.clone(), 200);
    write(&second, selection.clone(), 400);
    assert_eq!(second.check(1, "GET", ACTIVATIONS, None, 200), json!([]));
    phase(&second);
    task(&second, "fresh", "/task/release/fresh/");
    accept(&second, "fresh", json!({"workflow_digest":digest}), 400);

    let second_receipt = post(&second, 1, PACKAGES, body.clone(), 200);
    assert_eq!(second_receipt["digest"], digest);
    assert_ne!(second_receipt["event_id"], first_receipt["event_id"]);
    accept(&second, "fresh", json!({"workflow_digest":digest}), 400);
    write(&second, selection, 200);
    assert_record(&current(&second, POOL_IRI), POOL_IRI, Some(digest), 1);
    let pin = json!({"workflow_digest": digest});
    #[cfg(feature = "workflow-role-preview")]
    assert_eq!(
        accept(&second, "fresh", pin, 200)["workflow"]["digest"],
        digest
    );
    #[cfg(not(feature = "workflow-role-preview"))]
    {
        let before = workflow(&second, "fresh");
        assert!(before["workflow"].is_null());
        let denied = accept(&second, "fresh", pin, 409);
        assert_eq!(
            denied["error"],
            "new workflow pins require a workflow-role-preview host"
        );
        assert_eq!(workflow(&second, "fresh"), before);
        assert_eq!(second.check(1, "GET", "/tasks/ready", None, 200), json!([]));
        accept(&second, "fresh", json!({}), 200);
        let ready = second.check(1, "GET", "/tasks/ready", None, 200);
        assert_eq!(ready[0]["id"], "fresh");
    }
}

#[cfg(feature = "workflow-role-preview")]
fn phase_review_request(state: &Value, digest: &str) -> Value {
    json!({
        "idempotency_key":"phase-review",
        "workflow_digest":digest,
        "transition":format!("{BUILD}accept-phase-transition"),
        "expected_state":format!("{BUILD}phase-dependency-review"),
        "expected_revision":state["work_revision"],
    })
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn activation_of_either_admitted_version_fences_only_future_explicit_pins() {
    for (iri, builtin, source) in [(TREE_IRI, TREE, TREE_SOURCE), (POOL_IRI, POOL, POOL_SOURCE)] {
        let p = project();
        phase(&p);
        for id in ["old", "alternate", "legacy", "fresh"] {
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
        post(
            &p,
            1,
            "/grants",
            json!({"id":"old-reader","parent_id":"root-task","recipient":pubkey(3),
                   "branch":"/task/release/old/","actions":["read"]}),
            201,
        );

        let body = canary(source);
        let digest = body["digest"].as_str().unwrap();
        let unknown = versioned(source, "1.0.1+project.unknown");
        let unknown = canonical_digest(&unknown);
        let original_pin = json!({"workflow_digest":builtin});
        let alternate_pin = json!({"workflow_digest":digest});
        let initial = accept(&p, "old", original_pin.clone(), 200);
        let old_before = workflow(&p, "old");
        assert_eq!(old_before["workflow"]["digest"], builtin);
        assert_eq!(canonical_digest(source), builtin);

        write(&p, request(iri, Some(builtin), 0, "select-builtin"), 200);
        let builtin_activation = current(&p, iri);
        let old_event = phase_review_request(&old_before, builtin);
        let old_receipt = (iri == TREE_IRI)
            .then(|| post(&p, 2, "/tasks/old/workflow/events", old_event.clone(), 200));
        let old_after = workflow(&p, "old");

        let receipt = post(&p, 1, PACKAGES, body.clone(), 200);
        assert_eq!(receipt["workflow"], iri);
        assert_eq!(receipt["version"], CANARY_VERSION);
        assert_eq!(receipt["digest"], digest);
        let denial = signed_post(&p, 2, "/tasks/alternate/accept", &alternate_pin);
        assert_eq!(denial.0, 400, "{}", denial.1);
        assert_eq!(
            denial,
            signed_post(
                &p,
                2,
                "/tasks/alternate/accept",
                &json!({"workflow_digest":unknown})
            )
        );
        assert!(workflow(&p, "alternate")["workflow"].is_null());
        assert_eq!(current(&p, iri), builtin_activation);

        write(&p, request(iri, Some(digest), 1, "select-canary"), 200);
        let selected = current(&p, iri);
        assert_record(&selected, iri, Some(digest), 2);
        assert_eq!(selected["version"], CANARY_VERSION);
        assert_eq!(
            selected["unadapted_transitions"],
            builtin_activation["unadapted_transitions"]
        );
        accept(&p, "fresh", original_pin.clone(), 409);
        assert!(workflow(&p, "fresh")["workflow"].is_null());
        let replayed = accept(&p, "old", original_pin.clone(), 200);
        assert_eq!(replayed["accepted_at"], initial["accepted_at"]);
        assert_eq!(replayed["accepted_by"], initial["accepted_by"]);
        assert_eq!(replayed["workflow"], old_after["workflow"]);
        assert_eq!(workflow(&p, "old"), old_after);
        if let Some(receipt) = &old_receipt {
            assert_eq!(
                post(&p, 2, "/tasks/old/workflow/events", old_event.clone(), 200),
                *receipt
            );
        }

        accept(&p, "alternate", alternate_pin.clone(), 200);
        let alternate = workflow(&p, "alternate");
        assert_eq!(alternate["workflow"]["digest"], digest);
        assert_eq!(
            alternate["workflow"]["state"],
            old_before["workflow"]["state"]
        );
        assert_eq!(alternate["steps"], old_before["steps"]);
        assert!(!alternate["steps"].as_array().unwrap().is_empty());
        assert_ne!(alternate["steps"][0]["unavailable"], "missing_adapter");

        let mut foreign = phase_review_request(&old_after, digest);
        foreign["transition"] = alternate["steps"][0]["transition"].clone();
        let no_adapter = signed_post(&p, 3, "/tasks/old/workflow/events", &foreign);
        assert_eq!(no_adapter.0, 409, "{}", no_adapter.1);
        assert!(
            no_adapter
                .1
                .contains("workflow transition has no installed adapter")
        );
        foreign["workflow_digest"] = json!(unknown);
        assert_eq!(
            no_adapter,
            signed_post(&p, 3, "/tasks/old/workflow/events", &foreign)
        );

        let mut old_bad = old_event.clone();
        let mut alternate_bad = phase_review_request(&alternate, digest);
        for event in [&mut old_bad, &mut alternate_bad] {
            event["transition"] = alternate["steps"][0]["transition"].clone();
            if iri == TREE_IRI {
                event["proposal_id"] = json!("unexpected");
            }
        }
        let bad_shape = signed_post(&p, 2, "/tasks/old/workflow/events", &old_bad);
        assert_eq!(bad_shape.0, 400, "{}", bad_shape.1);
        assert_eq!(
            bad_shape,
            signed_post(&p, 2, "/tasks/alternate/workflow/events", &alternate_bad)
        );

        let alternate_event = phase_review_request(&alternate, digest);
        let alternate_receipt = (iri == TREE_IRI).then(|| {
            let receipt = post(
                &p,
                2,
                "/tasks/alternate/workflow/events",
                alternate_event.clone(),
                200,
            );
            assert_eq!(receipt["actor"], pubkey(2));
            assert_eq!(receipt["workflow_digest"], digest);
            assert_eq!(receipt["to_state"], format!("{BUILD}enrollment"));
            receipt
        });
        let alternate_after = workflow(&p, "alternate");

        accept(&p, "legacy", json!({}), 200);
        assert!(workflow(&p, "legacy")["workflow"].is_null());
        write(&p, request(iri, None, 2, "deactivate-canary"), 200);
        accept(&p, "fresh", alternate_pin.clone(), 400);
        accept(&p, "fresh", original_pin.clone(), 409);
        write(&p, request(iri, Some(builtin), 3, "restore-builtin"), 200);
        accept(&p, "fresh", alternate_pin, 400);
        assert_eq!(
            accept(&p, "fresh", original_pin, 200)["workflow"]["digest"],
            builtin
        );
        assert!(workflow(&p, "legacy")["workflow"].is_null());
        assert_eq!(workflow(&p, "old"), old_after);
        assert_eq!(workflow(&p, "alternate"), alternate_after);
        if let Some(receipt) = alternate_receipt {
            assert_eq!(
                post(
                    &p,
                    2,
                    "/tasks/alternate/workflow/events",
                    alternate_event,
                    200
                ),
                receipt
            );
        }
    }
}

#[cfg(feature = "workflow-role-preview")]
fn provision_enrollment(
    p: &Project,
    id: &str,
    digest: &str,
    revision: &Value,
    issuer: u8,
    builder: u8,
    key: &str,
    status: u16,
) -> Value {
    let node = p.check(1, "GET", &format!("/nodes/{id}"), None, 200);
    let branch = &node["path"];
    post(
        p,
        issuer,
        "/tasks/provision",
        json!({
            "idempotency_key":key,"assignee":pubkey(builder),"nogrants":true,
            "grants":[{"action":"claim","branch":branch},{"action":"read","branch":branch}],
            "workflow_enrollment":{"task":id,"digest":digest,"revision":revision}
        }),
        status,
    )
}

#[cfg(feature = "workflow-role-preview")]
fn ontology_review_step(p: &Project, id: &str, digest: &str) -> Value {
    use sha2::{Digest, Sha256};

    let state = workflow(p, id);
    let revision = &state["work_revision"];
    let route = format!("/tasks/{id}/workflow/events");
    let provision = provision_enrollment(
        p,
        id,
        digest,
        revision,
        6,
        4,
        &format!("worktree-{id}"),
        201,
    );
    let grant = &provision["grants"][0]["id"];
    post(
        p,
        4,
        &route,
        json!({
            "idempotency_key":"enroll-worktree","workflow_digest":digest,
            "transition":format!("{BUILD}enroll-transition"),"expected_state":state["workflow"]["state"],
            "expected_revision":revision,"enrollment_grant_id":grant
        }),
        200,
    );

    let state = workflow(p, id);
    let patch = include_str!("../fixtures/workflow-builder.patch");
    post(
        p,
        4,
        &route,
        json!({
            "idempotency_key":"submit-builder-patch","workflow_digest":digest,
            "transition":format!("{BUILD}submit-transition"),"expected_state":state["workflow"]["state"],
            "expected_revision":state["work_revision"],"enrollment_grant_id":grant,
            "artifact":{"base":"b".repeat(40),"head":"a".repeat(40),
                        "sha256":format!("{:x}", Sha256::digest(patch.as_bytes())),"patch":patch}
        }),
        200,
    );

    let state = workflow(p, id);
    assert_eq!(state["workflow"]["state"], format!("{BUILD}ontology-ready"));
    let step = &state["steps"][0];
    assert_eq!(step["review_stage"], "ontology");
    assert_ne!(step["unavailable"], "missing_adapter");
    step.clone()
}

#[cfg(feature = "workflow-role-preview")]
fn review_and_issuer_grants(p: &Project) {
    for (grant, recipient, actions, delegable) in [
        ("phase-reviewer", 2, json!(["read", "approve"]), false),
        (
            "enrollment-issuer",
            6,
            json!(["read", "write", "claim"]),
            true,
        ),
    ] {
        post(
            p,
            1,
            "/grants",
            json!({"id":grant,"parent_id":"root-task","recipient":pubkey(recipient),
                   "branch":"/task/release/","actions":actions,"delegable":delegable}),
            201,
        );
    }
    post(
        p,
        1,
        "/phases/authority",
        json!({"grant":"phase-reviewer"}),
        201,
    );
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn admitted_phase_package_exposes_the_same_artifact_review_stage_as_the_builtin() {
    let p = project();
    let body = canary(TREE_SOURCE);
    let digest = body["digest"].as_str().unwrap();
    post(&p, 1, PACKAGES, body.clone(), 200);

    phase(&p);
    review_and_issuer_grants(&p);

    let mut stages = Vec::new();
    for (id, digest) in [("old", TREE), ("alternate", digest)] {
        if id == "alternate" {
            write(&p, request(TREE_IRI, Some(digest), 0, "select-canary"), 200);
        }
        task(&p, id, &format!("/task/release/{id}/"));
        accept(
            &p,
            id,
            json!({"workflow_digest":digest,"enrollment_issuer":pubkey(6)}),
            200,
        );
        post(
            &p,
            2,
            &format!("/tasks/{id}/workflow/events"),
            phase_review_request(&workflow(&p, id), digest),
            200,
        );
        stages.push(ontology_review_step(&p, id, digest));
    }
    assert_eq!(stages[0], stages[1]);
}

#[cfg(feature = "workflow-role-preview")]
const MIGRATE: &str = "/tasks/managed/workflow/migrate";

#[cfg(feature = "workflow-role-preview")]
fn migration_project() -> (Project, Value, Value) {
    let p = project();
    phase(&p);
    task(&p, "managed", "/task/release/managed/");
    review_and_issuer_grants(&p);
    let accepted = accept(
        &p,
        "managed",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(6)}),
        200,
    );
    let admission = post(&p, 1, PACKAGES, canary(TREE_SOURCE), 200);
    (p, accepted, admission)
}

#[cfg(feature = "workflow-role-preview")]
fn migration_request(
    before: &Value,
    target: &str,
    migration_generation: u64,
    activation_generation: u64,
    key: &str,
) -> Value {
    json!({
        "expected_workflow_digest":before["workflow"]["digest"],
        "expected_work_revision":before["work_revision"],
        "expected_state":before["workflow"]["state"],
        "expected_migration_generation":migration_generation,
        "expected_activation_generation":activation_generation,
        "target_workflow_digest":target,
        "target_state":before["workflow"]["state"],
        "idempotency_key":key,
    })
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_preserves_unstarted_work_and_fences_old_signed_actions() {
    let (p, accepted, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    let before = workflow(&p, "managed");
    let initial_state = format!("{BUILD}phase-dependency-review");
    assert_eq!(before["workflow"]["state"], initial_state);
    assert_eq!(before["receipts"], json!([]));
    assert_eq!(before["workflow"]["enrollment_issuer"], pubkey(6));

    task(&p, "legacy", "/task/release/legacy/");
    accept(&p, "legacy", json!({}), 200);
    let ready = p.check(1, "GET", "/tasks/ready", None, 200);
    let ready_ids: Vec<_> = ready
        .as_array()
        .unwrap()
        .iter()
        .map(|row| &row["id"])
        .collect();
    assert_eq!(ready_ids, [&json!("legacy")]);
    let node = p.check(1, "GET", "/nodes/managed", None, 200);

    let events = "/tasks/managed/workflow/events";
    let old_step = phase_review_request(&before, TREE).to_string();
    let old_step_auth = p.signed(2, "POST", events, old_step.as_bytes());

    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);
    let policy = current(&p, TREE_IRI);
    let body = migration_request(&before, target, 0, 1, "migrate");
    let bytes = body.to_string();
    let auth = p.signed(1, "POST", MIGRATE, bytes.as_bytes());
    let signed_event: Value = serde_json::from_slice(
        &STANDARD
            .decode(auth.strip_prefix("Nostr ").unwrap())
            .unwrap(),
    )
    .unwrap();
    let (status, response) = p.send("POST", MIGRATE, bytes.as_bytes(), Some(&auth));
    assert_eq!(status, 200, "POST {MIGRATE} returned {status}: {response}");
    let receipt: Value = serde_json::from_str(&response).unwrap();
    assert_eq!(receipt["task_id"], "managed");
    assert_eq!(receipt["workflow_id"], TREE_IRI);
    assert_eq!(receipt["old_digest"], TREE);
    assert_eq!(receipt["new_digest"], target);
    assert_eq!(receipt["state"], initial_state);
    assert_eq!(receipt["work_revision"], before["work_revision"]);
    assert_eq!(receipt["activation_generation"], 1);
    for field in [
        "source_transition",
        "source_event_id",
        "source_workflow_digest",
    ] {
        assert!(receipt.get(field).is_none(), "{field}: {receipt}");
    }
    assert_eq!(receipt["generation"], 1);
    assert_eq!(receipt["actor"], pubkey(1));
    assert_eq!(receipt["event_id"], signed_event["id"]);
    assert!(receipt["recorded_at"].as_i64().unwrap() > 0);

    let after = workflow(&p, "managed");
    let mut pin = before["workflow"].clone();
    pin["digest"] = json!(target);
    pin["version"] = json!(CANARY_VERSION);
    for (name, value) in pin.as_object().unwrap() {
        assert_eq!(&after["workflow"][name], value, "pin field {name}");
    }
    assert_eq!(after["work_revision"], before["work_revision"]);
    assert_eq!(after["steps"], before["steps"]);
    assert_eq!(after["receipts"], json!([]));
    assert_eq!(after["pin_migration_generation"], 1);
    assert_eq!(after["pin_migrations"], json!([receipt]));
    let reader = p.check(2, "GET", "/tasks/managed/workflow", None, 200);
    assert_eq!(reader["pin_migration_generation"], 1);
    assert_eq!(reader["pin_migrations"], after["pin_migrations"]);
    p.check(3, "GET", "/tasks/managed/workflow", None, 404);
    assert_eq!(p.check(1, "GET", "/nodes/managed", None, 200), node);
    assert_eq!(p.check(1, "GET", "/tasks/ready", None, 200), ready);
    assert_eq!(current(&p, TREE_IRI), policy);
    assert_eq!(post(&p, 1, PACKAGES, canary(TREE_SOURCE), 200), admission);

    let accepted_again = accept(&p, "managed", json!({"workflow_digest":target}), 200);
    for field in ["accepted_at", "accepted_by"] {
        assert!(!accepted[field].is_null());
        assert_eq!(accepted_again[field], accepted[field]);
    }
    accept(&p, "managed", json!({"workflow_digest":TREE}), 409);
    let (status, response) = p.send("POST", events, old_step.as_bytes(), Some(&old_step_auth));
    assert_eq!(status, 409, "old signed step returned {status}: {response}");
    assert_eq!(workflow(&p, "managed"), after);

    let new_step = phase_review_request(&after, target);
    let review = post(&p, 2, events, new_step, 200);
    assert_eq!(review["workflow_digest"], target);
    assert_eq!(review["to_state"], format!("{BUILD}enrollment"));
    let progressed = workflow(&p, "managed");
    assert_eq!(progressed["workflow"]["state"], review["to_state"]);
    assert_eq!(progressed["receipts"], json!([review]));
    assert_eq!(progressed["pin_migrations"], after["pin_migrations"]);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_supports_the_suggestion_pool_initial_state() {
    let p = project();
    phase(&p);
    task(&p, "managed", "/task/release/managed/");
    accept(&p, "managed", json!({"workflow_digest":POOL}), 200);
    let before = workflow(&p, "managed");
    let admission = post(&p, 1, PACKAGES, canary(POOL_SOURCE), 200);
    let target = admission["digest"].as_str().unwrap();
    write(&p, request(POOL_IRI, Some(target), 0, "select-pool"), 200);

    let receipt = post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, target, 0, 1, "migrate-pool"),
        200,
    );
    let after = workflow(&p, "managed");
    assert_eq!(receipt["workflow_id"], POOL_IRI);
    assert_eq!(receipt["old_digest"], POOL);
    assert_eq!(receipt["state"], before["workflow"]["state"]);
    assert_eq!(after["workflow"]["digest"], target);
    assert_eq!(after["steps"], before["steps"]);
    assert_eq!(after["receipts"], json!([]));
    assert_eq!(after["pin_migrations"], json!([receipt]));
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_requires_admin_and_an_exact_request() {
    let (p, _, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);
    let before = workflow(&p, "managed");
    let body = migration_request(&before, target, 0, 1, "migrate");

    post(&p, 2, MIGRATE, body.clone(), 403);
    assert_eq!(
        p.send("POST", MIGRATE, body.to_string().as_bytes(), None).0,
        401
    );
    let malformed = br#"{"expected_workflow_digest":"incomplete","#;
    let auth = p.signed(1, "POST", MIGRATE, malformed);
    let (status, response) = p.send("POST", MIGRATE, malformed, Some(&auth));
    assert_eq!(
        status, 400,
        "malformed request returned {status}: {response}"
    );
    for field in body.as_object().unwrap().keys() {
        let mut missing = body.clone();
        missing.as_object_mut().unwrap().remove(field);
        let (status, response) = signed_post(&p, 1, MIGRATE, &missing);
        assert_eq!(status, 400, "missing {field} returned {status}: {response}");
    }
    for (field, value) in [
        ("unexpected", json!(true)),
        ("expected_work_revision", json!("1")),
        ("target_workflow_digest", json!(false)),
    ] {
        let mut invalid = body.clone();
        invalid[field] = value;
        post(&p, 1, MIGRATE, invalid, 400);
    }
    assert_eq!(workflow(&p, "managed"), before);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_requires_current_explicit_activation_and_fresh_pin_guards() {
    let (p, _, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    let before = workflow(&p, "managed");
    assert_eq!(p.check(1, "GET", ACTIVATIONS, None, 200), json!([]));
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, target, 0, 0, "migrate"),
        409,
    );
    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);
    task(&p, "canary", "/task/release/canary/");
    accept(&p, "canary", json!({"workflow_digest":target}), 200);
    let canary_before = workflow(&p, "canary");
    write(&p, request(TREE_IRI, None, 1, "disable-canary"), 200);
    let canary_route = "/tasks/canary/workflow/migrate";
    post(
        &p,
        1,
        canary_route,
        migration_request(&canary_before, TREE, 0, 2, "migrate-to-builtin"),
        409,
    );
    assert_eq!(workflow(&p, "canary"), canary_before);
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, target, 0, 1, "migrate"),
        409,
    );
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, target, 0, 2, "migrate"),
        409,
    );
    write(&p, request(TREE_IRI, Some(TREE), 2, "select-builtin"), 200);
    let builtin_receipt = post(
        &p,
        1,
        canary_route,
        migration_request(&canary_before, TREE, 0, 3, "migrate-to-builtin"),
        200,
    );
    assert_eq!(builtin_receipt["new_digest"], TREE);
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, target, 0, 3, "migrate"),
        409,
    );
    write(
        &p,
        request(TREE_IRI, Some(target), 3, "restore-canary"),
        200,
    );

    let body = migration_request(&before, target, 0, 4, "migrate");
    for (field, value) in [
        ("expected_workflow_digest", json!(target)),
        (
            "expected_work_revision",
            json!(before["work_revision"].as_u64().unwrap() + 1),
        ),
        ("expected_state", json!(format!("{BUILD}enrollment"))),
        ("expected_migration_generation", json!(1)),
        ("expected_activation_generation", json!(1)),
        ("target_state", json!(format!("{BUILD}enrollment"))),
    ] {
        let mut stale = body.clone();
        stale[field] = value;
        let (status, response) = signed_post(&p, 1, MIGRATE, &stale);
        assert_eq!(status, 409, "{field} returned {status}: {response}");
        assert_eq!(workflow(&p, "managed"), before);
    }
    post(&p, 1, MIGRATE, body, 200);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_replays_exact_signed_body_and_rejects_return_to_an_archived_digest() {
    let (p, _, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);
    let body = migration_request(&workflow(&p, "managed"), target, 0, 1, "migrate");
    let original = post(&p, 1, MIGRATE, body.clone(), 200);
    let after = workflow(&p, "managed");

    // Even with a fresh activation and current pin guards, the archived digest cannot return.
    write(&p, request(TREE_IRI, Some(TREE), 1, "restore-builtin"), 200);
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&after, TREE, 1, 2, "return"),
        409,
    );

    // Each post signs a fresh event. Replay still returns the original event and timestamp.
    assert_eq!(post(&p, 1, MIGRATE, body.clone(), 200), original);
    post(&p, 2, MIGRATE, body.clone(), 403);
    let mut changed = body.clone();
    changed["expected_activation_generation"] = json!(2);
    post(&p, 1, MIGRATE, changed, 409);

    let pretty = serde_json::to_string_pretty(&body).unwrap();
    let auth = p.signed(1, "POST", MIGRATE, pretty.as_bytes());
    let (status, response) = p.send("POST", MIGRATE, pretty.as_bytes(), Some(&auth));
    assert_eq!(
        status, 409,
        "changed request bytes returned {status}: {response}"
    );
    assert_eq!(workflow(&p, "managed"), after);

    let second_graph = versioned(TREE_SOURCE, "1.0.2+project.second");
    let second_digest = canonical_digest(&second_graph);
    post(
        &p,
        1,
        PACKAGES,
        json!({"digest":second_digest,"turtle":second_graph}),
        200,
    );
    write(
        &p,
        request(TREE_IRI, Some(&second_digest), 2, "second"),
        200,
    );
    let second = post(
        &p,
        1,
        MIGRATE,
        migration_request(&after, &second_digest, 1, 3, "move-second"),
        200,
    );
    let twice_migrated = workflow(&p, "managed");
    assert_eq!(twice_migrated["pin_migrations"], json!([original, second]));
    write(&p, request(TREE_IRI, Some(target), 3, "restore-first"), 200);
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&twice_migrated, target, 2, 4, "return-first"),
        409,
    );
    assert_eq!(workflow(&p, "managed"), twice_migrated);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_replay_is_bound_to_the_signed_task_route() {
    let (p, _, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    task(&p, "other", "/task/release/other/");
    accept(&p, "other", json!({"workflow_digest":TREE}), 200);
    let other = workflow(&p, "other");
    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);
    let body = migration_request(&workflow(&p, "managed"), target, 0, 1, "migrate");
    let receipt = post(&p, 1, MIGRATE, body.clone(), 200);

    post(&p, 1, "/tasks/other/workflow/migrate", body.clone(), 409);
    assert_eq!(workflow(&p, "other"), other);
    assert_eq!(post(&p, 1, MIGRATE, body, 200), receipt);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn pin_migration_refuses_a_task_with_a_submitted_artifact() {
    let (p, _, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    let review = phase_review_request(&workflow(&p, "managed"), TREE);
    let events = "/tasks/managed/workflow/events";
    let receipt = post(&p, 2, events, review.clone(), 200);
    ontology_review_step(&p, "managed", TREE);
    let before = workflow(&p, "managed");
    assert_eq!(
        before["workflow"]["state"],
        format!("{BUILD}ontology-ready")
    );
    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);

    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, target, 0, 1, "migrate"),
        409,
    );
    assert_eq!(workflow(&p, "managed"), before);
    assert_eq!(post(&p, 2, events, review, 200), receipt);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn concurrent_pin_migrations_have_one_winner() {
    let (p, _, admission) = migration_project();
    let target = admission["digest"].as_str().unwrap();
    write(&p, request(TREE_IRI, Some(target), 0, "select-canary"), 200);
    let before = workflow(&p, "managed");
    let gate = std::sync::Barrier::new(2);
    let mut results = std::thread::scope(|threads| {
        let callers = ["first", "second"].map(|key| {
            let body = migration_request(&before, target, 0, 1, key);
            let p = &p;
            let gate = &gate;
            threads.spawn(move || {
                gate.wait();
                signed_post(p, 1, MIGRATE, &body)
            })
        });
        callers.map(|caller| caller.join().unwrap())
    });
    results.sort_by_key(|(status, _)| *status);
    assert_eq!(
        results.each_ref().map(|(status, _)| *status),
        [200, 409],
        "{results:?}"
    );
    let winner: Value = serde_json::from_str(&results[0].1).unwrap();
    let after = workflow(&p, "managed");
    assert_eq!(after["workflow"]["digest"], target);
    assert_eq!(after["pin_migration_generation"], 1);
    assert_eq!(after["pin_migrations"], json!([winner]));
}

#[cfg(feature = "workflow-role-preview")]
const EVENTS: &str = "/tasks/managed/workflow/events";

#[cfg(feature = "workflow-role-preview")]
fn select_version(p: &Project, source: &str, iri: &str, generation: u64) -> String {
    let version = format!("1.0.{generation}+project.reviewed");
    let admitted = post(
        p,
        1,
        PACKAGES,
        package_request(&versioned(source, &version)),
        200,
    );
    let digest = admitted["digest"].as_str().unwrap();
    write(
        p,
        request(
            iri,
            Some(digest),
            generation - 1,
            &format!("select-{generation}"),
        ),
        200,
    );
    digest.to_owned()
}

#[cfg(feature = "workflow-role-preview")]
fn assert_reviewed_migration(p: &Project, target: &str, generation: u64, intake: &Value) -> Value {
    let before = workflow(p, "managed");
    let body = migration_request(
        &before,
        target,
        generation - 1,
        generation,
        &format!("relabel-{generation}"),
    );
    let bytes = body.to_string();
    let auth = p.signed(1, "POST", MIGRATE, bytes.as_bytes());
    let event: Value = serde_json::from_slice(
        &STANDARD
            .decode(auth.strip_prefix("Nostr ").unwrap())
            .unwrap(),
    )
    .unwrap();
    let (status, raw) = p.send("POST", MIGRATE, bytes.as_bytes(), Some(&auth));
    assert_eq!(
        status, 200,
        "reviewed migration generation {generation}: {raw}"
    );
    let receipt: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(receipt["generation"], generation);
    assert_eq!(receipt["event_id"], event["id"]);
    assert_eq!(receipt["actor"], pubkey(1));
    assert_eq!(receipt["activation_generation"], generation);
    assert_eq!(receipt["old_digest"], before["workflow"]["digest"]);
    assert_eq!(receipt["new_digest"], target);
    assert_eq!(receipt["state"], intake["to_state"]);
    assert_eq!(receipt["work_revision"], intake["work_revision"]);
    assert_eq!(receipt["source_transition"], intake["transition"]);
    assert_eq!(receipt["source_event_id"], intake["event_id"]);
    assert_eq!(receipt["source_workflow_digest"], intake["workflow_digest"]);
    assert_eq!(signed_post(p, 1, MIGRATE, &body), (200, raw));
    let after = workflow(p, "managed");
    assert_eq!(after["workflow"]["digest"], target);
    assert_eq!(after["workflow"]["state"], intake["to_state"]);
    assert_eq!(after["receipts"], json!([intake]));
    assert_eq!(after["pin_migration_generation"], generation);
    assert_eq!(
        after["pin_migrations"].as_array().unwrap().len(),
        generation as usize
    );
    assert_eq!(after["pin_migrations"][generation as usize - 1], receipt);
    assert_eq!(
        p.check(2, "GET", "/tasks/managed/workflow", None, 200)["pin_migrations"],
        after["pin_migrations"]
    );
    p.check(3, "GET", "/tasks/managed/workflow", None, 404);
    receipt
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn phase_reviewed_pin_migrates_and_enrolls_with_the_original_independent_reviewer() {
    let (p, _, _) = migration_project();
    let intake = post(
        &p,
        2,
        EVENTS,
        phase_review_request(&workflow(&p, "managed"), TREE),
        200,
    );
    let target = select_version(&p, TREE_SOURCE, TREE_IRI, 1);
    let before = workflow(&p, "managed");
    let mut stale = migration_request(&before, &target, 0, 1, "stale-reviewed-revision");
    stale["expected_work_revision"] = json!(before["work_revision"].as_i64().unwrap() + 1);
    post(&p, 1, MIGRATE, stale, 409);
    assert_eq!(workflow(&p, "managed"), before);
    assert_reviewed_migration(&p, &target, 1, &intake);
    let target = select_version(&p, TREE_SOURCE, TREE_IRI, 2);
    let before = workflow(&p, "managed");
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, &target, 0, 2, "stale-reviewed-generation"),
        409,
    );
    assert_eq!(workflow(&p, "managed"), before);
    assert_reviewed_migration(&p, &target, 2, &intake);
    provision_enrollment(
        &p,
        "managed",
        &target,
        &intake["work_revision"],
        6,
        2,
        "reviewer-is-builder",
        403,
    );
    provision_enrollment(
        &p,
        "managed",
        &target,
        &intake["work_revision"],
        2,
        4,
        "wrong-issuer",
        403,
    );
    ontology_review_step(&p, "managed", &target);
    let after = workflow(&p, "managed");
    assert_eq!(after["receipts"][0], intake);
    assert_eq!(after["artifact"]["workflow_digest"], target);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn phase_reviewed_pin_refuses_historical_enrollment_authority() {
    let (p, _, _) = migration_project();
    let intake = post(
        &p,
        2,
        EVENTS,
        phase_review_request(&workflow(&p, "managed"), TREE),
        200,
    );
    let provision = provision_enrollment(
        &p,
        "managed",
        TREE,
        &intake["work_revision"],
        6,
        4,
        "old-authority",
        201,
    );
    for grant in provision["grants"].as_array().unwrap() {
        post(
            &p,
            6,
            &format!("/grants/{}/revoke", grant["id"].as_str().unwrap()),
            json!({}),
            200,
        );
    }
    let target = select_version(&p, TREE_SOURCE, TREE_IRI, 1);
    let before = workflow(&p, "managed");
    assert_eq!(before["workflow"]["state"], format!("{BUILD}enrollment"));
    post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, &target, 0, 1, "after-enrollment-grant"),
        409,
    );
    assert_eq!(workflow(&p, "managed"), before);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn phase_reviewed_pin_refuses_the_original_reviewer_as_designated_issuer() {
    let p = project();
    phase(&p);
    review_and_issuer_grants(&p);
    task(&p, "managed", "/task/release/managed/");
    accept(
        &p,
        "managed",
        json!({"workflow_digest":TREE,"enrollment_issuer":pubkey(2)}),
        200,
    );
    let intake = post(
        &p,
        2,
        EVENTS,
        phase_review_request(&workflow(&p, "managed"), TREE),
        200,
    );
    let target = select_version(&p, TREE_SOURCE, TREE_IRI, 1);
    assert_reviewed_migration(&p, &target, 1, &intake);
    provision_enrollment(
        &p,
        "managed",
        &target,
        &intake["work_revision"],
        2,
        4,
        "reviewer-is-issuer",
        403,
    );
    assert_eq!(workflow(&p, "managed")["receipts"], json!([intake]));
}

#[cfg(feature = "workflow-role-preview")]
fn suggestion_for_migration() -> (Project, Value) {
    let p = project();
    phase(&p);
    review_and_issuer_grants(&p);
    task(&p, "parent", "/task/release/parent/");
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"proposer","parent_id":"root-task","recipient":pubkey(5),
            "branch":"/task/release/","actions":["read","suggest"]
        }),
        201,
    );
    let proposal_id = approve_suggestion(&p, "managed");
    (p, proposal_id)
}

#[cfg(feature = "workflow-role-preview")]
fn approve_suggestion(p: &Project, id: &str) -> Value {
    let proposal = post(
        p,
        5,
        "/proposals",
        json!({"kind":"follow_up","parent_id":"parent","expected_version":1,"id":id,"title":"Approved follow-up"}),
        201,
    );
    let proposal_id = proposal["id"].as_str().unwrap();
    post(
        p,
        2,
        &format!("/proposals/{proposal_id}/approve"),
        json!({}),
        200,
    );
    accept(
        p,
        id,
        json!({"workflow_digest":POOL,"enrollment_issuer":pubkey(6)}),
        200,
    );
    proposal["id"].clone()
}

#[cfg(feature = "workflow-role-preview")]
fn suggestion_intake(before: &Value, digest: &str, proposal_id: &Value) -> Value {
    json!({
        "idempotency_key":"suggestion-intake","workflow_digest":digest,
        "transition":format!("{BUILD}accept-suggestion-transition"),
        "expected_state":format!("{BUILD}suggestion-review"),
        "expected_revision":before["work_revision"],"proposal_id":proposal_id
    })
}

#[cfg(feature = "workflow-role-preview")]
#[test]
fn suggestion_reviewed_pin_forwards_the_exact_archived_alternate_intake() {
    let (p, proposal_id) = suggestion_for_migration();
    let source = select_version(&p, POOL_SOURCE, POOL_IRI, 1);
    let before = workflow(&p, "managed");
    let initial_migration = post(
        &p,
        1,
        MIGRATE,
        migration_request(&before, &source, 0, 1, "pre-intake"),
        200,
    );
    for field in [
        "source_transition",
        "source_event_id",
        "source_workflow_digest",
    ] {
        assert!(
            initial_migration.get(field).is_none(),
            "{initial_migration}"
        );
    }
    let step = suggestion_intake(&before, &source, &proposal_id);
    let bytes = step.to_string();
    let auth = p.signed(2, "POST", EVENTS, bytes.as_bytes());
    let (status, original) = p.send("POST", EVENTS, bytes.as_bytes(), Some(&auth));
    assert_eq!(status, 200, "{original}");
    let intake: Value = serde_json::from_str(&original).unwrap();
    assert_eq!(intake["actor"], pubkey(2));
    assert_eq!(intake["workflow_digest"], source);
    assert_eq!(intake["to_state"], format!("{BUILD}enrollment"));

    let mut target = select_version(&p, POOL_SOURCE, POOL_IRI, 2);
    assert_reviewed_migration(&p, &target, 2, &intake);
    target = select_version(&p, POOL_SOURCE, POOL_IRI, 3);
    assert_reviewed_migration(&p, &target, 3, &intake);
    let after = workflow(&p, "managed");
    let replay_auth = p.signed(2, "POST", EVENTS, bytes.as_bytes());
    assert_ne!(replay_auth, auth);
    assert_eq!(
        p.send("POST", EVENTS, bytes.as_bytes(), Some(&replay_auth)),
        (200, original.clone())
    );

    task(&p, "other", "/task/release/other/");
    accept(&p, "other", json!({"workflow_digest":target}), 200);
    let other = workflow(&p, "other");
    post(&p, 2, "/tasks/other/workflow/events", step.clone(), 409);
    assert_eq!(workflow(&p, "other"), other);
    post(&p, 3, EVENTS, step.clone(), 404);
    assert_eq!(workflow(&p, "managed"), after);

    for (field, changed) in [
        ("idempotency_key", json!("new-intake-key")),
        ("workflow_digest", json!(POOL)),
        (
            "transition",
            json!(format!("{BUILD}accept-phase-transition")),
        ),
        ("expected_state", json!(format!("{BUILD}enrollment"))),
        ("expected_revision", json!(2)),
        ("proposal_id", json!("another-proposal")),
    ] {
        let mut mutated = step.clone();
        mutated[field] = changed;
        post(&p, 2, EVENTS, mutated, 409);
        assert_eq!(
            workflow(&p, "managed"),
            after,
            "changed signed field {field}"
        );
    }
    let equivalent = format!(" {bytes}");
    let auth = p.signed(2, "POST", EVENTS, equivalent.as_bytes());
    assert_eq!(
        p.send("POST", EVENTS, equivalent.as_bytes(), Some(&auth)),
        (200, original)
    );

    // The original fingerprint stores optional fields positionally. The
    // adapter must validate the input shape before that hash can authorize replay.
    let mut wrong_role = step.clone();
    wrong_role["enrollment_grant_id"] = wrong_role
        .as_object_mut()
        .unwrap()
        .remove("proposal_id")
        .unwrap();
    post(&p, 2, EVENTS, wrong_role, 400);
    assert_eq!(workflow(&p, "managed"), after);

    post(&p, 1, "/grants/phase-reviewer/revoke", json!({}), 200);
    p.check(2, "GET", "/tasks/managed/workflow", None, 404);
    post(&p, 2, EVENTS, step.clone(), 404);
    post(
        &p,
        1,
        "/grants",
        json!({
            "id":"retained-read","parent_id":"root-task","recipient":pubkey(2),
            "branch":"/task/release/","actions":["read"]
        }),
        201,
    );
    post(&p, 2, EVENTS, step, 403);
    ontology_review_step(&p, "managed", &target);
    assert_eq!(workflow(&p, "managed")["receipts"][0], intake);
}

#[cfg(feature = "workflow-role-preview")]
#[test]
#[ignore = "run in two phases against a disposable host with persistent storage"]
fn reviewed_migration_and_original_intake_replay_after_restart() {
    let checkpoint =
        std::path::PathBuf::from(std::env::var_os("TIXOLOGY_MIGRATION_CHECKPOINT").unwrap());
    match std::env::var("TIXOLOGY_MIGRATION_PHASE").unwrap().as_str() {
        "write" => {
            let (p, proposal_id) = suggestion_for_migration();
            let direct = approve_suggestion(&p, "direct");
            let relabel = approve_suggestion(&p, "relabel");
            let direct_intake = post(
                &p,
                2,
                "/tasks/direct/workflow/events",
                suggestion_intake(&workflow(&p, "direct"), POOL, &direct),
                200,
            );
            ontology_review_step(&p, "direct", POOL);
            let source = select_version(&p, POOL_SOURCE, POOL_IRI, 1);
            let before = workflow(&p, "managed");
            post(
                &p,
                1,
                MIGRATE,
                migration_request(&before, &source, 0, 1, "initial"),
                200,
            );
            let relabel_before = workflow(&p, "relabel");
            post(
                &p,
                1,
                "/tasks/relabel/workflow/migrate",
                migration_request(&relabel_before, &source, 0, 1, "initial-relabel"),
                200,
            );
            let relabel_intake = post(
                &p,
                2,
                "/tasks/relabel/workflow/events",
                suggestion_intake(&relabel_before, &source, &relabel),
                200,
            );
            ontology_review_step(&p, "relabel", &source);

            let step = suggestion_intake(&before, &source, &proposal_id);
            let (status, original) = signed_post(&p, 2, EVENTS, &step);
            assert_eq!(status, 200, "{original}");
            let intake: Value = serde_json::from_str(&original).unwrap();
            let target = select_version(&p, POOL_SOURCE, POOL_IRI, 2);
            assert_reviewed_migration(&p, &target, 2, &intake);
            let target = select_version(&p, POOL_SOURCE, POOL_IRI, 3);
            let body =
                migration_request(&workflow(&p, "managed"), &target, 2, 3, "recover-reviewed");
            let (status, migrated) = signed_post(&p, 1, MIGRATE, &body);
            assert_eq!(status, 200, "{migrated}");
            let (_, project) = p.0.rsplit_once('/').unwrap();
            std::fs::write(checkpoint, json!({
                "project":project,"step":step,"original":original,"body":body,"migrated":migrated,
                    "direct_event":direct_intake["event_id"],"relabel_event":relabel_intake["event_id"],"issuer":pubkey(6)
            }).to_string()).unwrap();
        }
        "replay" => {
            let saved: Value = serde_json::from_slice(&std::fs::read(checkpoint).unwrap()).unwrap();
            let host = std::env::var("TIXOLOGY_TEST_URL").unwrap();
            let p = Project(format!(
                "{host}/projects/{}",
                saved["project"].as_str().unwrap()
            ));
            for (actor, route, request, response) in [
                (1, MIGRATE, "body", "migrated"),
                (2, EVENTS, "step", "original"),
            ] {
                let (status, result) = signed_post(&p, actor, route, &saved[request]);
                assert_eq!(status, 200, "{result}");
                assert_eq!(result, saved[response]);
            }
            let migration: Value =
                serde_json::from_str(saved["migrated"].as_str().unwrap()).unwrap();
            let intake: Value = serde_json::from_str(saved["original"].as_str().unwrap()).unwrap();
            let after = workflow(&p, "managed");
            assert_eq!(after["receipts"], json!([intake]));
            assert_eq!(after["pin_migrations"].as_array().unwrap().len(), 3);
            assert_eq!(after["pin_migrations"][2], migration);
            ontology_review_step(&p, "managed", migration["new_digest"].as_str().unwrap());
        }
        phase => panic!("unknown migration test phase {phase}"),
    }
}
