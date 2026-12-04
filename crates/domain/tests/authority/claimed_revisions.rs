use super::*;

fn fixture() -> Host {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "worker",
            "root-task",
            CHILD,
            "/task/legacy/",
            &["read", "write", "claim"],
        ),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "peer",
            "root-task",
            GRANDCHILD,
            "/task/legacy/",
            &["read", "write", "claim"],
        ),
        201,
    );
    host
}

#[test]
fn pending_revision_requires_exact_ack_and_survives_force_takeover() {
    let mut host = fixture();
    let worker = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds": 60}),
        200,
    );
    assert_eq!(worker["revision"], 1);
    assert_eq!(worker["claim_grant_id"], "worker");
    assert_ne!(worker["generation"], worker["token"]);
    host.invoke(
        GRANDCHILD,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Peer edit"}),
        409,
    );
    let first = host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"New instruction"}),
        200,
    );
    assert_eq!(first["pending_revision"]["revision"], 2);
    let stale = host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Stale"}),
        409,
    );
    assert_eq!(stale["revision"], 2);
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":2,"title":"Latest instruction"}),
        200,
    );
    assert_eq!(
        host.invoke(CHILD, "GET", "/nodes/legacy", Value::Null, 200)["title"],
        "Legacy"
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":worker["token"],"revision":1}),
        409,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"token":worker["token"],"revision":2}),
        409,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/comment",
        json!({"comment":"Peer note"}),
        200,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        409,
    );
    let peer = host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/force",
        json!({"lease_seconds":60}),
        200,
    );
    assert_ne!(peer["generation"], worker["generation"]);
    assert_eq!(peer["revision"], 1);
    assert_eq!(peer["pending_revision"]["revision"], 3);
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"token":worker["token"],"lease_seconds":60}),
        409,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"token":worker["token"],"revision":3}),
        409,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"token":peer["token"],"revision":3}),
        200,
    );
    let turns = host.invoke(
        GRANDCHILD,
        "GET",
        "/tasks/legacy/turns?after=0",
        Value::Null,
        200,
    );
    assert_eq!(turns["updates"][0]["kind"], "comment");
    assert_eq!(turns["updates"][0]["sequence"], turns["cursor"]);
    host.invoke(
        GRANDCHILD,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":peer["token"],"revision":3}),
        200,
    );
    let revision = host.invoke(ROOT, "GET", "/tasks/legacy/revision/3", Value::Null, 200);
    assert_eq!(revision["task"]["title"], "Latest instruction");
    assert_eq!(revision["completion"]["owner"], GRANDCHILD);
}

#[test]
fn claim_pins_spec_versions_until_holder_revision() {
    let mut host = fixture();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"rules","path":"/spec/project/example/","title":"Original rules"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "rules-read",
            "root-spec",
            CHILD,
            "/spec/project/",
            &["read"],
        ),
        201,
    );
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(lease["context"]["specifications"][0]["version"], 1);
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/rules",
        json!({"expected_version":1,"title":"Revised rules"}),
        200,
    );
    let resumed = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(
        resumed["context"]["specifications"][0]["title"],
        "Original rules"
    );
    assert_eq!(resumed["generation"], lease["generation"]);
    let updated = host.invoke(
        CHILD,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"lease_token":lease["token"],"title":"Replanned"}),
        200,
    );
    assert_eq!(updated["revision"], 2);
    let refreshed = host.invoke(CHILD, "GET", "/tasks/legacy/context", Value::Null, 200);
    assert_eq!(refreshed["specifications"][0]["version"], 2);
    let revision = host.invoke(CHILD, "GET", "/tasks/legacy/revision/1", Value::Null, 200);
    assert_eq!(revision["context"]["specifications"][0]["version"], 1);
}

#[test]
fn completion_without_a_revision_cannot_skip_a_same_lease_change() {
    let mut host = fixture();
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        200,
    );
    host.invoke(
        CHILD,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"lease_token":lease["token"],"title":"New revision"}),
        200,
    );
    let conflict = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":lease["token"]}),
        409,
    );
    assert_eq!(conflict["revision"], 2);
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":lease["token"],"revision":2}),
        200,
    );
}

#[test]
fn acknowledging_a_new_unfinished_dependency_releases_the_claim() {
    let mut host = fixture();
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"prep","path":"/task/prep/","title":"Prepare"}),
        201,
    );
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/edges",
        json!({"from_id":"legacy","to_id":"prep","kind":"depends_on","revision":1}),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"revision":2,"token":lease["token"]}),
        200,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":lease["token"],"revision":2}),
        409,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        409,
    );
}

#[test]
fn withdrawal_fences_stale_acknowledgment_and_never_reuses_revision_ids() {
    let mut host = fixture();
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        200,
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Withdraw this"}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/tasks/legacy/withdraw",
        json!({"revision":2}),
        200,
    );
    let replacement = host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Replacement"}),
        200,
    );
    assert_eq!(replacement["pending_revision"]["revision"], 3);
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"revision":2,"token":lease["token"]}),
        409,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"revision":3,"token":lease["token"]}),
        200,
    );
}

#[test]
fn revoked_selected_lineage_does_not_gain_ancestry_from_the_surviving_grant() {
    let mut host = fixture();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "intermediary",
            "root-task",
            GRANDCHILD,
            "/task/legacy/",
            &["read", "write", "claim"],
        ),
        201,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/grants",
        grant(
            "a-narrow",
            "intermediary",
            CHILD,
            "/task/legacy/",
            &["claim"],
        ),
        201,
    );
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":2}),
        200,
    );
    assert_eq!(lease["claim_grant_id"], "a-narrow");
    host.invoke(
        GRANDCHILD,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Intermediary proposal"}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants/intermediary/revoke",
        Value::Null,
        200,
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Revoked chain"}),
        409,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/heartbeat",
        json!({"token":lease["token"],"lease_seconds":2}),
        200,
    );
    host.now += 2;
    let resumed = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        200,
    );
    assert_ne!(resumed["generation"], lease["generation"]);
    assert_eq!(resumed["claim_grant_id"], "worker");
    assert_eq!(resumed["revision"], 1);
    assert_eq!(resumed["context"]["revision"], 1);
    assert!(resumed["pending_revision"].is_null());
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"New chain"}),
        200,
    );
}

#[test]
fn force_assignment_rechecks_incoming_authority_after_handoff_revocation() {
    let mut host = fixture();
    host.invoke(ROOT, "POST", "/tasks/handoff", json!({
        "idempotency_key":"force-case","parent_id":"legacy",
        "task":{"id":"force-case","path":"/task/legacy/force-case/","title":"Force case"},
        "assignee":CHILD,
        "grants":[{"id":"handoff-force","parent_id":"root-task","branch":"/task/legacy/force-case/","actions":["read","write","claim"]}]
    }), 201);
    // This peer has independent write permission on the parent and obtains
    // its narrow read/claim permission through the handoff being displaced.
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "peer-parent-write",
            "root-task",
            OP,
            "/task/legacy/",
            &["write"],
        ),
        201,
    );
    host.invoke(
        CHILD,
        "POST",
        "/grants",
        grant(
            "handoff-delegate",
            "handoff-force",
            OP,
            "/task/legacy/force-case/",
            &["read", "claim"],
        ),
        201,
    );
    let worker = host.invoke(
        CHILD,
        "POST",
        "/tasks/force-case/claim",
        json!({"lease_seconds":60}),
        200,
    );
    host.invoke(
        ROOT,
        "PATCH",
        "/nodes/force-case",
        json!({"revision":1,"title":"Carry proposal across assignment"}),
        200,
    );
    host.invoke(
        OP,
        "POST",
        "/tasks/force-case/force",
        json!({"lease_seconds":60}),
        403,
    );
    assert_eq!(
        host.invoke(
            CHILD,
            "POST",
            "/tasks/force-case/heartbeat",
            json!({"token":worker["token"],"lease_seconds":60}),
            200
        )["generation"],
        worker["generation"]
    );
    let incoming = host.invoke(
        ROOT,
        "POST",
        "/tasks/force-case/force",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(incoming["task"]["assignee"], ROOT);
    assert_ne!(incoming["generation"], worker["generation"]);
    assert_eq!(incoming["pending_revision"]["revision"], 2);
    host.invoke(
        ROOT,
        "POST",
        "/tasks/force-case/ack",
        json!({"token":incoming["token"],"revision":2}),
        200,
    );
    host.invoke(OP, "GET", "/nodes/force-case", Value::Null, 404);
    host.invoke(
        CHILD,
        "POST",
        "/tasks/force-case/complete",
        json!({"token":worker["token"]}),
        409,
    );
}

#[test]
fn revoking_proposal_authority_retires_the_pending_revision_without_blocking_the_holder() {
    let mut host = fixture();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "parent-selected",
            "root-task",
            GRANDCHILD,
            "/task/legacy/",
            &["write", "claim"],
        ),
        201,
    );
    host.invoke(
        GRANDCHILD,
        "POST",
        "/grants",
        grant(
            "a-selected",
            "parent-selected",
            CHILD,
            "/task/legacy/",
            &["claim"],
        ),
        201,
    );
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(lease["claim_grant_id"], "a-selected");
    host.invoke(
        GRANDCHILD,
        "PATCH",
        "/nodes/legacy",
        json!({"revision":1,"title":"Revoked proposal"}),
        200,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants/parent-selected/revoke",
        Value::Null,
        200,
    );
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/ack",
        json!({"token":lease["token"],"revision":2}),
        409,
    );
    let resumed = host.invoke(
        CHILD,
        "POST",
        "/tasks/claim-next",
        json!({"lease_seconds":60}),
        200,
    );
    assert_eq!(resumed["generation"], lease["generation"]);
    assert_eq!(resumed["revision"], 1);
    assert!(resumed["pending_revision"].is_null());
    let updated = host.invoke(
        CHILD,
        "PATCH",
        "/nodes/legacy",
        json!({"lease_token":lease["token"],"revision":1,"title":"Worker progress"}),
        200,
    );
    assert_eq!(updated["revision"], 3);
    assert_eq!(updated["title"], "Worker progress");
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/complete",
        json!({"token":lease["token"],"revision":3}),
        200,
    );
    let archived = host.invoke(ROOT, "GET", "/tasks/legacy/revision/2", Value::Null, 200);
    assert_eq!(archived["task"]["title"], "Revoked proposal");
}
