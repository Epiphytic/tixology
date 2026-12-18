use super::*;
use sha2::{Digest, Sha256};

const ROUTE: &str = "/tasks/legacy/managed-commands";

fn setup() -> (Host, Value) {
    let mut host = Host::new();
    host.bootstrap();
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        grant(
            "command-target",
            "root-task",
            CHILD,
            "/task/legacy/",
            &["read", "claim"],
        ),
        201,
    );
    let lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":5}),
        200,
    );
    let grant = json!({"grant":"g","issuer":ROOT,"target":CHILD,"audience":"subagent","command":"ping","generation":lease["generation"],"expires_at":18_000});
    (host, grant)
}

fn submit(grant: &Value, operation: &str) -> Value {
    let mut command = grant.clone();
    command["expires_at"] = json!(17_000);
    command["operation"] = json!(operation);
    command["payload"] = json!("π\n");
    command["digest"] = json!(format!("{:x}", Sha256::digest("π\n")));
    command
}

fn proof(command: &Value, version: i64) -> Value {
    json!({"grant": command["grant"], "generation": command["generation"], "digest": command["digest"], "version":version})
}

fn post(host: &mut Host, key: &str, action: &str, body: Value, status: u16) -> Value {
    host.invoke(key, "POST", &format!("{ROUTE}{action}"), body, status)
}

#[test]
fn managed_command_lifecycle_and_permanent_operation_fence() {
    let (mut host, grant) = setup();
    post(&mut host, ROOT, "/grants", grant.clone(), 403);
    post(&mut host, OP, "/grants", grant.clone(), 201);
    post(&mut host, OP, "/grants", grant.clone(), 409);
    let command = submit(&grant, "op");
    let mut bad = command.clone();
    bad["digest"] = json!("0".repeat(64));
    post(&mut host, ROOT, "", bad, 400);
    post(&mut host, CHILD, "", command.clone(), 403);
    let submitted = post(&mut host, ROOT, "", command.clone(), 201);
    let mut expected = command.clone();
    expected["version"] = json!(1);
    expected["state"] = json!("submitted");
    expected["result"] = Value::Null;
    expected["updated_at"] = json!(10_000);
    assert_eq!(submitted, expected);
    assert_eq!(
        host.invoke(CHILD, "GET", ROUTE, Value::Null, 200),
        json!({"items":[submitted]})
    );
    assert_eq!(
        host.invoke(ROOT, "GET", ROUTE, Value::Null, 200),
        json!({"items":[]})
    );
    post(&mut host, CHILD, "/op/run", proof(&command, 1), 409);
    let accepted = post(&mut host, CHILD, "/op/accept", proof(&command, 1), 200);
    assert_eq!(accepted["state"], "accepted");
    post(&mut host, CHILD, "/op/accept", proof(&command, 2), 409);
    let running = post(&mut host, CHILD, "/op/run", proof(&command, 2), 200);
    assert_eq!(running["state"], "running");
    let cancelled = post(&mut host, ROOT, "/op/cancel", proof(&command, 3), 200);
    assert_eq!(cancelled["state"], "cancel_requested");
    let mut finish = proof(&command, 4);
    finish["result"] = json!("observed");
    finish["success"] = json!(true);
    let finished = post(&mut host, CHILD, "/op/finish", finish, 200);
    assert_eq!(finished["state"], "succeeded");
    assert_eq!(finished["version"], 5);
    assert_eq!(finished["result"], "observed");
    assert_eq!(
        host.invoke(ROOT, "GET", &format!("{ROUTE}/op"), Value::Null, 200),
        finished
    );
    assert_eq!(
        host.invoke(CHILD, "GET", ROUTE, Value::Null, 200),
        json!({"items":[]})
    );
    post(&mut host, ROOT, "", command, 409);
    post(&mut host, OP, "/grants/g/revoke", json!({}), 200);
    host.invoke(CHILD, "GET", &format!("{ROUTE}/op"), Value::Null, 404);
}

#[test]
fn managed_command_lost_lease_never_authorizes_work_again() {
    let (mut host, grant) = setup();
    post(&mut host, OP, "/grants", grant.clone(), 201);
    let unstarted = submit(&grant, "unstarted");
    post(&mut host, ROOT, "", unstarted.clone(), 201);
    let started = submit(&grant, "started");
    post(&mut host, ROOT, "", started.clone(), 201);
    post(&mut host, CHILD, "/started/accept", proof(&started, 1), 200);
    post(&mut host, CHILD, "/started/run", proof(&started, 2), 200);
    host.now = 15;
    assert_eq!(
        host.invoke(CHILD, "GET", ROUTE, Value::Null, 200),
        json!({"items":[]})
    );
    let expired = host.invoke(ROOT, "GET", &format!("{ROUTE}/unstarted"), Value::Null, 200);
    assert_eq!(expired["state"], "expired");
    let unknown = host.invoke(ROOT, "GET", &format!("{ROUTE}/started"), Value::Null, 200);
    assert_eq!(unknown["state"], "outcome_unknown");
    post(
        &mut host,
        CHILD,
        "/unstarted/accept",
        proof(&unstarted, 1),
        409,
    );
    let mut record = proof(&started, 3);
    record["result"] = json!("lost lease");
    let settled = post(&mut host, CHILD, "/started/unknown", record.clone(), 200);
    assert_eq!(settled["state"], "outcome_unknown");
    assert_eq!(settled["result"], "lost lease");
    post(&mut host, CHILD, "/started/unknown", record, 409);
    host.invoke(
        CHILD,
        "POST",
        "/tasks/legacy/claim",
        json!({"lease_seconds":5}),
        200,
    );
    post(
        &mut host,
        CHILD,
        "/unstarted/accept",
        proof(&unstarted, 1),
        409,
    );
}

#[test]
fn managed_command_capacity_filters_undeliverable_rows_and_preserves_fences() {
    let (mut host, grant) = setup();
    post(&mut host, OP, "/grants", grant.clone(), 201);
    let mut short = submit(&grant, "expires");
    short["expires_at"] = json!(11_000);
    post(&mut host, ROOT, "", short.clone(), 201);
    for index in 0..31 {
        post(
            &mut host,
            ROOT,
            "",
            submit(&grant, &format!("op-{index:02}")),
            201,
        );
    }
    let next = submit(&grant, "next");
    post(&mut host, ROOT, "", next.clone(), 429);
    let items = host.invoke(CHILD, "GET", ROUTE, Value::Null, 200);
    assert_eq!(items["items"].as_array().unwrap().len(), 32);

    host.now = 11;
    assert_eq!(
        host.invoke(ROOT, "GET", &format!("{ROUTE}/expires"), Value::Null, 200)["state"],
        "expired"
    );
    post(&mut host, ROOT, "", next.clone(), 201);
    let mut reissue = short;
    reissue["expires_at"] = json!(17_000);
    post(&mut host, ROOT, "", reissue, 409);
    let mut wrong_proof = proof(&next, 1);
    wrong_proof["generation"] = json!("f".repeat(64));
    post(&mut host, CHILD, "/next/accept", wrong_proof, 409);
    post(&mut host, ROOT, "/next/accept", proof(&next, 1), 403);
    let mut rejected = proof(&next, 1);
    rejected["result"] = json!("unsupported audience");
    let rejected = post(&mut host, CHILD, "/next/reject", rejected, 200);
    assert_eq!(rejected["state"], "rejected");
    assert_eq!(rejected["result"], "unsupported audience");

    post(&mut host, OP, "/grants/g/revoke", json!({}), 200);
    assert_eq!(
        host.invoke(CHILD, "GET", ROUTE, Value::Null, 200),
        json!({"items":[]})
    );
    post(
        &mut host,
        CHILD,
        "/op-00/accept",
        proof(&submit(&grant, "op-00"), 1),
        404,
    );
}

#[test]
fn managed_command_operation_fences_survive_scope_changes_and_reject_peer_loss() {
    let (mut host, grant) = setup();
    post(&mut host, OP, "/grants", grant.clone(), 201);
    let command = submit(&grant, "permanent");
    post(&mut host, ROOT, "", command.clone(), 201);
    let cancelled = post(
        &mut host,
        ROOT,
        "/permanent/cancel",
        proof(&command, 1),
        200,
    );
    assert_eq!(cancelled["state"], "cancelled");
    host.invoke(
        ROOT,
        "POST",
        "/nodes",
        json!({"id":"other","path":"/task/other/","title":"Other"}),
        201,
    );
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        super::grant(
            "other-target",
            "root-task",
            CHILD,
            "/task/other/",
            &["read", "claim"],
        ),
        201,
    );
    let other_lease = host.invoke(
        CHILD,
        "POST",
        "/tasks/other/claim",
        json!({"lease_seconds":5}),
        200,
    );
    let mut other_grant = grant.clone();
    other_grant["grant"] = json!("other-grant");
    other_grant["generation"] = other_lease["generation"].clone();
    let other = "/tasks/other/managed-commands";
    host.invoke(
        OP,
        "POST",
        &format!("{other}/grants"),
        other_grant.clone(),
        201,
    );
    host.invoke(ROOT, "POST", other, submit(&other_grant, "permanent"), 409);
    host.invoke(
        ROOT,
        "POST",
        "/grants/command-target/revoke",
        Value::Null,
        200,
    );
    host.invoke(ROOT, "GET", &format!("{ROUTE}/permanent"), Value::Null, 404);
}

#[test]
fn managed_command_operator_revokes_after_target_loses_access() {
    let (mut host, grant) = setup();
    post(&mut host, OP, "/grants", grant.clone(), 201);
    let command = submit(&grant, "revoked");
    post(&mut host, ROOT, "", command, 201);
    host.invoke(
        ROOT,
        "POST",
        "/grants/command-target/revoke",
        Value::Null,
        200,
    );
    post(&mut host, OP, "/grants/g/revoke", json!({}), 200);
    host.invoke(
        ROOT,
        "POST",
        "/grants",
        super::grant(
            "new-target",
            "root-task",
            CHILD,
            "/task/legacy/",
            &["read", "claim"],
        ),
        201,
    );
    host.invoke(CHILD, "GET", &format!("{ROUTE}/revoked"), Value::Null, 404);
}

#[test]
fn managed_command_unknown_after_start_does_not_require_lease_loss() {
    let (mut host, grant) = setup();
    post(&mut host, OP, "/grants", grant.clone(), 201);
    let command = submit(&grant, "uncertain");
    post(&mut host, ROOT, "", command.clone(), 201);
    post(
        &mut host,
        CHILD,
        "/uncertain/accept",
        proof(&command, 1),
        200,
    );
    post(&mut host, CHILD, "/uncertain/run", proof(&command, 2), 200);
    post(
        &mut host,
        ROOT,
        "/uncertain/cancel",
        proof(&command, 3),
        200,
    );
    let mut result = proof(&command, 4);
    result["result"] = json!("local execution receipt was lost");
    let uncertain = post(&mut host, CHILD, "/uncertain/unknown", result, 200);
    assert_eq!(uncertain["state"], "outcome_unknown");
    assert_eq!(uncertain["version"], 5);
    assert_eq!(uncertain["result"], "local execution receipt was lost");
    post(&mut host, CHILD, "/uncertain/run", proof(&command, 5), 409);
}
