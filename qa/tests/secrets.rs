mod common;

use common::{Project, pubkey};
use serde_json::{Value, json};

fn manage(p: &Project, signer: u8, action: &str, body: Value, status: u16) -> Value {
    p.check(
        signer,
        "POST",
        &format!("/secrets/{action}"),
        Some(body),
        status,
    )
}

#[test]
fn closest_scope_reserves_references_and_checkout_is_exclusive() {
    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"opening", "path":"/task/opening/", "title":"Opening"
        })),
        201,
    );
    let root = json!({"scope_kind":"root","scope_path":"","reference":"deploy"});
    let project = json!({"scope_kind":"project","scope_path":"","reference":"deploy"});
    let task = json!({"scope_kind":"task","scope_path":"opening","reference":"deploy"});
    for (scope, manager) in [(&root, 2), (&project, 3), (&project, 4)] {
        let mut designation = scope.clone();
        designation["manager"] = json!(pubkey(manager));
        designation["recipients"] = json!([pubkey(1)]);
        designation["purpose"] = json!("Deploy a release");
        designation["max_ttl"] = json!(60);
        manage(&p, 1, "designate", designation, 200);
    }
    manage(&p, 2, "checkout", root.clone(), 200);
    let lease = p.check(
        1,
        "POST",
        "/tasks/opening/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let route = format!(
        "/tasks/opening/secrets?lease_generation={}",
        lease["generation"].as_str().unwrap()
    );
    let catalog = || p.check(1, "GET", &route, None, 200)["catalog"].clone();
    assert_eq!(
        catalog()[0]["available"],
        false,
        "offline project shadows root"
    );
    let (a, b) = std::thread::scope(|s| {
        let checkout = |signer| {
            let body = project.to_string();
            let auth = p.signed(signer, "POST", "/secrets/checkout", body.as_bytes());
            p.send("POST", "/secrets/checkout", body.as_bytes(), Some(&auth))
        };
        let a = s.spawn(move || checkout(3));
        let b = s.spawn(move || checkout(4));
        (a.join().unwrap(), b.join().unwrap())
    });
    assert!(
        matches!((a.0, b.0), (200, 409) | (409, 200)),
        "{a:?}, {b:?}"
    );
    assert_eq!(
        catalog()[0]["manager"],
        pubkey(if a.0 == 200 { 3 } else { 4 })
    );
    manage(&p, 1, "block", task.clone(), 200);
    assert_eq!(catalog(), json!([]));
    manage(&p, 1, "unblock", task, 200);
    for manager in [3, 4] {
        let mut withdrawal = project.clone();
        withdrawal["manager"] = json!(pubkey(manager));
        manage(&p, 1, "withdraw", withdrawal, 200);
    }
    assert_eq!(catalog()[0]["manager"], pubkey(2));
    assert_eq!(
        p.check(1, "GET", "/tasks/opening/context", None, 200)["secrets"],
        catalog()
    );
}

#[test]
fn nondelegable_authority_cannot_designate_and_issuer_revocation_disables_checkout() {
    let p = Project::new();
    p.bootstrap();
    for (signer, recipient, parent, id, delegable) in [
        (1, 2, "root-task", "issuer", true),
        (2, 3, "issuer", "leaf", false),
    ] {
        p.check(
            signer,
            "POST",
            "/grants",
            Some(json!({
                "id":id,"parent_id":parent,"recipient":pubkey(recipient),"branch":"/task/",
                "actions":["secrets-manage"],"delegable":delegable
            })),
            201,
        );
    }
    let scope = json!({"scope_kind":"project","scope_path":"","reference":"deploy"});
    let mut designation = scope.clone();
    designation["manager"] = json!(pubkey(4));
    designation["purpose"] = json!("Deploy a release");
    designation["max_ttl"] = json!(60);
    designation["recipients"] = json!([pubkey(1)]);
    manage(&p, 3, "designate", designation.clone(), 403);
    manage(&p, 2, "designate", designation, 200);
    manage(&p, 4, "checkout", scope.clone(), 200);
    p.check(1, "POST", "/grants/issuer/revoke", None, 200);
    manage(&p, 4, "checkout", scope, 403);
}

fn relay(p: &Project, signer: u8) -> tungstenite::WebSocket<std::net::TcpStream> {
    use tungstenite::client::IntoClientRequest;
    let route = "/secrets/relay";
    let mut request = (p.0.replacen("http://", "ws://", 1) + route)
        .into_client_request()
        .unwrap();
    request.headers_mut().insert(
        "Authorization",
        p.signed(signer, "GET", route, &[]).parse().unwrap(),
    );
    let stream = std::net::TcpStream::connect(request.uri().authority().unwrap().as_str()).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    tungstenite::client(request, stream).unwrap().0
}

fn receive(socket: &mut tungstenite::WebSocket<std::net::TcpStream>) -> Value {
    let frame = socket.read().unwrap().into_text().unwrap();
    serde_json::from_str(&frame).unwrap()
}

#[test]
fn authenticated_secret_relay_upgrade_reports_ready() {
    let p = Project::new();
    p.bootstrap();
    assert_eq!(receive(&mut relay(&p, 1)), json!({"type":"ready"}));
}

#[test]
fn relay_drops_provider_result_after_checkout_handoff() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use common::key;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tixology_identity::{SecretBinding, SecretFrame, sign_secret_event};
    use tungstenite::Message;

    let p = Project::new();
    p.bootstrap();
    let scoped = json!({"scope_kind":"project","scope_path":"","reference":"deploy"});
    for manager in [2, 3] {
        let mut body = scoped.clone();
        body["manager"] = json!(pubkey(manager));
        body["purpose"] = json!("deploy");
        body["max_ttl"] = json!(60);
        body["recipients"] = json!([pubkey(1)]);
        manage(&p, 1, "designate", body, 200);
    }
    let checkout = manage(&p, 2, "checkout", scoped.clone(), 200);
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":"worker","path":"/task/worker/","title":"Worker"})),
        201,
    );
    let lease = p.check(
        1,
        "POST",
        "/tasks/worker/claim",
        Some(json!({"lease_seconds":30})),
        200,
    );
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let binding = SecretBinding {
        deployment: p.0.clone(),
        ticket: "worker".into(),
        worker: pubkey(1),
        manager: pubkey(2),
        lease_generation: lease["generation"].as_str().unwrap().into(),
        checkout_generation: checkout["checkout_generation"].as_str().unwrap().into(),
        request_id: "deployment-issuance".into(),
        reference: "deploy".into(),
        expires_at: now + 25,
    };
    let mut worker = relay(&p, 1);
    let mut manager = relay(&p, 2);
    assert_eq!(receive(&mut worker)["type"], "ready");
    assert_eq!(receive(&mut manager)["type"], "ready");
    let request_frame = |binding: &SecretBinding| SecretFrame::Request {
        binding: binding.clone(),
        event: sign_secret_event(
            &key(1),
            false,
            &pubkey(2),
            &serde_json::to_vec(binding).unwrap(),
            "",
            now,
        )
        .unwrap(),
    };
    let send = |socket: &mut tungstenite::WebSocket<std::net::TcpStream>, frame: &SecretFrame| {
        socket
            .send(Message::Text(serde_json::to_string(frame).unwrap().into()))
            .unwrap();
    };
    let mut wrong_project = binding.clone();
    wrong_project.deployment.push_str("-other");
    send(&mut worker, &request_frame(&wrong_project));
    assert_eq!(receive(&mut worker)["status"], 403);
    send(&mut worker, &request_frame(&binding));
    assert_eq!(receive(&mut worker)["forwarded"], true);
    assert_eq!(receive(&mut manager)["type"], "request");
    let begin = json!({"binding":binding,"recipe_version":"r1"});
    assert_eq!(
        manage(&p, 2, "begin", begin.clone(), 200)["state"],
        "started"
    );
    assert_eq!(manage(&p, 2, "begin", begin, 200)["state"], "pending");
    let mut first = binding.clone();
    first.request_id = "first-issuance".into();
    send(&mut worker, &request_frame(&first));
    assert_eq!(receive(&mut worker)["forwarded"], true);
    assert_eq!(
        receive(&mut manager)["binding"]["request_id"],
        "first-issuance"
    );
    let mut ciphertext_bytes = [0; 99];
    ciphertext_bytes[0] = 2;
    let ciphertext = STANDARD.encode(ciphertext_bytes);
    let delivery_frame = |binding: &SecretBinding| SecretFrame::Delivery {
        binding: binding.clone(),
        recipe_version: "r1".into(),
        event: sign_secret_event(
            &key(2),
            true,
            &pubkey(1),
            &serde_json::to_vec(binding).unwrap(),
            &ciphertext,
            now,
        )
        .unwrap(),
    };
    manage(&p, 1, "check", json!({"binding":first}), 403);
    manage(
        &p,
        2,
        "begin",
        json!({"binding":first,"recipe_version":"r1"}),
        200,
    );
    send(&mut manager, &delivery_frame(&first));
    assert_eq!(receive(&mut manager)["forwarded"], true);
    let first_delivery = receive(&mut worker);
    assert_eq!(first_delivery["type"], "delivery");
    assert_eq!(first_delivery["event"]["content"], ciphertext);
    assert_eq!(
        manage(&p, 1, "check", json!({"binding":first}), 200)["expires_at"],
        now + 25
    );
    drop(worker);
    let mut worker = relay(&p, 1);
    assert_eq!(receive(&mut worker)["type"], "ready");
    send(&mut worker, &request_frame(&first));
    assert_eq!(receive(&mut worker)["forwarded"], true);
    assert_eq!(receive(&mut manager)["type"], "request");
    send(&mut manager, &delivery_frame(&first));
    assert_eq!(receive(&mut manager)["forwarded"], true);
    assert_eq!(
        receive(&mut worker)["binding"]["request_id"],
        "first-issuance"
    );
    let mut release = scoped.clone();
    release["checkout_generation"] = checkout["checkout_generation"].clone();
    manage(&p, 2, "release", release, 200);
    manage(&p, 3, "checkout", scoped, 200);
    send(&mut manager, &delivery_frame(&binding));
    assert_eq!(receive(&mut manager)["status"], 403);
    send(&mut worker, &request_frame(&binding));
    assert_eq!(receive(&mut worker)["status"], 403);
    manage(&p, 1, "check", json!({"binding":binding}), 403);
}

#[test]
fn recipient_and_project_boundaries_hide_designations() {
    let first = Project::new();
    let second = Project::new();
    for p in [&first, &second] {
        p.bootstrap();
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({
                "id":"task","path":"/task/task/","title":"Task"
            })),
            201,
        );
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":"worker","parent_id":"root-task","branch":"/task/task/",
                "recipient":pubkey(2),"actions":["claim","read"]
            })),
            201,
        );
    }
    let mut root = json!({"scope_kind":"root","scope_path":"","reference":"registry"});
    root["manager"] = json!(pubkey(3));
    root["purpose"] = json!("registry");
    root["max_ttl"] = json!(60);
    root["recipients"] = json!([pubkey(2)]);
    manage(&first, 1, "designate", root, 200);
    for (project, worker, expected) in [(&first, 1, 0), (&second, 2, 0)] {
        let lease = project.check(
            worker,
            "POST",
            "/tasks/claim-next",
            Some(json!({"lease_seconds":30})),
            200,
        );
        assert_eq!(
            lease["context"]["secrets"].as_array().unwrap().len(),
            expected
        );
    }
}
