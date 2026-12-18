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
    let mut local = task.clone();
    local["manager"] = json!(pubkey(5));
    local["purpose"] = json!("Deploy locally");
    local["max_ttl"] = json!(30);
    local["recipients"] = json!([pubkey(1)]);
    manage(&p, 1, "designate", local, 200);
    manage(&p, 5, "checkout", task.clone(), 200);
    assert_eq!(catalog()[0]["manager"], pubkey(5));
    let mut withdraw = task.clone();
    withdraw["manager"] = json!(pubkey(5));
    manage(&p, 1, "withdraw", withdraw, 200);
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
        (1, 6, "root-task", "independent", true),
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
    manage(&p, 2, "designate", designation.clone(), 200);
    let mut withdraw = scope.clone();
    withdraw["manager"] = json!(pubkey(4));
    manage(&p, 3, "withdraw", withdraw.clone(), 403);
    manage(&p, 6, "withdraw", withdraw, 403);
    manage(&p, 3, "block", scope.clone(), 403);
    manage(
        &p,
        3,
        "checkout",
        json!({"scope_kind":"task","scope_path":"missing","reference":"deploy"}),
        403,
    );
    let old = manage(&p, 4, "checkout", scope.clone(), 200);
    p.check(1, "POST", "/grants/issuer/revoke", None, 200);
    manage(&p, 4, "checkout", scope.clone(), 403);
    manage(&p, 1, "designate", designation.clone(), 200);
    manage(&p, 1, "designate", designation, 409);
    let replacement = manage(&p, 4, "checkout", scope, 200);
    assert_ne!(
        old["checkout_generation"],
        replacement["checkout_generation"]
    );
}

type Relay = tungstenite::WebSocket<std::net::TcpStream>;

fn connect_relay(p: &Project, signer: u8) -> Result<Relay, u16> {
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
    match tungstenite::client(request, stream) {
        Ok((socket, _)) => Ok(socket),
        Err(tungstenite::HandshakeError::Failure(tungstenite::Error::Http(response))) => {
            Err(response.status().as_u16())
        }
        Err(error) => panic!("unexpected WebSocket error {error}"),
    }
}

fn relay(p: &Project, signer: u8) -> Relay {
    connect_relay(p, signer).unwrap()
}

fn receive(socket: &mut Relay) -> Value {
    let frame = socket.read().unwrap().into_text().unwrap();
    serde_json::from_str(&frame).unwrap()
}

#[test]
fn authenticated_secret_relay_upgrade_reports_ready() {
    let p = Project::new();
    p.bootstrap();
    assert_eq!(receive(&mut relay(&p, 1)), json!({"type":"ready"}));
    assert_eq!(connect_relay(&p, 2).unwrap_err(), 403);
}

#[test]
fn protected_delivery_rejects_a_cached_generation_and_relay_replay() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use common::key;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tixology_identity::{SecretBinding, SecretFrame, sign_secret_event};
    use tungstenite::Message;

    let p = Project::new();
    p.bootstrap();
    for (name, actor) in [("stable-worker", 3), ("worker-session", 4)] {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":name,"parent_id":"root-task","recipient":pubkey(actor),
                "branch":"/task/build/","actions":["read","claim"]
            })),
            201,
        );
    }
    let policy = |revision| {
        json!({
            "version":1,"expected_revision":revision,"fields":{
                "project.renderer":{"type":"label","matching":"any","mode":"mandatory","allowed_values":["cpu","metal"]}
            }
        })
    };
    p.check(1, "PUT", "/eligibility-policy", Some(policy(0)), 200);
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"build","path":"/task/build/","title":"Build fixture",
            "document":{"execution_requirements":{"project.renderer":"metal"}}
        })),
        201,
    );
    let session_route = format!("/eligibility-policy/sessions/{}", pubkey(4));
    p.check(
        1,
        "PUT",
        &session_route,
        Some(json!({
            "worker":pubkey(3),"branch":"/task/build/","policy_revision":1,
            "capabilities":{"project.renderer":"metal"},"ttl_seconds":300
        })),
        200,
    );
    let lease = p.check(4, "POST", "/tasks/build/claim", Some(json!({
        "lease_seconds":60,
        "worker_selection":{"version":1,"capabilities":{"project.renderer":"cpu"},"ignore_preferences":true}
    })), 200);
    let scope = json!({"scope_kind":"project","scope_path":"","reference":"fixture"});
    let mut designation = scope.clone();
    designation["manager"] = json!(pubkey(2));
    designation["purpose"] = json!("Test delivery");
    designation["max_ttl"] = json!(60);
    designation["recipients"] = json!([pubkey(4)]);
    manage(&p, 1, "designate", designation, 200);
    let checkout = manage(&p, 2, "checkout", scope, 200);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let binding = SecretBinding {
        deployment: p.0.clone(),
        ticket: "build".into(),
        worker: pubkey(4),
        manager: pubkey(2),
        lease_generation: lease["generation"].as_str().unwrap().into(),
        checkout_generation: checkout["checkout_generation"].as_str().unwrap().into(),
        request_id: "protected-issuance".into(),
        reference: "fixture".into(),
        expires_at: now + 55,
        recipient: None,
    };
    let request = SecretFrame::Request {
        binding: binding.clone(),
        event: sign_secret_event(
            &key(4),
            false,
            &pubkey(2),
            &serde_json::to_vec(&binding).unwrap(),
            "",
            now,
        )
        .unwrap(),
    };
    let mut ciphertext = [0; 99];
    ciphertext[0] = 2;
    let delivery = SecretFrame::Delivery {
        binding: binding.clone(),
        recipe_version: "v1".into(),
        event: sign_secret_event(
            &key(2),
            true,
            &pubkey(4),
            &serde_json::to_vec(&binding).unwrap(),
            &STANDARD.encode(ciphertext),
            now,
        )
        .unwrap(),
    };
    let mut worker = relay(&p, 4);
    let mut manager = relay(&p, 2);
    assert_eq!(receive(&mut worker)["type"], "ready");
    assert_eq!(receive(&mut manager)["type"], "ready");
    let send = |socket: &mut Relay, frame: &SecretFrame| {
        socket
            .send(Message::Text(serde_json::to_string(frame).unwrap().into()))
            .unwrap();
    };
    send(&mut worker, &request);
    assert_eq!(receive(&mut worker)["forwarded"], true);
    assert_eq!(receive(&mut manager)["type"], "request");
    manage(
        &p,
        2,
        "begin",
        json!({"binding":binding,"recipe_version":"v1"}),
        200,
    );
    send(&mut manager, &delivery);
    assert_eq!(receive(&mut manager)["forwarded"], true);
    assert_eq!(receive(&mut worker)["type"], "delivery");

    let check = json!({"binding":binding});
    manage(&p, 4, "check", check.clone(), 200);
    let mut unknown = binding.clone();
    unknown.lease_generation = "a".repeat(64);
    assert_eq!(
        manage(&p, 4, "check", json!({"binding":unknown}), 403),
        json!({"error":"permission denied"})
    );
    let mut expired = binding.clone();
    expired.expires_at = now - 1;
    assert_eq!(
        manage(&p, 4, "check", json!({"binding":expired}), 403),
        json!({"error":"permission denied"})
    );
    let start = std::time::Instant::now();
    for _ in 0..20 {
        manage(&p, 4, "check", check.clone(), 200);
    }
    eprintln!(
        "20 signed protected cache authority checks: {:?}",
        start.elapsed()
    );
    p.check(1, "PUT", "/eligibility-policy", Some(policy(1)), 200);
    assert_eq!(
        manage(&p, 4, "check", check.clone(), 403)["code"],
        "WORKER_INELIGIBLE"
    );
    assert_eq!(
        manage(&p, 2, "check", check.clone(), 403),
        json!({"error":"permission denied"})
    );
    assert_eq!(
        manage(&p, 3, "check", check.clone(), 403),
        json!({"error":"permission denied"})
    );
    send(&mut manager, &delivery);
    assert_eq!(receive(&mut manager)["status"], 403);
    send(&mut worker, &request);
    let mut rejection = receive(&mut worker);
    assert_eq!(rejection["status"], 403, "{rejection}");
    p.check(1, "POST", &format!("{session_route}/revoke"), None, 200);
    rejection = manage(&p, 4, "status", check, 403);
    assert_eq!(rejection["code"], "WORKER_INELIGIBLE");
}

#[test]
fn relay_drops_provider_result_after_checkout_handoff() {
    verify_delayed_delivery(false);
}

#[test]
fn relay_drops_provider_result_after_worker_takeover() {
    verify_delayed_delivery(true);
}

fn verify_delayed_delivery(take_over_ticket: bool) {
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
        recipient: None,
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
    let mut uncertain = binding.clone();
    uncertain.request_id = "uncertain-issuance".into();
    send(&mut worker, &request_frame(&uncertain));
    assert_eq!(receive(&mut worker)["forwarded"], true);
    assert_eq!(receive(&mut manager)["type"], "request");
    manage(
        &p,
        2,
        "outcome",
        json!({
            "binding":uncertain,"recipe_version":"r1","outcome":"uncertain"
        }),
        200,
    );
    assert_eq!(
        manage(&p, 1, "status", json!({"binding":uncertain}), 200)["state"],
        "uncertain"
    );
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
        1,
        "check",
        json!({"binding":first,"role":"manager"}),
        403,
    );
    manage(
        &p,
        2,
        "check",
        json!({"binding":first,"role":"manager"}),
        200,
    );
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
    let reconnect_started = std::time::Instant::now();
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
    eprintln!(
        "secret relay reconnect, signed retry and delivery {:?}",
        reconnect_started.elapsed()
    );
    let mut recovered_bytes = ciphertext_bytes;
    recovered_bytes[1] = 7;
    let new_ciphertext = STANDARD.encode(recovered_bytes);
    let recovered = SecretFrame::Delivery {
        binding: first.clone(),
        recipe_version: "r1".into(),
        event: sign_secret_event(
            &key(2),
            true,
            &pubkey(1),
            &serde_json::to_vec(&first).unwrap(),
            &new_ciphertext,
            now,
        )
        .unwrap(),
    };
    send(&mut manager, &recovered);
    assert_eq!(receive(&mut manager)["forwarded"], true);
    assert_eq!(receive(&mut worker)["event"]["content"], new_ciphertext);
    let mut winner = first.clone();
    winner.request_id = "winner-issuance".into();
    send(&mut worker, &request_frame(&winner));
    assert_eq!(receive(&mut worker)["forwarded"], true);
    assert_eq!(
        receive(&mut manager)["binding"]["request_id"],
        "winner-issuance"
    );
    manage(
        &p,
        2,
        "begin",
        json!({"binding":winner,"recipe_version":"r1"}),
        200,
    );
    send(&mut manager, &delivery_frame(&winner));
    assert_eq!(receive(&mut manager)["forwarded"], true);
    assert_eq!(
        receive(&mut worker)["binding"]["request_id"],
        "winner-issuance"
    );
    let discard = json!({"binding":first,"winner":winner});
    manage(&p, 2, "discard", discard.clone(), 403);
    manage(&p, 1, "discard", discard.clone(), 200);
    manage(&p, 1, "discard", discard, 200);
    manage(&p, 1, "check", json!({"binding":first}), 403);
    let manager_check = manage(
        &p,
        2,
        "check",
        json!({"binding":first,"role":"manager"}),
        200,
    );
    assert_eq!(manager_check["discarded_for"], "winner-issuance");
    assert_eq!(
        manage(&p, 1, "status", json!({"binding":first}), 200)["state"],
        "discarded"
    );
    manage(&p, 1, "check", json!({"binding":winner}), 200);
    if take_over_ticket {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":"replacement-worker","parent_id":"root-task","recipient":pubkey(4),
                "branch":"/task/worker/","actions":["read","claim","write"]
            })),
            201,
        );
        p.check(
            4,
            "POST",
            "/tasks/worker/force",
            Some(json!({"lease_seconds":30})),
            200,
        );
    } else {
        let mut release = scoped.clone();
        release["checkout_generation"] = checkout["checkout_generation"].clone();
        manage(&p, 2, "release", release, 200);
        manage(&p, 3, "checkout", scoped, 200);
    }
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

#[test]
#[ignore = "run explicitly to profile scoped catalogs and relay connection limits"]
fn secrets_catalog_and_relay_profile() {
    use std::time::Instant;

    let p = Project::new();
    p.bootstrap();
    p.check(
        1,
        "POST",
        "/nodes",
        Some(json!({
            "id":"unrelated","path":"/task/unrelated/","title":"Unrelated"
        })),
        201,
    );
    for (count, scope, path) in [(512, "task", "unrelated"), (32, "root", "")] {
        for i in 0..count {
            manage(
                &p,
                1,
                "designate",
                json!({
                    "scope_kind":scope,"scope_path":path,"reference":format!("reference-{i}"),
                    "manager":pubkey(2),"recipients":[pubkey(1)],"purpose":"Profile","max_ttl":60
                }),
                200,
            );
        }
    }
    manage(
        &p,
        2,
        "checkout",
        json!({"scope_kind":"root","scope_path":"","reference":"reference-0"}),
        200,
    );
    for depth in [1, 16, 64] {
        let ticket = format!("depth-{depth}");
        let path = format!("/task/{ticket}/{}", "level/".repeat(depth - 1));
        p.check(
            1,
            "POST",
            "/nodes",
            Some(json!({"id":ticket,"path":path,"title":ticket})),
            201,
        );
        let lease = p.check(
            1,
            "POST",
            &format!("/tasks/{ticket}/claim"),
            Some(json!({"lease_seconds":30})),
            200,
        );
        let generation = lease["generation"].as_str().unwrap();
        let route = format!("/tasks/{ticket}/secrets?lease_generation={generation}");
        let mut times = Vec::new();
        for _ in 0..30 {
            let start = Instant::now();
            let catalog = p.check(1, "GET", &route, None, 200)["catalog"].clone();
            times.push(start.elapsed());
            assert_eq!(catalog.as_array().unwrap().len(), 32);
            assert_eq!(catalog[0]["available"], true);
        }
        times.sort_unstable();
        eprintln!(
            "catalog depth {depth}, 32 visible, 512 unrelated, 30 samples median {:?} p95 {:?}",
            times[15], times[28]
        );
    }
    for worker in 2..=17 {
        p.check(
            1,
            "POST",
            "/grants",
            Some(json!({
                "id":format!("socket-worker-{worker}"),"parent_id":"root-task","branch":"/task/",
                "recipient":pubkey(worker),"actions":["claim"]
            })),
            201,
        );
    }
    let start = Instant::now();
    let mut sockets = Vec::new();
    for worker in 1..=16 {
        for _ in 0..8 {
            let mut socket = relay(&p, worker);
            assert_eq!(receive(&mut socket)["type"], "ready");
            sockets.push(socket);
        }
        assert_eq!(connect_relay(&p, worker).unwrap_err(), 429);
    }
    assert_eq!(connect_relay(&p, 17).unwrap_err(), 429);
    let other = Project::new();
    other.bootstrap();
    assert_eq!(receive(&mut relay(&other, 1))["type"], "ready");
    eprintln!(
        "128 relay connections over 16 workers, excess identity and project connections rejected, {:?}",
        start.elapsed()
    );
    drop(sockets);
}
