mod common;

use common::{Project, assert_loopback, nonce, pubkey};
use serde_json::json;
use std::time::{SystemTime, UNIX_EPOCH};
use tixology_identity::hid_audit::{EditTarget, RequestProof, RootPin, verify_ticket_title_edit};

#[test]
fn signed_title_edit_distinguishes_human_actor_and_daemon_retry() {
    let project = Project::new();
    let (origin, project_id) = project.0.split_once("/projects/").unwrap();
    assert_loopback(origin);
    let root_signer = pubkey(1);
    let human = pubkey(2);
    let daemon = pubkey(3);
    let root = RootPin {
        origin,
        project: project_id,
        grant_id: "root-task",
        branch: "/task/",
        actions: &[
            "read",
            "write",
            "claim",
            "suggest",
            "approve",
            "secrets-manage",
        ],
        expires_at: None,
        delegable: true,
        principal: &root_signer,
        represented_human: &human,
    };
    let target = EditTarget {
        node_id: "edit",
        canonical_path: "/task/contributor/edit/",
    };
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":target.node_id,"path":target.canonical_path,"title":"Initial"})),
        201,
    );

    let mut chain = Vec::new();
    for (issuer, id, parent, recipient, delegable) in [
        (1, "human", "root-task", &human, true),
        (2, "daemon", "human", &daemon, false),
    ] {
        let grant = json!({"id":id,"parent_id":parent,"recipient":recipient,"branch":"/task/contributor/","actions":["read","write"],"delegable":delegable});
        let proof = sign(&project, issuer, "POST", "/grants", grant.to_string());
        let (status, receipt) = project.send(
            "POST",
            "/grants",
            proof.body.as_bytes(),
            Some(&proof.authorization),
        );
        assert_eq!(status, 201, "{receipt}");
        chain.push(proof);
    }

    let route = "/nodes/edit";
    let direct = sign(
        &project,
        2,
        "PATCH",
        route,
        json!({"expected_version":1,"title":"Human edit"}).to_string(),
    );
    let direct_audit = verify_ticket_title_edit(&root, &target, &chain[..1], &direct).unwrap();
    assert_eq!(direct_audit.actor, human);
    assert_eq!(direct_audit.represented_human, human);
    assert_eq!(
        project
            .send(
                "PATCH",
                route,
                direct.body.as_bytes(),
                Some(&direct.authorization)
            )
            .0,
        200
    );

    let body = json!({"expected_version":2,"title":"Daemon edit"}).to_string();
    let request = sign(&project, 3, "PATCH", route, body.clone());
    let audit = verify_ticket_title_edit(&root, &target, &chain, &request).unwrap();
    assert_eq!(audit.actor, daemon);
    assert_eq!(audit.represented_human, human);
    assert_eq!(audit.grant_ids, ["root-task", "human", "daemon"]);
    assert_eq!(audit.grant_event_ids.len(), 2);
    assert_eq!(audit.grant_event_ids[0], direct_audit.grant_event_ids[0]);
    assert_eq!(
        project
            .send(
                "PATCH",
                route,
                request.body.as_bytes(),
                Some(&request.authorization)
            )
            .0,
        200
    );
    let altered_body = json!({"expected_version":2,"title":"Unsigned alteration"}).to_string();
    assert_eq!(
        project
            .send(
                "PATCH",
                route,
                altered_body.as_bytes(),
                Some(&request.authorization)
            )
            .0,
        401
    );
    let outside = EditTarget {
        node_id: target.node_id,
        canonical_path: "/task/other/edit/",
    };
    assert!(verify_ticket_title_edit(&root, &outside, &chain, &request).is_err());
    assert!(verify_ticket_title_edit(&root, &target, &chain[..1], &request).is_err());
    let fake_human = pubkey(4);
    for wrong_pin in [
        RootPin {
            origin: "http://127.0.0.1:1",
            ..root
        },
        RootPin {
            project: "another-project",
            ..root
        },
        RootPin {
            branch: "/task/other/",
            ..root
        },
        RootPin {
            actions: &["read"],
            ..root
        },
        RootPin {
            expires_at: Some(request.observed_at),
            ..root
        },
        RootPin {
            delegable: false,
            ..root
        },
    ] {
        assert!(verify_ticket_title_edit(&wrong_pin, &target, &chain, &request).is_err());
    }
    let wrong_human = RootPin {
        represented_human: &fake_human,
        ..root
    };
    assert!(verify_ticket_title_edit(&wrong_human, &target, &chain, &request).is_err());
    let fake_lineage = sign(&project, 3, "POST", "/grants", chain[1].body.clone());
    let self_issued = [
        sign(&project, 1, "POST", "/grants", chain[0].body.clone()),
        fake_lineage,
    ];
    assert!(verify_ticket_title_edit(&root, &target, &self_issued, &request).is_err());
    let impersonation = sign(
        &project,
        3,
        "PATCH",
        route,
        json!({"expected_version":2,"title":"Daemon edit","on_behalf_of":fake_human}).to_string(),
    );
    assert!(verify_ticket_title_edit(&root, &target, &chain, &impersonation).is_err());
    for (method, route) in [
        ("POST", "/pay"),
        ("POST", "/send"),
        ("POST", "/book"),
        ("POST", "/commit"),
    ] {
        let external = sign(&project, 3, method, route, body.clone());
        assert!(verify_ticket_title_edit(&root, &target, &chain, &external).is_err());
    }
    let retry = sign(&project, 3, "PATCH", route, body);
    let retry_audit = verify_ticket_title_edit(&root, &target, &chain, &retry).unwrap();
    assert_eq!(retry_audit.operation_id, audit.operation_id);
    assert_ne!(retry_audit.event_id, audit.event_id);
    assert_eq!(
        project
            .send(
                "PATCH",
                route,
                retry.body.as_bytes(),
                Some(&retry.authorization)
            )
            .0,
        409
    );

    for (branch, actions) in [
        ("/task/contributor/", json!(["read"])),
        ("/task/", json!(["read", "write"])),
        ("/task/contributor/", json!(["write", "approve"])),
    ] {
        let first = sign(&project, 1, "POST", "/grants", chain[0].body.clone());
        let unsuitable = sign(
            &project,
            2,
            "POST",
            "/grants",
            json!({
                "id":"other-device","parent_id":"human","recipient":daemon,
                "branch":branch,"actions":actions,"delegable":false
            })
            .to_string(),
        );
        let edit = sign(&project, 3, "PATCH", route, retry.body.clone());
        assert!(verify_ticket_title_edit(&root, &target, &[first, unsuitable], &edit).is_err());
    }

    let queued = sign(
        &project,
        3,
        "PATCH",
        route,
        json!({"expected_version":3,"title":"Offline edit"}).to_string(),
    );
    assert!(verify_ticket_title_edit(&root, &target, &chain, &queued).is_ok());
    project.check(2, "POST", "/grants/daemon/revoke", None, 200);
    let fresh = sign(&project, 3, "PATCH", route, queued.body);
    assert_eq!(
        project
            .send(
                "PATCH",
                route,
                fresh.body.as_bytes(),
                Some(&fresh.authorization)
            )
            .0,
        404
    );
    let node = project.check(2, "GET", route, None, 200);
    assert_eq!(node["version"], 3);
    assert_eq!(node["title"], "Daemon edit");
}

#[test]
fn a_human_who_holds_the_root_can_delegate_without_self_issuing() {
    let project = Project::new();
    let (origin, project_id) = project.0.split_once("/projects/").unwrap();
    assert_loopback(origin);
    let human = pubkey(1);
    let device = pubkey(2);
    let root = RootPin {
        origin,
        project: project_id,
        grant_id: "root-task",
        branch: "/task/",
        actions: &[
            "read",
            "write",
            "claim",
            "suggest",
            "approve",
            "secrets-manage",
        ],
        expires_at: None,
        delegable: true,
        principal: &human,
        represented_human: &human,
    };
    let target = EditTarget {
        node_id: "edit",
        canonical_path: "/task/contributor/edit/",
    };
    project.bootstrap();
    project.check(
        1,
        "POST",
        "/nodes",
        Some(json!({"id":target.node_id,"path":target.canonical_path,"title":"Initial"})),
        201,
    );
    let grant = sign(
        &project,
        1,
        "POST",
        "/grants",
        json!({
            "id":"daemon","parent_id":"root-task","recipient":device,
            "branch":"/task/contributor/","actions":["write","read"],"delegable":false
        })
        .to_string(),
    );
    assert_eq!(
        project
            .send(
                "POST",
                "/grants",
                grant.body.as_bytes(),
                Some(&grant.authorization)
            )
            .0,
        201
    );
    let edit = sign(
        &project,
        2,
        "PATCH",
        "/nodes/edit",
        json!({"title":"Device","expected_version":1}).to_string(),
    );
    let evidence = verify_ticket_title_edit(&root, &target, &[grant], &edit).unwrap();
    assert_eq!(evidence.actor, device);
    assert_eq!(evidence.represented_human, human);
    assert_eq!(evidence.grant_ids, ["root-task", "daemon"]);
}

fn sign(project: &Project, actor: u8, method: &str, route: &str, body: String) -> RequestProof {
    let observed_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let authorization = tixology_identity::sign(
        &common::key(actor),
        &format!("{}{route}", project.0),
        method,
        body.as_bytes(),
        observed_at,
        &nonce(),
    )
    .unwrap();
    RequestProof {
        authorization,
        body,
        observed_at,
    }
}
