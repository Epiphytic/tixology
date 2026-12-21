use tixology_agent_bootstrap::*;
use tixology_agent_provider::Fence;
use tixology_identity::public_key;

fn key(number: u8) -> String {
    format!("{number:064x}")
}

#[test]
fn challenge_rejects_drift_wrong_project_wrong_guest_and_expiry() {
    let pins = Pins {
        controller: public_key(&key(1)).unwrap(),
        fence: Fence {
            project: "project".into(),
            provider: "vm".into(),
            generation: 1,
            shortage: "shortage".into(),
            token: [1; 32],
            definition: [2; 32],
            host_key: public_key(&key(2)).unwrap(),
        },
        resource_id: "guest-1".into(),
        image_sha256: [3; 32],
        runtime_sha256: [4; 32],
        components: [("/bin/worker".into(), [5; 32])].into(),
        capabilities: ["linux".into()].into(),
    };
    let challenge = issue(&pins, &key(1), 10, 50).unwrap();
    let answer = answer(&pins, &challenge, &key(2), 11).unwrap();
    assert!(verify(&pins, &challenge, &answer, 12).is_ok());
    assert!(verify(&pins, &challenge, &answer, 50).is_err());
    assert!(verify(&pins, &challenge, &answer, 9).is_err());
    assert!(tixology_agent_bootstrap::answer(&pins, &challenge, &key(3), 11).is_err());
    for bad in [
        Pins {
            image_sha256: [9; 32],
            ..pins.clone()
        },
        Pins {
            runtime_sha256: [9; 32],
            ..pins.clone()
        },
        Pins {
            fence: Fence {
                project: "other".into(),
                ..pins.fence.clone()
            },
            ..pins.clone()
        },
        Pins {
            fence: Fence {
                generation: 2,
                ..pins.fence.clone()
            },
            ..pins.clone()
        },
    ] {
        assert!(verify(&bad, &challenge, &answer, 12).is_err());
    }
}

#[test]
fn provider_ledger_enrollment_is_exact_and_once_only() {
    use std::os::unix::fs::PermissionsExt;
    use tixology_agent_provider::*;
    use tixology_identity::managed_authority::{sign_grant, sign_request};

    struct Connector;
    impl Adapter for Connector {
        fn provider(&self) -> &str {
            "vm"
        }
        fn definition(&self) -> [u8; 32] {
            [5; 32]
        }
        fn apply(&mut self, request: &EffectRequest) -> Option<Observation> {
            Some(Observation {
                fence: request.fence.clone(),
                operation: request.operation.clone(),
                presence: Presence::Present(Resource {
                    id: "instance".into(),
                    units: 1,
                }),
                inspection: request.inspection.clone(),
            })
        }
        fn observe(&mut self, request: &EffectRequest) -> Option<Observation> {
            self.apply(request)
        }
    }

    let controller = key(1);
    let operator = public_key(&controller).unwrap();
    let policy = Policy {
        project: "project".into(),
        operator: operator.clone(),
        generation: 1,
        providers: [(
            "vm".into(),
            Provider {
                kind: Kind::Managed,
                definition: [5; 32],
                features: [Feature::Create, Feature::Destroy].into(),
                capabilities: ["linux".into()].into(),
                max_concurrency: 1,
                max_cost: 2,
                unit_cost: 1,
            },
        )]
        .into(),
        statics: vec![],
    };
    let delegate = key(3);
    let grant = sign_grant(
        &controller,
        Grant {
            issuer: operator.clone(),
            recipient: public_key(&delegate).unwrap(),
            scope: provider_scope("project", "vm", 1),
            issued_at: 1,
            expires_at: 100,
            permissions: [Permission::Provision].into(),
            parent: None,
        },
    )
    .unwrap();
    let auth = |nonce: &str, action| {
        let intent = Intent {
            provider: "vm".into(),
            shortage: "demand".into(),
            nonce: nonce.into(),
            issued_at: 1,
            expires_at: 100,
            action,
        };
        Authorization {
            signed: sign_request(&delegate, intent.request(&grant).unwrap()).unwrap(),
            intent,
            grant: grant.clone(),
        }
    };
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let db = temp.path().canonicalize().unwrap().join("provider");
    let mut ledger = Ledger::create(&db, &policy).unwrap();
    let capabilities = std::collections::BTreeSet::from(["linux".into()]);
    ledger
        .reserve(
            &auth(
                "reserve",
                Action::Reserve(Demand {
                    shortage: "demand".into(),
                    units: 1,
                    capabilities: capabilities.clone(),
                    host_key: public_key(&key(2)).unwrap(),
                }),
            ),
            10,
        )
        .unwrap();
    let created = ledger
        .provision(&auth("create", Action::Create), 11, &mut Connector)
        .unwrap();
    assert_eq!(created.phase, Phase::Created);

    let pins = Pins {
        controller: operator,
        fence: created.fence,
        resource_id: "instance".into(),
        image_sha256: [3; 32],
        runtime_sha256: [4; 32],
        components: [("/bin/worker".into(), [6; 32])].into(),
        capabilities,
    };
    let challenge = issue(&pins, &controller, 12, 50).unwrap();
    let reply = answer(&pins, &challenge, &key(2), 13).unwrap();
    assert!(
        enroll(
            &mut ledger,
            &auth("wrong", Action::Enroll),
            &pins,
            &challenge,
            &reply,
            14
        )
        .is_err()
    );
    let authorized = auth(&hex::encode(challenge.challenge.nonce), Action::Enroll);
    let competing = issue(&pins, &controller, 12, 54).unwrap();
    let competing_reply = answer(&pins, &competing, &key(2), 13).unwrap();
    let competing_auth = auth(&hex::encode(competing.challenge.nonce), Action::Enroll);
    drop(ledger);
    let barrier = std::sync::Barrier::new(2);
    let attempt =
        |authorization: &Authorization, challenge: &SignedChallenge, response: &SignedReadiness| {
            let mut ledger = Ledger::open(&db, &policy).unwrap();
            barrier.wait();
            enroll(&mut ledger, authorization, &pins, challenge, response, 14)
        };
    std::thread::scope(|scope| {
        let first = scope.spawn(|| attempt(&authorized, &challenge, &reply));
        let second = attempt(&competing_auth, &competing, &competing_reply);
        let attempts = [first.join().unwrap(), second];
        let successful: Vec<_> = attempts
            .into_iter()
            .filter_map(|attempt| attempt.ok())
            .collect();
        assert_eq!(
            successful.len(),
            1,
            "single initial enrollment atomically consumed"
        );
        assert_eq!(successful[0].phase, Phase::Enrolled);
    });
    let mut ledger = Ledger::open(&db, &policy).unwrap();
    assert!(enroll(&mut ledger, &authorized, &pins, &challenge, &reply, 15).is_err());
    let later = issue(&pins, &controller, 16, 55).unwrap();
    let later_reply = answer(&pins, &later, &key(2), 17).unwrap();
    assert!(
        enroll(
            &mut ledger,
            &auth(&hex::encode(later.challenge.nonce), Action::Enroll),
            &pins,
            &later,
            &later_reply,
            18
        )
        .is_err()
    );
    assert!(
        ledger
            .enroll_initial(
                &auth(&hex::encode(later.challenge.nonce), Action::Enroll),
                18,
                &later_reply.enrollment,
                &later_reply.enrollment_proof
            )
            .is_err(),
        "provider bootstrap must not renew an already consumed initial enrollment"
    );
}
