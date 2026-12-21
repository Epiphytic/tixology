use super::*;
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    fs,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use tixology_agent_adapters::{Assignment, Brief, Launch};
use tixology_agent_localvm::Query;
use tixology_agent_provider::{
    CleanupBinding, CleanupEvidence, EnvironmentCompatibility, EnvironmentReservation,
    EnvironmentSpec, Fence, Kind, Policy, Provider, SignedCleanup,
};
use tixology_agent_session::{AuthorityConfig, ClaimBinding};

fn write(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn manifest(root: &Path, name: &str, value: Value) {
    write(
        &root.join(name),
        &serde_json::to_vec(&value).unwrap(),
        0o600,
    );
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Claim {
    _root: tempfile::TempDir,
    _socket: UnixListener,
    work: PathBuf,
    status: Value,
    brief: SignedBrief,
    authority: TixAuthority,
}

impl Claim {
    fn new(generation: u64, operator: &str) -> Self {
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let tool = root.join("tix");
        let native = root.join("native");
        write(
            &tool,
            include_bytes!("../../../../agent-session/tests/fixtures/tix.sh"),
            0o700,
        );
        write(&native, b"fixture", 0o700);
        let home = root.join("home");
        let work = root.join("work");
        for directory in [&home, &work] {
            fs::DirBuilder::new().mode(0o700).create(directory).unwrap();
        }
        let signer = tixology_identity::public_key(&format!("{:064x}", generation + 10)).unwrap();
        let live_generation = format!("{generation:064x}");
        let claim = format!("{:064x}", generation + 100);
        let payload = json!({"format":"execution-brief-v1","task":{"id":"ticket","path":"/task/ticket/"},
            "project":"project","generation":live_generation,"revision":5,"input_revisions":{"pinned":5}});
        let digest = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&payload).unwrap())
        );
        let binding = ClaimBinding {
            origin: "https://example.test".into(),
            project: "project".into(),
            task: "ticket".into(),
            task_path: "/task/ticket/".into(),
            grant: "fixture-grant".into(),
            grant_branch: "/task/ticket/".into(),
            claim_id: claim.clone(),
            lease_generation: live_generation.clone(),
            revision: 5,
            signer: signer.clone(),
            worktree: work.clone(),
            tix_binary: tool,
            brief_sha256: digest.clone(),
            plugin_sources: Default::default(),
            claude_loopback: None,
            opencode_loopback: Some("127.0.0.1:41371".parse().unwrap()),
            recovery_from: None,
        };
        let assignment = Assignment {
            project: "project".into(),
            generation,
            id: format!("job-{generation}"),
            signer: signer.clone(),
            operator: operator.into(),
            authority_digest: binding.digest().unwrap(),
            launch: Launch {
                engine: Engine::OpenCode,
                executable: native,
                worktree: work.clone(),
                home,
                model: "synthetic".into(),
                plugins: Default::default(),
                startup_timeout_ms: 1000,
                turn_timeout_ms: 1000,
            },
        };
        let brief = Brief {
            assignment,
            role_prompt: format!("ticket-{generation}"),
            tix_brief: json!({"payload":payload,"sha256":digest}).to_string(),
            expires_at_ms: (now() + 120) * 1000,
        };
        let authorization = tixology_identity::managed_authority::sign_request(
            &format!("{:064x}", 1),
            brief.request().unwrap(),
        )
        .unwrap();
        let brief = SignedBrief {
            brief,
            authorization,
        };
        let binding_path = root.join("binding");
        manifest(
            &root,
            "binding",
            json!({"origin":binding.origin,"project":"project","ticket":"ticket",
            "signer":signer,"claim":claim,"generation":live_generation}),
        );
        let status = json!({"id":"ticket","path":"/task/ticket/","status":"claimed","claimant":signer,
            "generation":live_generation,"expires_at":now()+60});
        manifest(&work, "status", status.clone());
        manifest(
            &work,
            "enrollment",
            json!({"task_id":"ticket","generation":live_generation,
            "claim_id":claim,"grant":{"id":"fixture-grant","recipient":signer,"issuer":operator,
            "branch":"/task/ticket/","tree":"task","revoked_at":null,"expires_at":null,"actions":["read","claim"]}}),
        );
        write(&work.join("brief"), brief.brief.tix_brief.as_bytes(), 0o600);
        write(&work.join("signer"), signer.as_bytes(), 0o600);
        write(&work.join("generation"), live_generation.as_bytes(), 0o600);
        manifest(&work, "readiness", json!({"status":"not_required"}));
        let socket = root.join("broker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let authority = TixAuthority::new(
            AuthorityConfig {
                binding,
                socket,
                capability: zeroize::Zeroizing::new("1".repeat(64)),
                turn_binding_file: binding_path,
            },
            &brief.brief.assignment,
        )
        .unwrap();
        Self {
            _root: dir,
            _socket: listener,
            work,
            status,
            brief,
            authority,
        }
    }
}

#[test]
fn signed_warm_calls_share_one_slot_and_hold_failed_handoffs() {
    let state = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let operator = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    let policy = Policy {
        project: "project".into(),
        operator: operator.clone(),
        generation: 1,
        providers: [(
            "local".into(),
            Provider {
                kind: Kind::Static,
                definition: [1; 32],
                features: Default::default(),
                capabilities: Default::default(),
                max_concurrency: 1,
                max_cost: 0,
                unit_cost: 0,
            },
        )]
        .into(),
        statics: Vec::new(),
    };
    let mut ledger = Ledger::create(
        &state.path().canonicalize().unwrap().join("ledger"),
        &policy,
    )
    .unwrap();
    let compatibility = EnvironmentCompatibility {
        project: "project".into(),
        trust_domain: "trusted".into(),
        image: [2; 32],
        engine: "opencode".into(),
        platform: "arm64".into(),
        toolchain: [3; 32],
        policy: [4; 32],
        dependencies: [5; 32],
    };
    let environment = ledger
        .register_environment(EnvironmentSpec {
            id: "guest".into(),
            compatibility: compatibility.clone(),
            slots: 1,
        })
        .unwrap();
    let lookup = Lookup {
        host: "host".into(),
        owner: Fence {
            project: "project".into(),
            provider: "local".into(),
            generation: 1,
            shortage: "guest".into(),
            definition: [1; 32],
            token: [8; 32],
            host_key: "local".into(),
        },
        key: Key::Guest("guest".into()),
        operation: "warm".into(),
        query: Query::Settle,
    };
    let token_pin = RefCell::new(None::<String>);
    let starts = Cell::new(0);
    let settled = Cell::new(0);
    for generation in 1..=7 {
        let mut claim = Claim::new(generation, &operator);
        let request = EnvironmentReservation {
            environment: environment.id.clone(),
            environment_generation: environment.generation,
            compatibility: compatibility.clone(),
            assignment: claim.brief.brief.assignment.id.clone(),
            assignment_generation: claim.brief.brief.request().unwrap().envelope_digest,
        };
        let assignment =
            ReservedAssignment::reserve(&mut ledger, &request, Isolation::Worktree).unwrap();
        assert!(
            assignment
                .execute_warm_with(
                    &mut ledger,
                    &lookup,
                    &mut claim.authority,
                    &claim.brief,
                    |_| panic!("unpinned settlement"),
                    |_, _, _| panic!("unpinned startup"),
                    |_, &(), _, _, _| panic!("unpinned execution")
                )
                .is_none()
        );
        let host = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
        let binding = CleanupBinding {
            project: policy.project.clone(),
            lease: assignment.lease().clone(),
            mode: tixology_agent_provider::EnvironmentUse::Worktree,
            host: "host".into(),
            host_generation: 1,
            host_signer: host.clone(),
            task: claim.authority.binding().task.clone(),
            claim_id: claim.authority.binding().claim_id.clone(),
            claim_generation: claim.authority.binding().lease_generation.clone(),
        };
        let sign = |actor, request| {
            tixology_identity::managed_authority::sign_request(&format!("{actor:064x}"), request)
                .unwrap()
        };
        ledger
            .bind_environment_cleanup(&binding, &sign(1, binding.request(&operator).unwrap()))
            .unwrap();
        if generation == 3 {
            manifest(&claim.work, "readiness", json!({"status":"required"}));
        }
        let result = assignment.execute_warm_with(&mut ledger, &lookup, &mut claim.authority, &claim.brief,
            |_| { settled.set(settled.get()+1); generation != 5 },
            |token, _, _| {
                let mut pin = token_pin.borrow_mut();
                if let Some(pin) = pin.as_ref() { assert_eq!(pin, token); } else { *pin = Some(token.into()); }
                starts.set(starts.get()+1);
                Some(())
            },
            |_, &(), warm, input, verify| {
                let request: Value = serde_json::from_slice(input).unwrap();
                assert_eq!(request["provider_port"], 41371);
                assert_eq!(request["generation"], generation);
                assert_eq!(request["digest"], warm.digest);
                assert!(request["prompt"].as_str().unwrap().starts_with(&format!("ticket-{generation}\n")));
                assert!(request.get("capability").is_none());
                if generation == 4 {
                    let mut stale = claim.status.clone();
                    stale["expires_at"] = json!(1);
                    manifest(&claim.work, "status", stale);
                }
                let output = serde_json::to_vec(&json!({
                    "generation":generation,"digest":warm.digest,"engine":"opencode","model":"synthetic",
                    "provider_port":if generation == 7 { 41372 } else { 41371 },"pid":generation+10,"startup":{"session":format!("s-{generation}")},
                    "completion":{"session":format!("s-{generation}"),"turn":"t"},
                    "handoff":{"session":format!("s-{generation}"),"turn":"t","status":"completed"},
                })).unwrap();
                (verify(&output) && generation != 6).then_some(output)
            });
        assert_eq!(result.is_some(), generation <= 2 || generation == 6);
        if let Some(result) = &result {
            assert_eq!(result.startup.session, format!("s-{generation}"));
            assert_eq!(result.cleanup_pending, generation == 6);
        }
        assignment.revalidate(&mut ledger).unwrap();
        if generation < 7 {
            // Tests settle failed fake runners out of band. Production keeps custody.
            assert!(ledger.release_environment(assignment.lease()).is_err());
            if generation == 3 {
                let evidence = tixology_agent_provider::NeverStartedCleanup {
                    binding,
                    grant_revoked: true,
                    activity_settled: true,
                    resources_absent: true,
                };
                assert_eq!(
                    ledger
                        .release_never_started_environment(
                            &evidence,
                            &sign(1, evidence.request(&operator).unwrap()),
                            &sign(2, evidence.request(&host).unwrap())
                        )
                        .unwrap(),
                    tixology_agent_provider::CleanupOutcome::Released
                );
                continue;
            }
            let output_sha256 = result
                .as_ref()
                .map_or([42; 32], |receipt| receipt.output_sha256);
            let evidence = CleanupEvidence {
                binding,
                output_sha256,
                output_settled: true,
                grant_revoked: true,
                activity_settled: true,
                processes_stopped: true,
                workspace_clean: true,
                sockets_removed: true,
                credentials_removed: true,
                home_removed: true,
            };
            let recovery = tixology_agent_provider::CleanupSettlement {
                binding: evidence.binding.clone(),
                output_sha256,
                activity_settled: true,
                grant_revoked: true,
            };
            ledger
                .recover_environment_cleanup(
                    &recovery,
                    &sign(1, recovery.request(&operator).unwrap()),
                    |digest| digest == output_sha256,
                )
                .unwrap();
            let signed = SignedCleanup {
                operator: sign(1, evidence.request(&operator).unwrap()),
                host: sign(2, evidence.request(&host).unwrap()),
                evidence,
            };
            assert_eq!(
                ledger
                    .settle_environment_cleanup(&signed, |digest| digest == output_sha256)
                    .unwrap(),
                tixology_agent_provider::CleanupOutcome::Released
            );
            assert!(
                assignment
                    .execute_warm_with(
                        &mut ledger,
                        &lookup,
                        &mut claim.authority,
                        &claim.brief,
                        |_| panic!("released settlement"),
                        |_, _, _| panic!("released startup"),
                        |_, &(), _, _, _| panic!("released execution")
                    )
                    .is_none()
            );
        }
    }
    assert_eq!(starts.get(), 6);
    assert_eq!(settled.get(), 4);
}
