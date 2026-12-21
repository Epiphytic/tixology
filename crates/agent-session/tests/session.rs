use std::{
    fs,
    os::unix::{
        fs::{DirBuilderExt, PermissionsExt},
        net::UnixListener,
    },
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_agent_adapters::{Assignment, Authority, Engine, Gate, Launch};
use tixology_agent_session::{AuthorityConfig, ClaimBinding, TixAuthority};

struct Fixture {
    _dir: tempfile::TempDir,
    _socket: UnixListener,
    config: AuthorityConfig,
    assignment: Assignment,
}

fn write(path: &Path, value: &[u8], mode: u32) {
    fs::write(path, value).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

impl Fixture {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("tas-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .unwrap();
        let root = dir.path().canonicalize().unwrap();
        let tix = root.join("tix");
        write(&tix, include_bytes!("fixtures/tix.sh"), 0o700);
        let worktree = root.join("work");
        let home = root.join("home");
        for path in [&worktree, &home] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        write(
            &root.join("native"),
            include_bytes!("fixtures/native.py"),
            0o700,
        );
        let socket = root.join("broker.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let signer = tixology_identity::public_key(&format!("{:064x}", 2)).unwrap();
        let operator = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
        let generation = "a".repeat(64);
        let claim_id = "b".repeat(64);
        let payload = json!({"format":"execution-brief-v1","task":{"id":"ticket","path":"/task/ticket/"},"project":"project",
                            "generation":generation,"revision":5,"input_revisions":{"pinned":5}});
        let brief_sha256 = format!(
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
            claim_id,
            lease_generation: generation,
            revision: 5,
            signer,
            worktree,
            tix_binary: tix,
            brief_sha256,
            plugin_sources: Default::default(),
            claude_loopback: None,
            opencode_loopback: None,
            recovery_from: None,
        };
        let assignment = Assignment {
            id: "assignment".into(),
            project: binding.project.clone(),
            signer: binding.signer.clone(),
            operator,
            generation: 7,
            authority_digest: binding.digest().unwrap(),
            launch: Launch {
                engine: Engine::Codex,
                executable: root.join("native"),
                worktree: binding.worktree.clone(),
                home,
                model: "gpt-6.2".into(),
                plugins: Default::default(),
                startup_timeout_ms: 3000,
                turn_timeout_ms: 3000,
            },
        };
        let turn_binding_file = root.join("binding.json");
        write(&turn_binding_file, &serde_json::to_vec(&json!({
            "origin":binding.origin,"project":binding.project,"ticket":binding.task,
            "signer":binding.signer,"claim":binding.claim_id,"generation":binding.lease_generation
        })).unwrap(), 0o600);
        write(
            &binding.worktree.join("signer"),
            binding.signer.as_bytes(),
            0o600,
        );
        let fixture = Self {
            _dir: dir,
            _socket: listener,
            config: AuthorityConfig {
                binding,
                socket,
                capability: zeroize::Zeroizing::new("1".repeat(64)),
                turn_binding_file,
            },
            assignment,
        };
        let binding = &fixture.config.binding;
        fixture.put("enrollment", json!({
            "task_id":binding.task,"generation":binding.lease_generation,"claim_id":binding.claim_id,
            "grant":{"id":binding.grant,"issuer":fixture.assignment.operator,"recipient":binding.signer,"branch":binding.grant_branch,
                     "tree":"task","actions":["read","claim"],"revoked_at":null,"expires_at":null}
        }));
        fixture.put("status", json!({"id":binding.task,"path":binding.task_path,"status":"claimed","claimant":binding.signer,
                    "generation":binding.lease_generation,"expires_at":now()+60}));
        fixture.put(
            "brief",
            json!({"payload":payload,"sha256":binding.brief_sha256}),
        );
        fixture
    }

    fn put(&self, file: &str, body: Value) {
        write(
            &self.config.binding.worktree.join(file),
            &serde_json::to_vec(&body).unwrap(),
            0o600,
        );
    }

    fn authority_config(&self) -> AuthorityConfig {
        AuthorityConfig {
            binding: self.config.binding.clone(),
            socket: self.config.socket.clone(),
            capability: self.config.capability.clone(),
            turn_binding_file: self.config.turn_binding_file.clone(),
        }
    }

    fn new_authority(&self) -> TixAuthority {
        TixAuthority::new(self.authority_config(), &self.assignment).unwrap()
    }

    fn signed_brief(&self) -> tixology_agent_adapters::SignedBrief {
        self.signed_brief_with_role("operator role".into())
    }

    fn signed_brief_with_role(&self, role_prompt: String) -> tixology_agent_adapters::SignedBrief {
        let brief = tixology_agent_adapters::Brief {
            assignment: self.assignment.clone(),
            role_prompt,
            tix_brief: fs::read_to_string(self.config.binding.worktree.join("brief")).unwrap(),
            expires_at_ms: (now() + 60) * 1000,
        };
        let authorization = tixology_identity::managed_authority::sign_request(
            &format!("{:064x}", 1),
            brief.request().unwrap(),
        )
        .unwrap();
        tixology_agent_adapters::SignedBrief {
            brief,
            authorization,
        }
    }
}

#[test]
fn checks_the_broker_signer_and_current_lease_at_every_gate() {
    let fixture = Fixture::new();
    let mut authority = fixture.new_authority();
    for gate in [Gate::Startup, Gate::Bootstrap, Gate::Turn] {
        assert_eq!(
            authority.authorize(&fixture.assignment, gate).unwrap(),
            fixture.assignment.signer
        );
    }
    fixture.put("status", json!({"id":"ticket","status":"open"}));
    assert!(
        authority
            .authorize(&fixture.assignment, Gate::Turn)
            .is_err()
    );
}

#[test]
fn rejects_non_task_or_revoked_grant_even_if_other_receipt_fields_match() {
    let fixture = Fixture::new();
    let mut authority = fixture.new_authority();
    let path = fixture.config.binding.worktree.join("enrollment");
    let mut receipt: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    receipt["grant"]["tree"] = json!("spec");
    fixture.put("enrollment", receipt);
    assert!(
        authority
            .authorize(&fixture.assignment, Gate::Turn)
            .is_err()
    );
}

#[test]
fn signed_bootstrap_and_turn_use_native_receipts_then_revocation_holds_queue() {
    use tixology_agent_adapters::State;
    use tixology_agent_session::ManagedSession;
    let fixture = Fixture::new();
    let dir = fixture._dir.path().canonicalize().unwrap();
    let mut session = ManagedSession::create(
        &dir.join("queue.sqlite"),
        &fixture.assignment,
        fixture.authority_config(),
    )
    .unwrap();
    let mut invalid = fixture.signed_brief();
    invalid.brief.role_prompt.push_str(" tampered");
    assert!(session.start(&invalid).is_err());
    let worktree = &fixture.config.binding.worktree;
    assert!(!worktree.join("launched").exists());
    let brief = fixture.signed_brief();
    assert_eq!(session.start(&brief).unwrap().session_id, "session-1");
    session.enqueue("message", "private marker").unwrap();
    let delivery = session.drive_next().unwrap().unwrap();
    assert_eq!(delivery.accepted.turn_id, "turn-2");
    assert_eq!(delivery.completed.session_id, "session-1");
    let before = fs::read_to_string(worktree.join("prompts.jsonl")).unwrap();
    assert_eq!(before.lines().count(), 2);

    fixture.put("status", json!({"id":"ticket","status":"open"}));
    session.enqueue("blocked", "must not arrive").unwrap();
    assert!(session.drive_next().is_err());
    assert_eq!(session.status().unwrap().state, State::Held);
    assert_eq!(
        fs::read_to_string(worktree.join("prompts.jsonl")).unwrap(),
        before
    );
    drop(session);
    let reopened = ManagedSession::open(
        &dir.join("queue.sqlite"),
        &fixture.assignment,
        fixture.authority_config(),
    )
    .unwrap();
    assert_eq!(reopened.status().unwrap().state, State::Held);
    assert_eq!(reopened.delivery("message").unwrap().unwrap(), delivery);
}

#[test]
fn binding_requires_operator_to_be_live_grant_issuer() {
    let mut fixture = Fixture::new();
    fixture.assignment.operator = tixology_identity::public_key(&format!("{:064x}", 3)).unwrap();
    let path = fixture.config.binding.worktree.join("enrollment");
    let mut receipt: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    receipt["grant"]["issuer"] =
        json!(tixology_identity::public_key(&format!("{:064x}", 1)).unwrap());
    fixture.put("enrollment", receipt);
    let mut authority = fixture.new_authority();
    assert!(
        authority
            .authorize(&fixture.assignment, Gate::Startup)
            .is_err()
    );

    fixture
        .assignment
        .operator
        .clone_from(&fixture.assignment.signer);
    assert!(TixAuthority::new(fixture.authority_config(), &fixture.assignment).is_err());
}

#[test]
fn native_executable_and_plugin_sources_are_outside_agent_writable_paths() {
    use tixology_agent_session::ManagedSession;
    let mut fixture = Fixture::new();
    let root = fixture._dir.path().canonicalize().unwrap();
    let db = root.join("queue.sqlite");
    let outside = fixture.assignment.launch.executable.clone();
    fixture.assignment.launch.executable = fixture.assignment.launch.worktree.join("native");
    fs::copy(outside, &fixture.assignment.launch.executable).unwrap();
    assert!(ManagedSession::create(&db, &fixture.assignment, fixture.authority_config()).is_err());
    assert!(!db.exists());

    fixture.assignment.launch.executable = root.join("native");
    let source = fixture.assignment.launch.home.join("plugin");
    fs::DirBuilder::new().mode(0o700).create(&source).unwrap();
    let name = "fixture@local".to_owned();
    fixture
        .config
        .binding
        .plugin_sources
        .insert(name.clone(), Some(source));
    fixture.assignment.launch.plugins.insert(name);
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    assert!(ManagedSession::create(&db, &fixture.assignment, fixture.authority_config()).is_err());
    assert!(!db.exists());
}

fn with_padded_brief(mut fixture: Fixture, payload_len: usize) -> Fixture {
    let path = fixture.config.binding.worktree.join("brief");
    let envelope: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    let mut payload = envelope["payload"].clone();
    payload["task"]["document"] = json!("");
    let extra = payload_len - serde_json::to_vec(&payload).unwrap().len();
    // Backslashes cost two bytes in the canonical payload and four bytes
    // after the native input string wraps the signed JSON envelope.
    payload["task"]["document"] = json!("\\".repeat(extra / 2) + &"x".repeat(extra % 2));
    let canonical = serde_json::to_vec(&payload).unwrap();
    assert_eq!(canonical.len(), payload_len);
    fixture.config.binding.brief_sha256 = format!("{:x}", Sha256::digest(&canonical));
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    fixture.put(
        "brief",
        json!({"payload":payload,"sha256":fixture.config.binding.brief_sha256}),
    );
    fixture
}

#[test]
fn bootstrap_authority_accepts_the_full_tix_payload_limit() {
    let fixture = with_padded_brief(Fixture::new(), 512 * 1024);
    let mut authority = fixture.new_authority();
    assert!(
        authority
            .authorize(&fixture.assignment, Gate::Bootstrap)
            .is_ok()
    );

    let fixture = with_padded_brief(Fixture::new(), 512 * 1024 + 1);
    let mut authority = fixture.new_authority();
    assert!(
        authority
            .authorize(&fixture.assignment, Gate::Bootstrap)
            .is_err()
    );
}

#[test]
fn bridges_codex_sol_and_claude_with_pinned_external_plugins() {
    use tixology_agent_session::ManagedSession;
    for (engine, model, id) in [
        (Engine::Codex, "gpt-6.2", "fixture@local"),
        (Engine::Sol, "gpt-6.2-sol", "fixture@local"),
        (Engine::Claude, "claude-sonnet-4-6", "fixture@inline"),
    ] {
        let mut fixture = Fixture::new();
        let root = fixture._dir.path().canonicalize().unwrap();
        let path = root.join("plugin");
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        if matches!(engine, Engine::Codex | Engine::Sol) {
            let manifest = path.join(".agents/plugins");
            fs::DirBuilder::new()
                .mode(0o700)
                .recursive(true)
                .create(&manifest)
                .unwrap();
            fs::DirBuilder::new()
                .mode(0o700)
                .create(path.join("content"))
                .unwrap();
            write(&manifest.join("marketplace.json"), br#"{"name":"local","plugins":[{"name":"fixture","source":{"source":"local","path":"./content"}}]}"#, 0o600);
        }
        fixture
            .config
            .binding
            .plugin_sources
            .insert(id.into(), Some(path));
        fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
        fixture.assignment.launch.engine = engine;
        fixture.assignment.launch.model = model.into();
        fixture.assignment.launch.plugins.insert(id.into());
        let mut session = ManagedSession::create(
            &root.join("queue.sqlite"),
            &fixture.assignment,
            fixture.authority_config(),
        )
        .unwrap();
        let startup = session.start(&fixture.signed_brief()).unwrap();
        assert_eq!(startup.engine, engine);
        assert_eq!(startup.model, model);
        assert!(startup.plugins.contains(id));
        session.enqueue("turn", "operator input").unwrap();
        let delivery = session.drive_next().unwrap().unwrap();
        assert_eq!(delivery.accepted.session_id, startup.session_id);
        assert_eq!(delivery.completed.turn_id, delivery.accepted.turn_id);
    }
}

#[test]
fn full_size_signed_bootstrap_survives_native_json_escaping() {
    use tixology_agent_session::ManagedSession;
    let fixture = with_padded_brief(Fixture::new(), 512 * 1024);
    let root = fixture._dir.path().canonicalize().unwrap();
    let mut session = ManagedSession::create(
        &root.join("queue.sqlite"),
        &fixture.assignment,
        fixture.authority_config(),
    )
    .unwrap();
    let brief = fixture.signed_brief_with_role("r".repeat(1024));
    let expected = format!("{}\n\n{}", brief.brief.role_prompt, brief.brief.tix_brief);
    assert!(serde_json::to_vec(&expected).unwrap().len() > 1024 * 1024);
    let startup = session.start(&brief).unwrap();
    let captured =
        fs::read_to_string(fixture.assignment.launch.worktree.join("prompts.jsonl")).unwrap();
    let mut lines = captured.lines();
    assert_eq!(
        serde_json::from_str::<String>(lines.next().unwrap()).unwrap(),
        expected
    );
    assert!(lines.next().is_none());
    assert_eq!(
        session.status().unwrap().bootstrap.unwrap().session_id,
        startup.session_id
    );
}

#[path = "session/recovery.rs"]
mod recovery;

#[path = "session/capture.rs"]
mod capture;

#[test]
fn opencode_requires_signed_loopback_and_unprotected_live_claim_at_each_gate() {
    let mut fixture = Fixture::new();
    fixture.assignment.launch.engine = Engine::OpenCode;
    assert!(TixAuthority::new(fixture.authority_config(), &fixture.assignment).is_err());
    fixture.config.binding.opencode_loopback = Some("192.0.2.1:4000".parse().unwrap());
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    assert!(TixAuthority::new(fixture.authority_config(), &fixture.assignment).is_err());
    fixture.config.binding.opencode_loopback = Some("127.0.0.1:4000".parse().unwrap());
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    fixture
        .assignment
        .launch
        .plugins
        .insert("fixture@local".into());
    fixture
        .config
        .binding
        .plugin_sources
        .insert("fixture@local".into(), None);
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    assert!(TixAuthority::new(fixture.authority_config(), &fixture.assignment).is_err());
    fixture.assignment.launch.plugins.clear();
    fixture.config.binding.plugin_sources.clear();
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    let mut authority = fixture.new_authority();
    for gate in [Gate::Startup, Gate::Bootstrap, Gate::Turn] {
        fixture.put("readiness", json!({"status":"required"}));
        assert!(authority.authorize(&fixture.assignment, gate).is_err());
        fixture.put("readiness", json!({"status":"not_required"}));
        assert_eq!(
            authority.authorize(&fixture.assignment, gate).unwrap(),
            fixture.assignment.signer
        );
    }
    fixture.put("status", json!({"id":"ticket","status":"open"}));
    assert!(
        authority
            .authorize(&fixture.assignment, Gate::Turn)
            .is_err()
    );
}

#[test]
fn opencode_starts_fresh_sessions_and_holds_input_when_claim_expires() {
    use tixology_agent_session::ManagedSession;
    let mut ids = std::collections::BTreeSet::new();
    for generation in ["a", "c"] {
        let mut fixture = Fixture::new();
        fixture.config.binding.lease_generation = generation.repeat(64);
        for file in ["enrollment", "status", "brief"] {
            let path = fixture.config.binding.worktree.join(file);
            let mut value: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
            if file == "brief" {
                value["payload"]["generation"] = json!(fixture.config.binding.lease_generation);
                fixture.config.binding.brief_sha256 = format!(
                    "{:x}",
                    Sha256::digest(serde_json::to_vec(&value["payload"]).unwrap())
                );
                value["sha256"] = json!(fixture.config.binding.brief_sha256);
            } else {
                value["generation"] = json!(fixture.config.binding.lease_generation);
            }
            fixture.put(file, value);
        }
        let binding_path = &fixture.config.turn_binding_file;
        let mut pin: Value = serde_json::from_slice(&fs::read(binding_path).unwrap()).unwrap();
        pin["generation"] = json!(fixture.config.binding.lease_generation);
        write(binding_path, &serde_json::to_vec(&pin).unwrap(), 0o600);
        write(
            &fixture.config.binding.worktree.join("generation"),
            fixture.config.binding.lease_generation.as_bytes(),
            0o600,
        );
        fixture.config.binding.opencode_loopback = Some("127.0.0.1:4000".parse().unwrap());
        fixture.assignment.launch.engine = Engine::OpenCode;
        fixture.assignment.launch.model = "synthetic".into();
        fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
        fixture.put("readiness", json!({"status":"not_required"}));
        let mut managed = ManagedSession::create(
            &fixture._dir.path().canonicalize().unwrap().join("queue"),
            &fixture.assignment,
            fixture.authority_config(),
        )
        .unwrap();
        let startup = managed.start(&fixture.signed_brief()).unwrap();
        assert_eq!(startup.engine, Engine::OpenCode);
        assert_eq!(startup.home, fixture.assignment.launch.home);
        assert!(ids.insert(startup.session_id.clone()));
        managed.enqueue("first", "fixture input").unwrap();
        let delivery = managed.drive_next().unwrap().unwrap();
        assert_eq!(delivery.completed.turn_id, delivery.accepted.turn_id);
        assert_eq!(delivery.completed.session_id, startup.session_id);
        fixture.put("status", json!({"id":"ticket","status":"open"}));
        managed.enqueue("later", "must stay queued").unwrap();
        assert!(managed.drive_next().is_err());
        assert_eq!(
            fs::read_to_string(fixture.config.binding.worktree.join("prompts.jsonl"))
                .unwrap()
                .lines()
                .count(),
            2
        );
    }
}

#[test]
fn warm_authority_fails_closed_on_protected_stale_and_modified_brief() {
    let mut fixture = Fixture::new();
    fixture.config.binding.claude_loopback = Some("127.0.0.1:1234".parse().unwrap());
    fixture.assignment.authority_digest = fixture.config.binding.digest().unwrap();
    let brief = fixture.signed_brief();
    let mut authority = fixture.new_authority();
    fixture.put("readiness", json!({"status":"not_required"}));
    for gate in [Gate::Startup, Gate::Bootstrap, Gate::Turn] {
        assert!(authority.authorize_warm(&brief, gate).is_ok());
    }
    let mut tampered = brief.clone();
    tampered.brief.role_prompt.push_str(" changed");
    assert!(authority.authorize_warm(&tampered, Gate::Startup).is_err());
    fixture.put("readiness", json!({"status":"required"}));
    assert!(authority.authorize_warm(&brief, Gate::Startup).is_err());
    fixture.put("readiness", json!({"status":"not_required"}));
    fixture.put("status", json!({"id":"ticket","status":"open"}));
    assert!(authority.authorize_warm(&brief, Gate::Turn).is_err());
}
