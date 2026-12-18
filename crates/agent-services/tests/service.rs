use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use tixology_agent_journal::{Journal, ops::OpsError};
use tixology_agent_services::*;
use tixology_identity::{
    managed_authority::{Grant, Scope, sign_grant, sign_request},
    public_key,
};
use tixology_workflow::{
    managed_authority::{Admission, AuthorityPolicy, Permission, Principal, Role, request_claim},
    managed_events::{CommandResult, Cursor, Envelope, EnvelopeKind, Stream, digest},
};

fn key(n: u8) -> String {
    format!("{n:064x}")
}

fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

fn stream() -> Stream {
    Stream {
        subject: "urn:tixology:managed:resource/fleet/service/local-metrics".into(),
        scope: "fleet".into(),
        generation: 1,
    }
}

fn policy(role: Role) -> AuthorityPolicy {
    AuthorityPolicy::new(
        stream(),
        actor(1),
        vec![
            Principal {
                key: actor(1),
                role: Role::Supervisor,
                permissions: [Permission::Execute, Permission::Observe].into(),
            },
            Principal {
                key: actor(2),
                role,
                permissions: [Permission::Execute, Permission::Observe].into(),
            },
        ],
    )
    .unwrap()
}

// A disposable non-LLM service. The marker represents a committed effect
// and the signed callback is saved before the process reports completion.
fn fixture_service(path: &Path, claim: CallbackClaim) -> Callback {
    let callback = Callback {
        authorization: sign_request(&key(3), claim.request(&actor(3)).unwrap()).unwrap(),
        claim,
    };
    let mut marker = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .unwrap();
    marker
        .write_all(&serde_json::to_vec(&callback).unwrap())
        .unwrap();
    marker.sync_all().unwrap();
    callback
}

#[test]
fn scheduled_local_service_reconciles_signed_result_after_crash_without_second_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    const CHILD_DIR: &str = "TIX_TEST_SERVICE_FIXTURE_ROOT";
    let child_dir = std::env::var_os(CHILD_DIR);
    let root = child_dir.as_deref().map(Path::new).unwrap_or(dir.path());
    let db = root.join("journal");
    let marker = root.join("completed");
    let registry = Registry::new(vec![Registration {
        id: "metrics".into(),
        kind: ActionKind::LocalProcess,
        definition_digest: [7; 32],
        callback_key: Some(actor(3)),
    }])
    .unwrap();
    let intent = Intent {
        action: Action::LocalProcess {
            id: "metrics".into(),
        },
        not_before: 120,
    };
    let payload = registry.payload(&intent).unwrap();
    let stream = stream();
    let command = Envelope {
        version: 1,
        kind: EnvelopeKind::Command,
        stream: stream.clone(),
        actor: actor(2),
        correlation: "scheduled".into(),
        operation_key: "metrics-1".into(),
        sequence: 1,
        payload_digest: digest(&payload),
        expires_at: 180,
        cursor: Cursor {
            stream: stream.clone(),
            sequence: 1,
        },
    };
    let grants = [sign_grant(
        &key(1),
        Grant {
            issuer: actor(1),
            recipient: actor(2),
            scope: Scope {
                project: stream.scope.clone(),
                resource: stream.subject.clone(),
                generation: 1,
            },
            permissions: [Permission::Execute, Permission::Observe].into(),
            issued_at: 90,
            expires_at: 190,
            parent: None,
        },
    )
    .unwrap()];
    let signed = |permission| {
        sign_request(
            &key(2),
            request_claim(&command, permission, grants[0].grant.digest().unwrap()).unwrap(),
        )
        .unwrap()
    };
    let valid = signed(Permission::Execute);
    let wrong = signed(Permission::Observe);
    let admission = || Admission {
        permission: Permission::Execute,
        envelope: &command,
        payload: &payload,
        request: &valid,
        chain: &grants,
    };
    let result = CommandResult::Succeeded;
    if child_dir.is_some() {
        let mut journal = Journal::open(&db, "fixture", 1, 1).unwrap();
        let fence = Executor::new(&mut journal, &registry)
            .claim(&intent, policy(Role::Worker), admission(), 120)
            .unwrap();
        fixture_service(
            &marker,
            CallbackClaim {
                command,
                attempt: fence.attempt(),
                result,
            },
        );
        std::process::exit(42);
    }
    let mut journal = Journal::create(&db, "fixture", 1).unwrap();
    let mut executor = Executor::new(&mut journal, &registry);
    let mut invalid = admission();
    invalid.permission = Permission::Observe;
    invalid.request = &wrong;
    assert!(matches!(
        executor.admit(&intent, policy(Role::Worker), invalid, 100),
        Err(Error::Binding)
    ));
    assert!(matches!(
        executor.admit(&intent, policy(Role::Reviewer), admission(), 100),
        Err(Error::Journal(OpsError::Authority(_)))
    ));
    executor
        .admit(&intent, policy(Role::Worker), admission(), 100)
        .unwrap();
    assert!(matches!(
        executor.claim(&intent, policy(Role::Worker), admission(), 119),
        Err(Error::TooEarly)
    ));
    assert!(!marker.exists());
    drop(journal);

    let started = std::time::Instant::now();
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "scheduled_local_service_reconciles_signed_result_after_crash_without_second_dispatch",
        ])
        .env(CHILD_DIR, root)
        .output()
        .unwrap();
    assert_eq!(child.status.code(), Some(42));
    let original = fs::read(&marker).unwrap();
    let callback: Callback = serde_json::from_slice(&original).unwrap();
    let claim = callback.claim.clone();

    let mut journal = Journal::open(&db, "fixture", 1, 2).unwrap();
    let mut executor = Executor::new(&mut journal, &registry);
    assert!(matches!(
        executor.claim(&intent, policy(Role::Worker), admission(), 121),
        Err(Error::Journal(OpsError::Held))
    ));
    journal
        .revoke_grant(policy(Role::Worker), grants[0].grant.digest().unwrap())
        .unwrap();
    let mut executor = Executor::new(&mut journal, &registry);
    assert!(matches!(
        executor.claim(&intent, policy(Role::Worker), admission(), 122),
        Err(Error::Journal(OpsError::Authority(_)))
    ));
    let held = executor.held(1, &intent).unwrap();
    assert_eq!(held.command(), &command);
    assert_eq!(held.attempt(), 1);
    let receipt = Envelope {
        kind: EnvelopeKind::Receipt,
        actor: actor(3),
        sequence: 2,
        cursor: Cursor {
            stream,
            sequence: 2,
        },
        expires_at: 250,
        payload_digest: digest(result.as_bytes()),
        ..command.clone()
    };
    let reply = Receipt {
        envelope: &receipt,
        result,
        now: 200,
    };
    let mut forged = callback.clone();
    forged.claim.attempt += 1;
    assert!(matches!(
        executor.confirm_callback(&intent, &held, reply, &forged),
        Err(Error::Callback)
    ));
    let wrong_key = Callback {
        authorization: sign_request(&key(4), claim.request(&actor(4)).unwrap()).unwrap(),
        claim,
    };
    assert!(matches!(
        executor.confirm_callback(&intent, &held, reply, &wrong_key),
        Err(Error::Callback)
    ));
    let recovered = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
    let message = executor
        .confirm_callback(&intent, &held, reply, &recovered)
        .unwrap();
    assert_eq!(
        executor
            .confirm_callback(&intent, &held, reply, &recovered)
            .unwrap(),
        message
    );
    assert_eq!(fs::read(&marker).unwrap(), original);
    eprintln!(
        "scheduled dispatch, process exit, durable recovery and callback in {:?}",
        started.elapsed()
    );
}
