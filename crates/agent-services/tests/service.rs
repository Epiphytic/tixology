mod support;

use support::*;

use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use tixology_agent_journal::{Journal, ops::OpsError};
use tixology_agent_services::*;
use tixology_identity::managed_authority::{Grant, Scope, sign_grant, sign_request};
use tixology_workflow::{
    managed_authority::{Admission, Permission, Role, request_claim},
    managed_events::{CommandResult, Cursor, Envelope, EnvelopeKind, digest},
};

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
    if child_dir.is_some() {
        let mut journal = Journal::open(&db, "fixture", 1, 1).unwrap();
        let fence = Executor::new(&mut journal, &registry)
            .claim(&intent, policy(Role::Worker), admission(), 120)
            .unwrap();
        fixture_service(
            &marker,
            CallbackClaim {
                command,
                receipt,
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
    let first = executor
        .claim(&intent, policy(Role::Worker), admission(), 120)
        .unwrap();
    let obsolete = CallbackClaim {
        command: command.clone(),
        receipt: receipt.clone(),
        attempt: first.attempt(),
        result,
    };
    // The fixture dispatch was never invoked for attempt 1, and teardown
    // prevents that attempt from taking effect after this proof.
    executor
        .reconcile_absent(
            &intent,
            &first,
            b"fixture attempt 1 never dispatched",
            |fence, proof| fence.attempt() == 1 && proof == b"fixture attempt 1 never dispatched",
        )
        .unwrap();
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

    let mut journal = Journal::open(&db, "fixture", 1, 4).unwrap();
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
    assert_eq!(held.attempt(), 2);
    let reply = Receipt {
        envelope: &receipt,
        result,
        now: 200,
    };
    let altered_command = CallbackClaim {
        command: Envelope {
            operation_key: "unrelated".into(),
            ..claim.command.clone()
        },
        ..claim.clone()
    };
    let altered_result = CallbackClaim {
        result: CommandResult::Failed,
        ..claim.clone()
    };
    for claim in [obsolete, altered_command, altered_result] {
        let authorization = sign_request(&key(3), claim.request(&actor(3)).unwrap()).unwrap();
        let invalid = Callback {
            claim,
            authorization,
        };
        assert!(matches!(
            executor.confirm_callback(&intent, &held, reply, &invalid),
            Err(Error::Callback)
        ));
    }
    assert!(matches!(
        executor.confirm_local(&intent, &held, reply, b"local proof", |_, _, _, _| true),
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
    let seq = receipt.sequence + 1;
    for changed in [
        Envelope {
            expires_at: receipt.expires_at + 1,
            ..receipt.clone()
        },
        Envelope {
            sequence: seq,
            ..receipt.clone()
        },
        Envelope {
            cursor: Cursor {
                sequence: seq,
                ..receipt.cursor.clone()
            },
            ..receipt.clone()
        },
        Envelope {
            sequence: seq,
            cursor: Cursor {
                sequence: seq,
                ..receipt.cursor.clone()
            },
            ..receipt.clone()
        },
    ] {
        assert!(matches!(
            executor.confirm_callback(
                &intent,
                &held,
                Receipt {
                    envelope: &changed,
                    ..reply
                },
                &recovered
            ),
            Err(Error::Callback)
        ));
    }
    let rotated = Registry::new(vec![Registration {
        id: "metrics".into(),
        kind: ActionKind::LocalProcess,
        definition_digest: [7; 32],
        callback_key: Some(actor(4)),
    }])
    .unwrap();
    assert!(matches!(
        Executor::new(&mut journal, &rotated).confirm_callback(&intent, &held, reply, &recovered),
        Err(Error::Binding)
    ));
    let mut executor = Executor::new(&mut journal, &registry);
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
