use std::time::Instant;

use tixology_identity::managed_authority::{
    Grant, Permission, Scope, SignedGrant, SignedRequest, sign_grant, sign_request,
};
use tixology_workflow::{
    managed_authority::{
        Admission, Authority, AuthorityError, AuthorityPolicy, MAX_CHAIN_DEPTH, MAX_REVOCATIONS,
        Principal, Role, request_claim,
    },
    managed_events::{Cursor, Envelope, EnvelopeKind, RecordOutcome, ReplayWindow, Stream, digest},
};

const NOW: u64 = 100;
const PAYLOAD: &[u8] = b"fixture command";

fn key(i: u8) -> String {
    format!("{i:064x}")
}

fn actor(i: u8) -> String {
    tixology_identity::public_key(&key(i)).unwrap()
}

fn stream() -> Stream {
    Stream {
        scope: "fleet".into(),
        subject: "urn:tixology:managed:resource/fleet/service/cache".into(),
        generation: 7,
    }
}

fn principal(i: u8, role: Role) -> Principal {
    Principal {
        key: actor(i),
        role,
        permissions: Permission::ALL.iter().copied().collect(),
    }
}

fn policy() -> AuthorityPolicy {
    let members = vec![
        principal(1, Role::Supervisor),
        principal(2, Role::Worker),
        principal(3, Role::Reviewer),
        principal(4, Role::Worker),
    ];
    AuthorityPolicy::new(stream(), actor(1), members).unwrap()
}

fn authority(capacity: usize) -> Authority {
    Authority::new(policy(), capacity).unwrap()
}

fn grant(from: u8, to: u8, permissions: &[Permission], parent: Option<&SignedGrant>) -> Grant {
    let stream = stream();
    Grant {
        issuer: actor(from),
        recipient: actor(to),
        scope: Scope {
            project: stream.scope,
            resource: stream.subject,
            generation: stream.generation,
        },
        permissions: permissions.iter().copied().collect(),
        issued_at: 90,
        expires_at: 200,
        parent: parent.map(|record| record.grant.digest().unwrap()),
    }
}

fn signed(
    from: u8,
    to: u8,
    permissions: &[Permission],
    parent: Option<&SignedGrant>,
) -> SignedGrant {
    sign_grant(&key(from), grant(from, to, permissions, parent)).unwrap()
}

fn envelope(who: u8, sequence: u64, name: &str) -> Envelope {
    let stream = stream();
    Envelope {
        version: 1,
        kind: EnvelopeKind::Command,
        stream: stream.clone(),
        actor: actor(who),
        correlation: "correlation".into(),
        operation_key: name.into(),
        sequence,
        payload_digest: digest(PAYLOAD),
        expires_at: 170,
        cursor: Cursor { stream, sequence },
    }
}

fn request(
    who: u8,
    envelope: &Envelope,
    permission: Permission,
    grant: &SignedGrant,
) -> SignedRequest {
    let claim = request_claim(envelope, permission, grant.grant.digest().unwrap()).unwrap();
    sign_request(&key(who), claim).unwrap()
}

fn admit(
    authority: &mut Authority,
    envelope: &Envelope,
    payload: &[u8],
    request: &SignedRequest,
    chain: &[SignedGrant],
    now: u64,
) -> Result<RecordOutcome, AuthorityError> {
    authority.admit(
        Admission {
            permission: request.request.permission,
            envelope,
            payload,
            request,
            chain,
        },
        now,
    )
}

#[test]
fn signed_attenuation_replay_and_revocation_share_one_admission_state() {
    use Permission::*;
    let root = signed(1, 2, &[Execute, Delegate], None);
    let leaf = signed(2, 4, &[Execute], Some(&root));
    let cmd = envelope(4, 1, "once");
    let req = request(4, &cmd, Execute, &leaf);
    let mut engine = authority(3);

    let mut tampered = cmd.clone();
    tampered.operation_key = "another-effect".into();
    assert_eq!(
        admit(
            &mut engine,
            &tampered,
            PAYLOAD,
            &req,
            &[root.clone(), leaf.clone()],
            NOW
        ),
        Err(AuthorityError::Request)
    );
    assert_eq!(
        admit(
            &mut engine,
            &cmd,
            PAYLOAD,
            &req,
            &[root.clone(), leaf.clone()],
            NOW
        ),
        Ok(RecordOutcome::Recorded)
    );
    assert_eq!(
        admit(
            &mut engine,
            &cmd,
            PAYLOAD,
            &req,
            &[root.clone(), leaf.clone()],
            NOW
        ),
        Ok(RecordOutcome::Duplicate)
    );

    let root_digest = root.grant.digest().unwrap();
    engine.revoke(root_digest).unwrap();
    assert_eq!(
        admit(&mut engine, &cmd, PAYLOAD, &req, &[root, leaf], NOW),
        Err(AuthorityError::Revoked)
    );
    let renewed = signed(1, 4, &[Execute], None);
    let duplicate = request(4, &cmd, Execute, &renewed);
    assert_eq!(
        admit(
            &mut engine,
            &cmd,
            PAYLOAD,
            &duplicate,
            std::slice::from_ref(&renewed),
            NOW
        ),
        Ok(RecordOutcome::Duplicate)
    );
    let mut moved = cmd;
    moved.sequence += 1;
    moved.cursor.sequence += 1;
    let req = request(4, &moved, Execute, &renewed);
    assert!(admit(&mut engine, &moved, PAYLOAD, &req, &[renewed], NOW).is_err());
}

#[test]
fn denies_untrusted_expired_forged_widened_and_reviewer_grants() {
    use Permission::*;
    let mut engine = authority(2);
    let untrusted = signed(5, 2, &[Execute], None);
    let cmd = envelope(2, 1, "execute");
    let request_untrusted = request(2, &cmd, Execute, &untrusted);
    assert_eq!(
        admit(
            &mut engine,
            &cmd,
            PAYLOAD,
            &request_untrusted,
            &[untrusted],
            NOW
        ),
        Err(AuthorityError::Issuer)
    );

    let root = signed(1, 2, &[Delegate], None);
    let leaf = signed(2, 4, &[Execute], Some(&root));
    let other = envelope(4, 1, "execute");
    let req = request(4, &other, Execute, &leaf);
    assert_eq!(
        admit(
            &mut engine,
            &other,
            PAYLOAD,
            &req,
            &[root.clone(), leaf],
            NOW
        ),
        Err(AuthorityError::Attenuation)
    );

    let mut forged = signed(1, 2, &[Execute], None);
    let first = if forged.signature.starts_with('a') {
        "b"
    } else {
        "a"
    };
    forged.signature.replace_range(..1, first);
    let req = request(2, &cmd, Execute, &forged);
    assert_eq!(
        admit(&mut engine, &cmd, PAYLOAD, &req, &[forged], NOW),
        Err(AuthorityError::Signature)
    );

    let control = signed(1, 3, &[Execute], None);
    let reviewer = envelope(3, 1, "review");
    let req = request(3, &reviewer, Execute, &control);
    assert_eq!(
        admit(&mut engine, &reviewer, PAYLOAD, &req, &[control], NOW),
        Err(AuthorityError::Policy)
    );
    let read = signed(1, 3, &[Observe], None);
    let req = request(3, &reviewer, Observe, &read);
    assert_eq!(
        admit(
            &mut engine,
            &reviewer,
            PAYLOAD,
            &req,
            std::slice::from_ref(&read),
            200
        ),
        Err(AuthorityError::Time)
    );
    assert_eq!(
        admit(&mut engine, &reviewer, PAYLOAD, &req, &[read], NOW),
        Ok(RecordOutcome::Recorded)
    );
}

#[test]
fn denies_wrong_generation_project_target_and_recipient_cycles() {
    use Permission::*;
    let mut engine = authority(2);
    let root = signed(1, 2, &[Delegate, Execute], None);
    let handoff = signed(2, 4, &[Delegate, Execute], Some(&root));
    let revisit = signed(4, 2, &[Execute], Some(&handoff));
    let cmd = envelope(2, 1, "run");
    let req = request(2, &cmd, Execute, &revisit);
    assert_eq!(
        admit(
            &mut engine,
            &cmd,
            PAYLOAD,
            &req,
            &[root, handoff, revisit],
            NOW
        ),
        Err(AuthorityError::Cycle)
    );
    assert!(sign_grant(&key(1), grant(1, 1, &[Execute], None)).is_err());

    for wrong in [
        Scope {
            project: "another".into(),
            resource: "urn:tixology:managed:resource/another/service/cache".into(),
            generation: 7,
        },
        Scope {
            project: "fleet".into(),
            resource: "urn:tixology:managed:resource/fleet/service/different".into(),
            generation: 7,
        },
        Scope {
            project: "fleet".into(),
            resource: stream().subject,
            generation: 6,
        },
    ] {
        let mut claim = grant(1, 2, &[Execute], None);
        claim.scope = wrong;
        let signed = sign_grant(&key(1), claim).unwrap();
        let req = request(2, &cmd, Execute, &signed);
        assert_eq!(
            admit(&mut engine, &cmd, PAYLOAD, &req, &[signed], NOW),
            Err(AuthorityError::Scope)
        );
    }
}

#[test]
fn command_requires_host_permission_and_cannot_outlive_grant() {
    use Permission::*;
    let mut engine = authority(2);
    let root = signed(1, 2, &[Observe, Execute], None);
    let command = envelope(2, 1, "operation");
    let observe = request(2, &command, Observe, &root);
    assert_eq!(
        engine.admit(
            Admission {
                permission: Execute,
                envelope: &command,
                payload: PAYLOAD,
                request: &observe,
                chain: std::slice::from_ref(&root),
            },
            NOW
        ),
        Err(AuthorityError::Request)
    );

    let mut overlong = command.clone();
    overlong.expires_at = root.grant.expires_at + 1;
    let execute = request(2, &overlong, Execute, &root);
    assert_eq!(
        admit(
            &mut engine,
            &overlong,
            PAYLOAD,
            &execute,
            std::slice::from_ref(&root),
            NOW
        ),
        Err(AuthorityError::Time)
    );
    let execute = request(2, &command, Execute, &root);
    assert_eq!(
        admit(&mut engine, &command, PAYLOAD, &execute, &[root], NOW),
        Ok(RecordOutcome::Recorded)
    );
}

#[test]
fn restores_trusted_replay_and_current_revocations_without_reauthorizing_history() {
    use Permission::*;
    let mut engine = authority(2);
    let root = signed(1, 2, &[Execute], None);
    let command = envelope(2, 1, "retained");
    let request_signed = request(2, &command, Execute, &root);
    assert_eq!(
        admit(
            &mut engine,
            &command,
            PAYLOAD,
            &request_signed,
            std::slice::from_ref(&root),
            NOW
        ),
        Ok(RecordOutcome::Recorded)
    );
    engine.revoke(root.grant.digest().unwrap()).unwrap();
    engine.disable_principal(&actor(4)).unwrap();
    let snapshot = serde_json::to_vec(engine.revocations()).unwrap();

    let mut accepted = ReplayWindow::new(stream(), 2).unwrap();
    let start = Cursor {
        stream: stream(),
        sequence: 0,
    };
    for saved in engine.replay().replay(&start, 1).unwrap() {
        accepted.record(saved, PAYLOAD, NOW).unwrap();
    }
    let mut restarted = Authority::from_replay(
        policy(),
        accepted,
        serde_json::from_slice(&snapshot).unwrap(),
    )
    .unwrap();
    assert_eq!(
        admit(
            &mut restarted,
            &command,
            PAYLOAD,
            &request_signed,
            &[root],
            NOW
        ),
        Err(AuthorityError::Revoked)
    );
    assert_eq!(
        restarted.replay().replay(&start, 1).unwrap(),
        std::slice::from_ref(&command)
    );
    let grant = signed(1, 4, &[Execute], None);
    let command = envelope(4, 2, "other");
    let req = request(4, &command, Execute, &grant);
    assert_eq!(
        admit(&mut restarted, &command, PAYLOAD, &req, &[grant], NOW),
        Err(AuthorityError::Revoked)
    );
}

#[test]
fn depth_and_revocation_limits_fail_closed() {
    let mut engine = authority(1);
    let grant = signed(1, 2, &[Permission::Execute], None);
    let command = envelope(2, 1, "request");
    let req = request(2, &command, Permission::Execute, &grant);
    let too_deep = vec![grant.clone(); MAX_CHAIN_DEPTH + 1];
    assert_eq!(
        admit(&mut engine, &command, PAYLOAD, &req, &too_deep, NOW),
        Err(AuthorityError::Limit)
    );

    for n in 0..MAX_REVOCATIONS {
        engine.revoke(digest(&n.to_be_bytes())).unwrap();
    }
    assert_eq!(
        engine.revoke(digest(b"overflow")),
        Err(AuthorityError::Limit)
    );
    assert_eq!(
        admit(&mut engine, &command, PAYLOAD, &req, &[grant], NOW),
        Err(AuthorityError::Revoked)
    );
}

#[test]
#[ignore = "profile release mode explicitly"]
fn profile_authority_depth() {
    use Permission::*;
    for depth in [1, MAX_CHAIN_DEPTH] {
        let mut members = vec![principal(1, Role::Supervisor)];
        let mut chain = Vec::new();
        for hop in 1..=depth as u8 {
            members.push(principal(hop + 1, Role::Worker));
            chain.push(signed(hop, hop + 1, &[Delegate, Execute], chain.last()));
        }
        let policy = AuthorityPolicy::new(stream(), actor(1), members).unwrap();
        let mut engine = Authority::new(policy, 128).unwrap();
        let messages: Vec<_> = (1..=128)
            .map(|seq| {
                let cmd = envelope(depth as u8 + 1, seq, &format!("command-{seq}"));
                let req = request(depth as u8 + 1, &cmd, Execute, chain.last().unwrap());
                (cmd, req)
            })
            .collect();
        let start = Instant::now();
        for (cmd, req) in &messages {
            assert_eq!(
                admit(&mut engine, cmd, PAYLOAD, req, &chain, NOW),
                Ok(RecordOutcome::Recorded)
            );
        }
        eprintln!(
            "{} admissions, depth {depth}, {:?}",
            messages.len(),
            start.elapsed()
        );
    }
}
