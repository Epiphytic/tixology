#![allow(dead_code)]

use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use tixology_agent_journal::Journal;
use tixology_identity::{
    managed_authority::{
        Grant, Permission, Scope, SignedGrant, SignedRequest, sign_grant, sign_request,
    },
    public_key,
};
use tixology_workflow::{
    managed_authority::{Admission, AuthorityPolicy, Principal, Role, request_claim},
    managed_events::{CommandResult, Cursor, Envelope, EnvelopeKind, Stream, digest},
};

pub const INSTANCE: &str = "private-worker-fixture";
pub const PAYLOAD: &[u8] = b"synthetic work";
pub const NOW: u64 = 100;
pub const END: u64 = 200;
pub const PROOF: &[u8] = b"fixture-authoritative-evidence";
pub const GENERATION: u64 = 7;

pub fn stream() -> Stream {
    Stream {
        subject: "urn:tixology:managed:resource/fleet/service/cache".into(),
        scope: "fleet".into(),
        generation: GENERATION,
    }
}
fn key(n: u8) -> String {
    format!("{n:064x}")
}
fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}
pub fn policy() -> AuthorityPolicy {
    AuthorityPolicy::new(
        stream(),
        actor(1),
        vec![
            Principal {
                key: actor(1),
                role: Role::Supervisor,
                permissions: [Permission::Execute].into(),
            },
            Principal {
                key: actor(2),
                role: Role::Worker,
                permissions: [Permission::Execute].into(),
            },
        ],
    )
    .unwrap()
}

pub struct Fixture {
    pub command: Envelope,
    pub signed: SignedRequest,
    pub grants: [SignedGrant; 1],
    payload: Vec<u8>,
}

impl Fixture {
    pub fn new(sequence: u64, operation_key: &str) -> Self {
        Self::with_payload(sequence, operation_key, PAYLOAD.to_vec())
    }

    pub fn with_payload(sequence: u64, operation_key: &str, payload: Vec<u8>) -> Self {
        let stream = stream();
        let command = Envelope {
            version: 1,
            kind: EnvelopeKind::Command,
            cursor: Cursor {
                stream: stream.clone(),
                sequence,
            },
            stream: stream.clone(),
            actor: actor(2),
            correlation: "fixture-correlation".into(),
            operation_key: operation_key.into(),
            sequence,
            expires_at: END,
            payload_digest: digest(&payload),
        };
        let grants = [sign_grant(
            &key(1),
            Grant {
                issuer: actor(1),
                recipient: actor(2),
                scope: Scope {
                    project: stream.scope,
                    resource: stream.subject,
                    generation: stream.generation,
                },
                permissions: [Permission::Execute].into(),
                issued_at: 90,
                expires_at: END + 5,
                parent: None,
            },
        )
        .unwrap()];
        let claim = request_claim(
            &command,
            Permission::Execute,
            grants[0].grant.digest().unwrap(),
        )
        .unwrap();
        let signed = sign_request(&key(2), claim).unwrap();
        Self {
            command,
            signed,
            grants,
            payload,
        }
    }

    pub fn admission(&self) -> Admission<'_> {
        Admission {
            permission: Permission::Execute,
            envelope: &self.command,
            payload: &self.payload,
            request: &self.signed,
            chain: &self.grants,
        }
    }

    pub fn receipt(&self, sequence: u64, result: CommandResult) -> Envelope {
        Envelope {
            kind: EnvelopeKind::Receipt,
            sequence,
            cursor: Cursor {
                stream: self.command.stream.clone(),
                sequence,
            },
            actor: actor(1),
            expires_at: END + 100,
            payload_digest: digest(result.as_bytes()),
            ..self.command.clone()
        }
    }
}

pub fn create(path: &Path) -> Journal {
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    Journal::create(path, INSTANCE, GENERATION).unwrap()
}

pub fn open(path: &Path) -> Journal {
    Journal::open(path, INSTANCE, GENERATION, 0).unwrap()
}
