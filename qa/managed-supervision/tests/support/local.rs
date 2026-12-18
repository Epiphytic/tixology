use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{ErrorKind, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

use serde::{Serialize, de::DeserializeOwned};
use tixology_identity::{
    managed_authority::{
        Grant, Request, Scope, SignedGrant, SignedRequest, sign_grant, sign_request,
    },
    public_key,
};
use tixology_workflow::{
    managed_authority::{Permission, request_claim},
    managed_events::{Cursor, Envelope, EnvelopeKind, Stream, digest},
};

pub const PROJECT: &str = "ms05-fixture";
pub const NOW: u64 = 1_000_000;
pub const DEADLINE: u64 = NOW + 5_000;
pub const OPERATOR: u8 = 1;
pub const SUPERVISOR: u8 = 4;
pub const BUILDER: u8 = 5;
pub const REVIEWER: u8 = 6;
pub const REVOKED: u8 = 7;
pub const INITIATOR: u8 = 8;
pub const APPROVER: u8 = 9;
pub const AUTHORITY: u8 = 10;
pub const INFRASTRUCTURE: u8 = 11;

pub fn key(n: u8) -> String {
    format!("{n:064x}")
}

pub fn actor(n: u8) -> String {
    public_key(&key(n)).unwrap()
}

pub fn sign(n: u8, request: Request) -> SignedRequest {
    sign_request(&key(n), request).unwrap()
}

pub fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

pub fn once(path: &Path, value: &impl Serialize) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    write(&mut file, value);
    sync_parent(path);
}

pub fn replace(path: &Path, value: &impl Serialize) {
    let mut file = tempfile::Builder::new()
        .permissions(Permissions::from_mode(0o600))
        .tempfile_in(path.parent().unwrap())
        .unwrap();
    write(file.as_file_mut(), value);
    file.persist(path).unwrap();
    sync_parent(path);
}

fn write(file: &mut File, value: &impl Serialize) {
    serde_json::to_writer(&mut *file, value).unwrap();
    file.flush().unwrap();
    file.sync_all().unwrap();
}

fn sync_parent(path: &Path) {
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

pub fn load<T: DeserializeOwned>(path: &Path) -> T {
    serde_json::from_reader(File::open(path).unwrap()).unwrap()
}

pub fn try_load<T: DeserializeOwned>(path: &Path) -> Option<T> {
    match File::open(path) {
        Ok(file) => Some(serde_json::from_reader(file).unwrap()),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => panic!("open {:?}: {error}", path),
    }
}

pub fn stream(kind: &str, id: &str) -> Stream {
    Stream {
        scope: PROJECT.into(),
        subject: format!("urn:tixology:managed:resource/{PROJECT}/{kind}/{id}"),
        generation: 1,
    }
}

pub fn grant(stream: &Stream, actor_id: u8, permission: Permission) -> SignedGrant {
    sign_grant(
        &key(AUTHORITY),
        Grant {
            issuer: actor(AUTHORITY),
            recipient: actor(actor_id),
            scope: Scope {
                project: stream.scope.clone(),
                resource: stream.subject.clone(),
                generation: stream.generation,
            },
            permissions: [permission].into(),
            issued_at: NOW,
            expires_at: DEADLINE,
            parent: None,
        },
    )
    .unwrap()
}

pub fn command(stream: &Stream, who: u8, operation: &str, bytes: &[u8]) -> Envelope {
    Envelope {
        version: 1,
        kind: EnvelopeKind::Command,
        stream: stream.clone(),
        actor: actor(who),
        correlation: operation.into(),
        operation_key: operation.into(),
        sequence: 1,
        payload_digest: digest(bytes),
        expires_at: DEADLINE,
        cursor: Cursor {
            stream: stream.clone(),
            sequence: 1,
        },
    }
}

pub fn proof(
    envelope: &Envelope,
    who: u8,
    permission: Permission,
    grant: &SignedGrant,
) -> SignedRequest {
    sign(
        who,
        request_claim(envelope, permission, grant.grant.digest().unwrap()).unwrap(),
    )
}
