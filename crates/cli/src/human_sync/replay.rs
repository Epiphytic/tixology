use sha2::{Digest, Sha256};

use crate::human_workspace::Binding;

use super::{Error, fingerprint};

pub struct Edit {
    pin: [u8; 32],
    operation_id: [u8; 32],
    node_id: String,
    path: String,
    expected_version: u64,
    title: String,
}

impl Edit {
    pub fn new(
        binding: &Binding,
        node_id: &str,
        path: &str,
        expected_version: u64,
        title: &str,
    ) -> Result<Self, Error> {
        binding.qualify(node_id, path).map_err(|_| Error::Scope)?;
        if expected_version == 0
            || title.trim().is_empty()
            || title.len() > 512
            || title.chars().any(char::is_control)
        {
            return Err(Error::Invalid);
        }
        let pin = fingerprint(binding);
        let operation_id = Sha256::digest(
            serde_json::json!([
                "tix-human-sync-edit-v1",
                pin,
                node_id,
                path,
                expected_version,
                title
            ])
            .to_string()
            .as_bytes(),
        )
        .into();
        Ok(Self {
            pin,
            operation_id,
            node_id: node_id.into(),
            path: path.into(),
            expected_version,
            title: title.into(),
        })
    }
    pub fn operation_id(&self) -> [u8; 32] {
        self.operation_id
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
    pub fn path(&self) -> &str {
        &self.path
    }
    pub fn expected_version(&self) -> u64 {
        self.expected_version
    }
    pub fn title(&self) -> &str {
        &self.title
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lookup {
    Committed,
    /// Authoritative proof that the exact operation is safe to submit.
    Absent,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Replay {
    Committed,
    Blocked,
    Unknown,
}

/// A trusted origin adapter must pin authorization and operation lookup to the
/// exact binding, path and edit. Submit must fence operation IDs atomically
/// with the effect and must independently enforce current access/version.
pub trait ReplayTransport {
    fn lookup(&mut self, binding: &Binding, edit: &Edit) -> Lookup;
    fn authorize_write(&mut self, binding: &Binding, edit: &Edit) -> bool;
    fn submit(&mut self, binding: &Binding, edit: &Edit) -> Replay;
}

pub fn replay(
    binding: &Binding,
    edit: &Edit,
    origin: &mut impl ReplayTransport,
) -> Result<Replay, Error> {
    if fingerprint(binding) != edit.pin {
        return Err(Error::Scope);
    }
    if !origin.authorize_write(binding, edit) {
        return Ok(Replay::Blocked);
    }
    match origin.lookup(binding, edit) {
        Lookup::Committed => return Ok(Replay::Committed),
        Lookup::Unknown => return Ok(Replay::Unknown),
        Lookup::Absent => {}
    }
    if !origin.authorize_write(binding, edit) {
        return Ok(Replay::Blocked);
    }
    Ok(match origin.submit(binding, edit) {
        Replay::Unknown
            if origin.authorize_write(binding, edit)
                && origin.lookup(binding, edit) == Lookup::Committed =>
        {
            Replay::Committed
        }
        result => result,
    })
}
