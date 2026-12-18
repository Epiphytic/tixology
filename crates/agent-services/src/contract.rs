use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::managed_authority::valid_principal;
use tixology_workflow::managed_authority::Permission;

use crate::{Error, Result};

const MAX_REGISTRATIONS: usize = 128;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    TixAction,
    LocalProcess,
    Session,
    Provider,
    ApprovedHttp,
    HumanApproval,
    Timer,
    Notification,
    ChildWorkflow,
}

impl ActionKind {
    pub fn permission(self) -> Permission {
        match self {
            Self::TixAction => Permission::Configure,
            Self::LocalProcess | Self::ApprovedHttp | Self::Timer | Self::ChildWorkflow => {
                Permission::Execute
            }
            Self::Session => Permission::Lifecycle,
            Self::Provider => Permission::Provision,
            Self::HumanApproval | Self::Notification => Permission::Message,
        }
    }
}

/// IDs resolve exclusively in the trusted operator registry. Approvals
/// request a decision, and do not exercise the reviewer's decision authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    TixAction { id: String },
    LocalProcess { id: String },
    Session { id: String },
    Provider { id: String },
    ApprovedHttp { id: String },
    HumanApproval { id: String },
    Timer { id: String },
    Notification { id: String },
    ChildWorkflow { id: String },
}

impl Action {
    pub fn kind(&self) -> ActionKind {
        match self {
            Self::TixAction { .. } => ActionKind::TixAction,
            Self::LocalProcess { .. } => ActionKind::LocalProcess,
            Self::Session { .. } => ActionKind::Session,
            Self::Provider { .. } => ActionKind::Provider,
            Self::ApprovedHttp { .. } => ActionKind::ApprovedHttp,
            Self::HumanApproval { .. } => ActionKind::HumanApproval,
            Self::Timer { .. } => ActionKind::Timer,
            Self::Notification { .. } => ActionKind::Notification,
            Self::ChildWorkflow { .. } => ActionKind::ChildWorkflow,
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::TixAction { id }
            | Self::LocalProcess { id }
            | Self::Session { id }
            | Self::Provider { id }
            | Self::ApprovedHttp { id }
            | Self::HumanApproval { id }
            | Self::Timer { id }
            | Self::Notification { id }
            | Self::ChildWorkflow { id } => id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub action: Action,
    /// Earliest dispatch in Unix milliseconds. Zero allows immediate dispatch.
    pub not_before: u64,
}

/// A definition digest pins the adapter's trusted configuration even though
/// routing input contains no executable paths, addresses, or secret values.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Registration {
    pub id: String,
    pub kind: ActionKind,
    pub definition_digest: [u8; 32],
    pub callback_key: Option<String>,
}

pub struct Registry {
    registrations: BTreeMap<String, Registration>,
    digest: [u8; 32],
}

impl Registry {
    pub fn new(registrations: Vec<Registration>) -> Result<Self> {
        if !(1..=MAX_REGISTRATIONS).contains(&registrations.len()) {
            return Err(Error::Invalid);
        }
        let mut map = BTreeMap::new();
        for entry in registrations {
            if !valid_id(&entry.id)
                || entry.definition_digest == [0; 32]
                || entry
                    .callback_key
                    .as_deref()
                    .is_some_and(|key| !valid_principal(key))
                || map.insert(entry.id.clone(), entry).is_some()
            {
                return Err(Error::Invalid);
            }
        }
        let encoded = serde_json::to_vec(&map).map_err(|_| Error::Invalid)?;
        let digest = Sha256::new()
            .chain_update(b"tixology-agent-services-registry-v1\0")
            .chain_update(encoded)
            .finalize()
            .into();
        Ok(Self {
            registrations: map,
            digest,
        })
    }

    pub fn lookup(&self, action: &Action) -> Result<&Registration> {
        self.registrations
            .get(action.id())
            .filter(|entry| entry.kind == action.kind())
            .ok_or(Error::Registration)
    }

    /// These exact bytes are the command envelope's payload. The registry
    /// pin detects changes to definitions or service callback keys on reopen.
    pub fn payload(&self, intent: &Intent) -> Result<Vec<u8>> {
        self.lookup(&intent.action)?;
        serde_json::to_vec(&("tixology-agent-services-intent-v1", self.digest, intent))
            .map_err(|_| Error::Invalid)
    }
}

fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}
