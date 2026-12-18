use std::collections::BTreeSet;

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::policy::{Policy, hex_key, identifier};
use crate::{Result, invalid};

pub(crate) const MAX_AGENTS: usize = 32;
pub(crate) const MAX_NONCES: usize = 8;
pub(crate) const MAX_SNAPSHOT: usize = 32 * 1024;
pub(crate) const MAX_UNSIGNED: u64 = 9_007_199_254_740_991;
pub(crate) const TTL_MS: u64 = 15_000;
pub(crate) const CLOCK_LEAD_MS: u64 = 1000;
const MAX_LIST: usize = 64;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Status {
    Current,
    Cached,
    Disconnected,
    Unknown,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Idle,
    Active,
    Held,
    Draining,
    Unknown,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Agent {
    pub(crate) id: String,
    pub(crate) state: State,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) progress: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) reported_at: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) version: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Snapshot {
    pub(crate) host: String,
    pub(crate) observed_at: u64,
    pub(crate) version: String,
    pub(crate) paused: bool,
    pub(crate) agents: Vec<Agent>,
    pub(crate) truncated: u32,
    pub(crate) nonces: Vec<String>,
}

impl Snapshot {
    pub(crate) fn validate(&self) -> Result<()> {
        if !identifier(&self.host, 64)
            || !timestamp(self.observed_at)
            || !version(&self.version)
            || self.agents.len() > MAX_AGENTS
            || serde_json::to_vec(self)?.len() > MAX_SNAPSHOT
        {
            return Err(invalid("invalid status snapshot bounds or fields"));
        }
        validate_nonces(&self.nonces)?;
        let mut ids = BTreeSet::new();
        for item in &self.agents {
            if !agent_id(&item.id)
                || !ids.insert(&item.id)
                || item
                    .progress
                    .is_some_and(|progress| progress > MAX_UNSIGNED)
                || item
                    .reported_at
                    .is_some_and(|at| !timestamp(at) || at > self.observed_at)
                || item.version.as_deref().is_some_and(|value| !version(value))
            {
                return Err(invalid("invalid status agent record"));
            }
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Projection {
    host: String,
    reporter: String,
    reader: String,
    pub(crate) status: Status,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    received_at: Option<u64>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    snapshot: Option<Snapshot>,
    pending_commands: u32,
}

impl Projection {
    pub(crate) fn parse(bytes: &[u8], policy: &Policy, followed: Option<&str>) -> Result<Self> {
        let projection: Self = decode(bytes)?;
        projection.validate(&policy.reader, followed)?;
        if !projection.is_pinned(policy) {
            return Err(invalid(
                "status does not match the pinned host and identities",
            ));
        }
        Ok(projection)
    }

    fn validate(&self, reader: &str, followed: Option<&str>) -> Result<()> {
        if !identifier(&self.host, 64)
            || !hex_key(&self.reporter)
            || self.reader != reader
            || self.reporter == self.reader
        {
            return Err(invalid("invalid status projection identities"));
        }
        match (self.status, self.received_at, &self.snapshot) {
            (Status::Unknown, None, None) => Ok(()),
            (state, Some(at), Some(snapshot))
                if state != Status::Unknown && timestamp(at) && snapshot.host == self.host =>
            {
                snapshot.validate()?;
                if snapshot.observed_at < at.saturating_sub(TTL_MS)
                    || snapshot.observed_at > at.saturating_add(CLOCK_LEAD_MS)
                {
                    return Err(invalid(
                        "snapshot observation is outside its receipt time window",
                    ));
                }
                if state == Status::Current
                    && !followed.is_some_and(|expected| {
                        snapshot.nonces.iter().any(|nonce| nonce == expected)
                    })
                {
                    return Err(invalid(
                        "current status does not answer the requested nonce",
                    ));
                }
                Ok(())
            }
            _ => Err(invalid(
                "status projection has inconsistent snapshot fields",
            )),
        }
    }

    fn is_pinned(&self, policy: &Policy) -> bool {
        self.host == policy.host && self.reporter == policy.reporter && self.reader == policy.reader
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostList {
    items: Vec<Projection>,
}

impl HostList {
    pub(crate) fn parse(bytes: &[u8], policy: &Policy) -> Result<Self> {
        let mut list: Self = decode(bytes)?;
        if list.items.len() > MAX_LIST {
            return Err(invalid("broker status list exceeds its item limit"));
        }
        let mut hosts = BTreeSet::new();
        for item in &list.items {
            item.validate(&policy.reader, None)?;
            if !hosts.insert(&item.host) {
                return Err(invalid("broker returned duplicate status hosts"));
            }
        }
        list.items.retain(|item| item.is_pinned(policy));
        Ok(list)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Refresh {
    pub(crate) nonce: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Requests {
    pub(crate) nonces: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reported {
    pub(crate) host: String,
    pub(crate) received_at: u64,
}

pub(crate) fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    serde_json::from_slice(bytes).map_err(|_| invalid("invalid broker status JSON"))
}

pub(crate) fn validate_nonces(nonces: &[String]) -> Result<()> {
    let mut seen = BTreeSet::new();
    if nonces.len() > MAX_NONCES
        || !nonces
            .iter()
            .all(|value| nonce(value) && seen.insert(value))
    {
        return Err(invalid("broker returned invalid status nonces"));
    }
    Ok(())
}

pub(crate) fn nonce(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(crate) fn agent_id(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

pub(crate) fn version(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

pub(crate) fn timestamp(value: u64) -> bool {
    (1..=MAX_UNSIGNED).contains(&value)
}
