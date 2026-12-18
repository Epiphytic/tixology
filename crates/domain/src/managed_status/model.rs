use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::{Failure, authority::is_nostr_principal};

use super::{MAX_AGENTS, MAX_NONCES, TTL_MS};

const MAX_UNSIGNED: u64 = 9_007_199_254_740_991;
const CLOCK_LEAD_MS: i64 = 1_000;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub host: String,
    pub reporter: String,
    pub reader: String,
    pub expires_at: i64,
}

impl Grant {
    pub fn validate(&self) -> Result<(), Failure> {
        if !identifier(&self.host)
            || !is_nostr_principal(&self.reporter)
            || !is_nostr_principal(&self.reader)
            || self.reporter == self.reader
            || !timestamp(self.expires_at)
        {
            return Err(Failure::bad_request("invalid managed status grant"));
        }
        Ok(())
    }
}

#[derive(Deserialize)]
pub(super) struct Host {
    pub host: String,
    pub reporter: String,
    pub reader: String,
    pub expires_at: i64,
    pub observed_at: Option<i64>,
    pub received_at: Option<i64>,
    pub snapshot: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Refresh {
    pub nonce: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Snapshot {
    pub host: String,
    pub observed_at: i64,
    version: String,
    paused: bool,
    agents: Vec<Agent>,
    truncated: u32,
    pub nonces: Vec<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    id: String,
    state: State,
    #[serde(deserialize_with = "nullable")]
    progress: Option<u64>,
    #[serde(deserialize_with = "nullable")]
    reported_at: Option<i64>,
    #[serde(deserialize_with = "nullable")]
    version: Option<String>,
}

fn nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(input)
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Idle,
    Active,
    Held,
    Draining,
    Unknown,
}

impl Snapshot {
    pub fn validate(&self, host: &str, now: i64) -> Result<(), Failure> {
        let mut agents = BTreeSet::new();
        let mut nonces = BTreeSet::new();
        if self.host != host
            || !timestamp(self.observed_at)
            || self.observed_at > now.saturating_add(CLOCK_LEAD_MS)
            || self.observed_at < now.saturating_sub(TTL_MS)
            || !version(&self.version)
            || self.agents.len() > MAX_AGENTS
            || self.nonces.len() > MAX_NONCES
            || !self
                .nonces
                .iter()
                .all(|value| nonce(value) && nonces.insert(value))
            || !self
                .agents
                .iter()
                .all(|agent| agent.valid(self.observed_at) && agents.insert(&agent.id))
        {
            return Err(Failure::bad_request("invalid managed status snapshot"));
        }
        Ok(())
    }
}

impl Agent {
    fn valid(&self, observed_at: i64) -> bool {
        (1..=64).contains(&self.id.len())
            && self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
            && self
                .progress
                .is_none_or(|progress| progress <= MAX_UNSIGNED)
            && self
                .reported_at
                .is_none_or(|reported| timestamp(reported) && reported <= observed_at)
            && self.version.as_ref().is_none_or(|value| version(value))
    }
}

pub(super) fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

pub(super) fn nonce(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn version(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+'))
}

fn timestamp(value: i64) -> bool {
    (1..=MAX_UNSIGNED as i64).contains(&value)
}
