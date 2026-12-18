use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::policy::{Policy, hex_digest, identifier};
use crate::{Result, invalid};

pub(crate) const MAX_TEXT: usize = 2048;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum State {
    Submitted,
    Accepted,
    Running,
    CancelRequested,
    Rejected,
    Succeeded,
    Failed,
    Cancelled,
    Expired,
    OutcomeUnknown,
}

impl State {
    pub(crate) fn terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected
                | Self::Succeeded
                | Self::Failed
                | Self::Cancelled
                | Self::Expired
                | Self::OutcomeUnknown
        )
    }

    fn projects_to(self, state: Self) -> bool {
        matches!(
            (self, state),
            (Self::Submitted | Self::Accepted, Self::Expired)
                | (Self::Running | Self::CancelRequested, Self::OutcomeUnknown)
        )
    }

    fn can_progress_to(self, state: Self) -> bool {
        match self {
            Self::Submitted => state != Self::Submitted,
            Self::Accepted => !matches!(state, Self::Submitted | Self::Accepted),
            Self::Running => matches!(
                state,
                Self::CancelRequested | Self::Succeeded | Self::Failed | Self::OutcomeUnknown
            ),
            Self::CancelRequested => {
                matches!(state, Self::Succeeded | Self::Failed | Self::OutcomeUnknown)
            }
            _ => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Record {
    pub(crate) grant: String,
    pub(crate) issuer: String,
    pub(crate) target: String,
    pub(crate) audience: String,
    pub(crate) command: String,
    pub(crate) generation: String,
    pub(crate) operation: String,
    pub(crate) expires_at: u64,
    pub(crate) payload: String,
    pub(crate) digest: String,
    pub(crate) version: u64,
    pub(crate) state: State,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(crate) result: Option<String>,
    pub(crate) updated_at: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Pending {
    items: Vec<Record>,
}

impl Record {
    pub(crate) fn parse(body: &[u8], policy: &Policy, operation: &str) -> Result<Self> {
        let record: Self =
            serde_json::from_slice(body).map_err(|_| invalid("invalid command record JSON"))?;
        record.validate()?;
        if record.operation != operation || !record.belongs_to(policy) {
            return Err(invalid("broker record does not match the pinned command"));
        }
        Ok(record)
    }

    fn belongs_to(&self, policy: &Policy) -> bool {
        self.grant == policy.grant
            && self.issuer == policy.issuer
            && self.target == policy.target
            && self.audience == policy.audience
            && self.command == policy.command
            && self.generation == policy.generation
    }

    fn validate(&self) -> Result<()> {
        let result_allowed = match self.state {
            State::Rejected | State::Succeeded | State::Failed => self.result.is_some(),
            State::OutcomeUnknown => true,
            _ => self.result.is_none(),
        };
        if !identifier(&self.grant, 64)
            || !identifier(&self.audience, 64)
            || !identifier(&self.command, 64)
            || !identifier(&self.operation, 64)
            || !hex_digest(&self.issuer)
            || !hex_digest(&self.target)
            || !hex_digest(&self.generation)
            || self.issuer == self.target
            || !positive_integer(self.expires_at)
            || !positive_integer(self.updated_at)
            || !positive_integer(self.version)
            || self.payload.len() > MAX_TEXT
            || self.digest != digest(&self.payload)
            || self
                .result
                .as_ref()
                .is_some_and(|result| result.len() > MAX_TEXT)
            || !result_allowed
        {
            return Err(invalid("invalid command record fields"));
        }
        Ok(())
    }

    pub(crate) fn check_submit(&self, expires_at: u64, payload: &str) -> Result<()> {
        if self.expires_at != expires_at
            || self.payload != payload
            || self.version != 1
            || self.state != State::Submitted
            || self.result.is_some()
        {
            return Err(invalid("broker response does not confirm the submission"));
        }
        Ok(())
    }

    pub(crate) fn check_transition(
        &self,
        version: u64,
        digest: &str,
        states: &[State],
        result: Option<&str>,
    ) -> Result<()> {
        if self.digest != digest
            || version.checked_add(1) != Some(self.version)
            || !states.contains(&self.state)
            || self.result.as_deref() != result
        {
            return Err(invalid(
                "broker response does not confirm the requested transition",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_follow(&self, previous: &Self) -> Result<()> {
        self.check_snapshot(previous)?;
        // The broker can project fence loss from the committed record without
        // changing its version or timestamp.
        let version_matches = if self.version == previous.version {
            self == previous
                || (previous.state.projects_to(self.state)
                    && self.updated_at == previous.updated_at
                    && self.result.is_none())
        } else {
            self.version > previous.version && previous.state.can_progress_to(self.state)
        };
        if !version_matches {
            return Err(invalid("broker changed or regressed the retained command"));
        }
        Ok(())
    }

    pub(crate) fn check_snapshot(&self, previous: &Self) -> Result<()> {
        if self.payload != previous.payload
            || self.digest != previous.digest
            || self.expires_at != previous.expires_at
            || self.updated_at < previous.updated_at
        {
            return Err(invalid("broker changed or regressed the retained command"));
        }
        Ok(())
    }
}

impl Pending {
    pub(crate) fn parse(body: &[u8], policy: &Policy) -> Result<Self> {
        let mut response: Self =
            serde_json::from_slice(body).map_err(|_| invalid("invalid pending command JSON"))?;
        let mut operations = HashSet::new();
        for item in &response.items {
            item.validate()?;
            if item.target != policy.target
                || item.state.terminal()
                || !operations.insert(&item.operation)
            {
                return Err(invalid("invalid pending command item"));
            }
        }
        response.items.retain(|record| record.belongs_to(policy));
        Ok(response)
    }
}

pub(crate) fn digest(payload: &str) -> String {
    format!("{:x}", Sha256::digest(payload.as_bytes()))
}

pub(crate) fn positive_integer(value: u64) -> bool {
    (1..=i64::MAX as u64).contains(&value)
}
