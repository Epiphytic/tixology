use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Failure, authority::is_nostr_principal};

use super::{MAX_TEXT_BYTES, conflict};

pub(super) fn identifier(value: &str) -> bool {
    (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Grant {
    pub grant: String,
    pub issuer: String,
    pub target: String,
    pub audience: String,
    pub command: String,
    pub generation: String,
    pub expires_at: i64,
}

impl Grant {
    pub fn validate(&self) -> Result<(), Failure> {
        if ![&self.grant, &self.audience, &self.command]
            .into_iter()
            .all(|id| identifier(id))
            || ![&self.issuer, &self.target, &self.generation]
                .into_iter()
                .all(|key| is_nostr_principal(key))
            || self.issuer == self.target
            || !valid_timestamp(self.expires_at)
        {
            return Err(Failure::bad_request("invalid managed command grant"));
        }
        Ok(())
    }
}

fn valid_timestamp(timestamp: i64) -> bool {
    (1..=9_007_199_254_740_991).contains(&timestamp)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Submission {
    pub grant: String,
    pub issuer: String,
    pub target: String,
    pub audience: String,
    pub command: String,
    pub generation: String,
    pub operation: String,
    pub expires_at: i64,
    pub payload: String,
    pub digest: String,
}

impl Submission {
    pub fn validate(&self) -> Result<(), Failure> {
        if !identifier(&self.operation)
            || !identifier(&self.grant)
            || !valid_timestamp(self.expires_at)
            || self.payload.len() > MAX_TEXT_BYTES
            || self.digest != format!("{:x}", Sha256::digest(&self.payload))
        {
            return Err(Failure::bad_request(
                "invalid managed command submission or payload digest",
            ));
        }
        Ok(())
    }

    pub fn matches_grant(&self, grant: &Grant) -> bool {
        self.issuer == grant.issuer
            && self.target == grant.target
            && self.audience == grant.audience
            && self.command == grant.command
            && self.generation == grant.generation
            && self.expires_at <= grant.expires_at
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum State {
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

#[derive(Clone, Copy)]
pub(super) enum Action {
    Accept,
    Reject,
    Run,
    Finish,
    Cancel,
    Unknown,
}

impl Action {
    pub fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "accept" => Self::Accept,
            "reject" => Self::Reject,
            "run" => Self::Run,
            "finish" => Self::Finish,
            "cancel" => Self::Cancel,
            "unknown" => Self::Unknown,
            _ => return None,
        })
    }

    pub fn issuer_only(self) -> bool {
        matches!(self, Self::Cancel)
    }
}

impl State {
    pub fn active(self) -> bool {
        matches!(
            self,
            Self::Submitted | Self::Accepted | Self::Running | Self::CancelRequested
        )
    }

    pub fn with_lost_fence(self) -> Self {
        match self {
            Self::Submitted | Self::Accepted => Self::Expired,
            Self::Running | Self::CancelRequested => Self::OutcomeUnknown,
            terminal => terminal,
        }
    }

    pub fn transition(
        self,
        action: Action,
        live: bool,
        success: Option<bool>,
    ) -> Result<Self, Failure> {
        use State::*;
        Ok(match (self, action, live) {
            (Submitted, Action::Accept, true) => Accepted,
            (Submitted | Accepted, Action::Reject, true) => Rejected,
            (Accepted, Action::Run, true) => Running,
            (Running | CancelRequested, Action::Finish, true) => {
                if success == Some(true) {
                    Succeeded
                } else {
                    Failed
                }
            }
            (Submitted | Accepted, Action::Cancel, true) => Cancelled,
            (Running, Action::Cancel, true) => CancelRequested,
            (Running | CancelRequested, Action::Unknown, false) => OutcomeUnknown,
            _ => return Err(conflict("managed command transition is not available")),
        })
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct Record {
    pub grant: String,
    pub issuer: String,
    pub target: String,
    pub audience: String,
    pub command: String,
    pub generation: String,
    pub operation: String,
    pub expires_at: i64,
    pub payload: String,
    pub digest: String,
    pub version: i64,
    pub state: State,
    pub result: Option<String>,
    pub updated_at: i64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    pub grant: String,
    pub generation: String,
    pub digest: String,
    pub version: i64,
    #[serde(default, deserialize_with = "present")]
    pub result: Option<String>,
    #[serde(default, deserialize_with = "present")]
    pub success: Option<bool>,
}

fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

impl Proof {
    pub fn validate(&self, action: Action) -> Result<(), Failure> {
        let has_result = matches!(action, Action::Reject | Action::Finish | Action::Unknown);
        if !identifier(&self.grant)
            || !is_nostr_principal(&self.generation)
            || !is_nostr_principal(&self.digest)
            || self.version < 1
            || self.result.is_some() != has_result
            || self
                .result
                .as_ref()
                .is_some_and(|result| result.len() > MAX_TEXT_BYTES)
            || self.success.is_some() != matches!(action, Action::Finish)
        {
            return Err(Failure::bad_request(
                "invalid managed command transition proof",
            ));
        }
        Ok(())
    }

    pub fn matches(&self, record: &Record) -> bool {
        self.grant == record.grant
            && self.generation == record.generation
            && self.digest == record.digest
            && self.version == record.version
    }
}
