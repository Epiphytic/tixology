use std::{collections::BTreeSet, path::PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_identity::managed_authority::{Permission, Request, SignedRequest, valid_principal};

use crate::{Error, Result};

pub const SOL_MODEL: &str = "gpt-6.2-sol";
const MAX_EXECUTION_BRIEF_BYTES: usize = 512 * 1024 + 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Engine {
    Codex,
    Sol,
    Claude,
    #[serde(rename = "opencode")]
    OpenCode,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Launch {
    pub engine: Engine,
    pub executable: PathBuf,
    pub worktree: PathBuf,
    pub home: PathBuf,
    pub model: String,
    pub plugins: BTreeSet<String>,
    pub startup_timeout_ms: u64,
    pub turn_timeout_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    pub id: String,
    pub project: String,
    pub signer: String,
    pub operator: String,
    pub generation: u64,
    /// Digest of the complete live Tix claim binding verified by Authority.
    pub authority_digest: [u8; 32],
    pub launch: Launch,
}

impl Assignment {
    pub(crate) fn validate(&self) -> Result<()> {
        let launch = &self.launch;
        if !token(&self.id)
            || !token(&self.project)
            || !valid_principal(&self.signer)
            || !valid_principal(&self.operator)
            || self.operator == self.signer
            || self.authority_digest == [0; 32]
            || !(1..=i64::MAX as u64).contains(&self.generation)
            || !launch_identifier(&launch.model)
            || launch.plugins.len() > 64
            || !launch.plugins.iter().all(|id| {
                id.split_once('@').is_some_and(|(name, origin)| {
                    launch_identifier(name) && launch_identifier(origin)
                })
            })
            || !(1..=120_000).contains(&launch.startup_timeout_ms)
            || !(1..=1_800_000).contains(&launch.turn_timeout_ms)
            || (launch.engine == Engine::OpenCode && !launch.plugins.is_empty())
            || (launch.engine == Engine::Sol && launch.model != SOL_MODEL)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Brief {
    pub assignment: Assignment,
    pub role_prompt: String,
    pub tix_brief: String,
    pub expires_at_ms: u64,
}

impl Brief {
    pub fn request(&self) -> Result<Request> {
        if self.role_prompt.trim().is_empty()
            || self.role_prompt.len() > 1024
            || self.tix_brief.trim().is_empty()
            || self.tix_brief.len() > MAX_EXECUTION_BRIEF_BYTES
            || self.expires_at_ms == 0
        {
            return Err(Error::Invalid);
        }
        self.assignment.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Invalid)?;
        Ok(Request {
            actor: self.assignment.operator.clone(),
            permission: Permission::Configure,
            grant_digest: self.assignment.authority_digest,
            envelope_digest: Sha256::new()
                .chain_update(b"tixology-agent-adapter-brief-v1\0")
                .chain_update(bytes)
                .finalize()
                .into(),
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedBrief {
    pub brief: Brief,
    pub authorization: SignedRequest,
}

impl SignedBrief {
    pub(crate) fn verify(&self, assignment: &Assignment, now_ms: u64) -> Result<()> {
        if self.brief.assignment != *assignment
            || now_ms >= self.brief.expires_at_ms
            || self.authorization.request != self.brief.request()?
            || self.authorization.verify().is_err()
        {
            return Err(Error::Brief);
        }
        Ok(())
    }
}

pub(crate) fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:@/".contains(&byte))
}

// Match native model IDs and the two components of native plugin IDs.
fn launch_identifier(value: &str) -> bool {
    (1..=128).contains(&value.len())
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}
