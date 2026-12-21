use std::{
    fs,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tixology_agent_adapters::{Assignment, Authority, AuthorityDenied, Engine, Gate};
use zeroize::Zeroizing;

use crate::{Error, Loopback, PluginSources, Result, process};

/// Operator-trusted scope and runtime connector settings. Its digest is part of
/// the signed assignment. The socket capability is kept separately.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimBinding {
    pub origin: String,
    pub project: String,
    pub task: String,
    pub task_path: String,
    pub grant: String,
    pub grant_branch: String,
    pub claim_id: String,
    pub lease_generation: String,
    pub revision: u64,
    pub signer: String,
    pub worktree: PathBuf,
    pub tix_binary: PathBuf,
    pub brief_sha256: String,
    pub plugin_sources: PluginSources,
    pub claude_loopback: Loopback,
    /// Signed opt-in for the local OpenCode provider fixture.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opencode_loopback: Loopback,
    /// A fresh signed assignment with this pin requires a consumed recovery handoff.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_from: Option<[u8; 32]>,
}

pub struct AuthorityConfig {
    pub binding: ClaimBinding,
    pub socket: PathBuf,
    pub capability: Zeroizing<String>,
    pub turn_binding_file: PathBuf,
}

pub struct TixAuthority {
    config: AuthorityConfig,
    assignment: Assignment,
}

impl ClaimBinding {
    pub fn digest(&self) -> Result<[u8; 32]> {
        let bytes = serde_json::to_vec(self).map_err(|_| Error::Pin)?;
        Ok(Sha256::new()
            .chain_update(b"tixology-agent-session-binding-v1\0")
            .chain_update(bytes)
            .finalize()
            .into())
    }

    fn check(&self, assignment: &Assignment) -> Result<()> {
        let origin = url::Url::parse(&self.origin).map_err(|_| Error::Pin)?;
        if origin.scheme() != "https"
            || origin.host().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || origin.origin().ascii_serialization() != self.origin
            || [&self.project, &self.task, &self.grant]
                .iter()
                .any(|id| tixology::validate_id(id).is_err())
            || !self.task_path.starts_with("/task/")
            || tixology::validate_path(&self.task_path).is_err()
            || !self.grant_branch.starts_with("/task/")
            || tixology::validate_path(&self.grant_branch).is_err()
            || !self.task_path.starts_with(&self.grant_branch)
            || [
                &self.signer,
                &self.claim_id,
                &self.lease_generation,
                &self.brief_sha256,
            ]
            .iter()
            .any(|text| !hex(text))
            || self.revision == 0
            || self.project != assignment.project
            || self.signer != assignment.signer
            || assignment.operator == assignment.signer
            || !hex(&assignment.operator)
            || self.worktree != assignment.launch.worktree
            || self
                .plugin_sources
                .keys()
                .ne(assignment.launch.plugins.iter())
            || self.digest()? != assignment.authority_digest
            || !self.valid_engine_endpoint(assignment)
            || self
                .claude_loopback
                .is_some_and(|address| !address.ip().is_loopback() || address.port() == 0)
        {
            return Err(Error::Pin);
        }
        Ok(())
    }

    fn valid_engine_endpoint(&self, assignment: &Assignment) -> bool {
        if assignment.launch.engine == Engine::OpenCode {
            assignment.launch.plugins.is_empty()
                && self.claude_loopback.is_none()
                && self
                    .opencode_loopback
                    .is_some_and(|endpoint| endpoint.ip().is_loopback() && endpoint.port() != 0)
        } else {
            self.opencode_loopback.is_none()
        }
    }

    pub(crate) fn check_brief(&self, body: &str) -> Result<()> {
        let envelope: Value = serde_json::from_str(body).map_err(|_| Error::Brief)?;
        self.check_envelope(&envelope)
    }

    fn check_envelope(&self, envelope: &Value) -> Result<()> {
        let payload = &envelope["payload"];
        let wire = serde_json::to_vec(payload).map_err(|_| Error::Brief)?;
        if wire.len() > crate::MAX_BRIEF_BYTES
            || envelope.as_object().is_none_or(|fields| fields.len() != 2)
            || envelope["sha256"] != self.brief_sha256
            || format!("{:x}", Sha256::digest(&wire)) != self.brief_sha256
            || payload["format"] != "execution-brief-v1"
            || payload["task"]["id"] != self.task
            || payload["task"]["path"] != self.task_path
            || payload["project"] != self.project
            || payload["generation"] != self.lease_generation
            || payload["revision"] != self.revision
            || payload["input_revisions"]["pinned"] != self.revision
        {
            return Err(Error::Brief);
        }
        Ok(())
    }
}

impl TixAuthority {
    pub fn new(config: AuthorityConfig, assignment: &Assignment) -> Result<Self> {
        config.binding.check(assignment)?;
        let authority = Self {
            config,
            assignment: assignment.clone(),
        };
        authority.check_files()?;
        Ok(authority)
    }

    pub fn binding(&self) -> &ClaimBinding {
        &self.config.binding
    }

    fn check_files(&self) -> Result<()> {
        let binding = self.binding();
        // Authority files live outside the agent's writable worktree and home.
        let home = &self.assignment.launch.home;
        if [
            &binding.tix_binary,
            &self.config.socket,
            &self.config.turn_binding_file,
        ]
        .into_iter()
        .any(|path| path.starts_with(&binding.worktree) || path.starts_with(home))
        {
            return Err(Error::Pin);
        }
        let uid = unsafe { libc::geteuid() };
        let native = &self.assignment.launch.executable;
        let separate = |path: &Path| {
            [&binding.worktree, home]
                .into_iter()
                .all(|root| !path.starts_with(root) && !root.starts_with(path))
        };
        let native_info = protected(native, uid)?;
        if !protected(home, uid)?.is_dir()
            || !separate(native)
            || !native_info.is_file()
            || native_info.mode() & 0o111 == 0
            || native_info.mode() & 0o7000 != 0
        {
            return Err(Error::Pin);
        }
        for source in binding.plugin_sources.values().flatten() {
            if !separate(source) || !protected(source, uid)?.is_dir() {
                return Err(Error::Pin);
            }
        }
        let binary = protected(&binding.tix_binary, uid)?;
        let tree = protected(&binding.worktree, uid)?;
        let socket = protected(&self.config.socket, uid)?;
        let pin = protected(&self.config.turn_binding_file, uid)?;
        if !binary.is_file()
            || binary.mode() & 0o111 == 0
            || binary.mode() & 0o6022 != 0
            || !tree.is_dir()
            || !socket.file_type().is_socket()
            || socket.uid() != uid
            || socket.mode() & 0o777 != 0o600
            || !pin.is_file()
            || pin.uid() != uid
            || pin.mode() & 0o777 != 0o600
            || pin.len() > 4096
            || !hex(&self.config.capability)
        {
            return Err(Error::Pin);
        }
        let bytes = fs::read(&self.config.turn_binding_file).map_err(|_| Error::Pin)?;
        let actual: Value = serde_json::from_slice(&bytes).map_err(|_| Error::Pin)?;
        if actual["origin"] != binding.origin
            || actual["project"] != binding.project
            || actual["ticket"] != binding.task
            || actual["signer"] != binding.signer
            || actual["claim"] != binding.claim_id
            || actual["generation"] != binding.lease_generation
            || actual.as_object().is_none_or(|fields| {
                fields.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "origin"
                            | "project"
                            | "ticket"
                            | "signer"
                            | "claim"
                            | "generation"
                            | "intake_format"
                    )
                })
            })
        {
            return Err(Error::Pin);
        }
        Ok(())
    }

    fn call(&self, args: &[&str]) -> std::result::Result<Vec<u8>, AuthorityDenied> {
        let binding = self.binding();
        let mut command = Command::new(&binding.tix_binary);
        command
            .env_clear()
            .current_dir(&binding.worktree)
            .args(args)
            .env("TIXOLOGY_ORIGIN", &binding.origin)
            .env("TIXOLOGY_PROJECT", &binding.project)
            .env("TIXOLOGY_SESSION_SOCKET", &self.config.socket)
            .env(
                "TIXOLOGY_SESSION_CAPABILITY",
                self.config.capability.as_str(),
            )
            .env("TIXOLOGY_TURN_BINDING", &self.config.turn_binding_file);
        process::call(&mut command)
    }

    fn get(&self, route: &str) -> std::result::Result<Value, AuthorityDenied> {
        serde_json::from_slice(&self.call(&["request", "GET", route])?).map_err(|_| AuthorityDenied)
    }

    fn require_unprotected(&self) -> std::result::Result<(), AuthorityDenied> {
        let binding = self.binding();
        let readiness = self.call(&[
            "secrets",
            "claim-readiness",
            &binding.task,
            "--generation",
            &binding.lease_generation,
            "--revision",
            &binding.revision.to_string(),
        ])?;
        if serde_json::from_slice::<Value>(&readiness).map_err(|_| AuthorityDenied)?
            != json!({"status":"not_required"})
        {
            return Err(AuthorityDenied);
        }
        Ok(())
    }

    /// The exact endpoint covered by this authority binding.
    pub fn warm_endpoint(&self) -> Option<std::net::SocketAddrV4> {
        match self.assignment.launch.engine {
            Engine::Codex => self.binding().claude_loopback,
            Engine::OpenCode => self.binding().opencode_loopback,
            _ => None,
        }
    }

    /// Verify an operator-signed brief and live unprotected custody without
    /// passing the broker or its capability to the assignment runner.
    pub fn authorize_warm(
        &mut self,
        brief: &tixology_agent_adapters::SignedBrief,
        gate: Gate,
    ) -> std::result::Result<(), AuthorityDenied> {
        let assignment = brief.brief.assignment.clone();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuthorityDenied)?;
        if now.as_millis() >= u128::from(brief.brief.expires_at_ms)
            || brief.authorization.request != brief.brief.request().map_err(|_| AuthorityDenied)?
            || brief.authorization.verify().is_err()
            || !assignment.launch.plugins.is_empty()
            || !matches!(assignment.launch.engine, Engine::Codex | Engine::OpenCode)
            || match assignment.launch.engine {
                Engine::Codex => self.binding().claude_loopback.is_none(),
                Engine::OpenCode => self.binding().opencode_loopback.is_none(),
                _ => true,
            }
        {
            return Err(AuthorityDenied);
        }
        self.binding()
            .check_brief(&brief.brief.tix_brief)
            .map_err(|_| AuthorityDenied)?;
        self.authorize(&assignment, gate)?;
        if assignment.launch.engine != Engine::OpenCode {
            self.require_unprotected()?;
        }
        Ok(())
    }

    fn check_enrollment(&self, enrollment: &Value) -> std::result::Result<(), AuthorityDenied> {
        let pin = self.binding();
        let grant = &enrollment["grant"];
        let now = unix_seconds().ok_or(AuthorityDenied)?;
        if enrollment["task_id"] != pin.task
            || enrollment["generation"] != pin.lease_generation
            || enrollment["claim_id"] != pin.claim_id
            || grant["id"] != pin.grant
            || grant["recipient"] != pin.signer
            || grant["issuer"] != self.assignment.operator
            || grant["branch"] != pin.grant_branch
            || grant["tree"] != "task"
            || grant.get("revoked_at") != Some(&Value::Null)
            || !matches!(
                grant.get("expires_at"),
                Some(Value::Null) | Some(Value::Number(_))
            )
            || grant["expires_at"].is_number()
                && grant["expires_at"]
                    .as_u64()
                    .is_none_or(|expiry| expiry <= now)
            || !grant["actions"].as_array().is_some_and(|actions| {
                actions.contains(&json!("read")) && actions.contains(&json!("claim"))
            })
        {
            return Err(AuthorityDenied);
        }
        Ok(())
    }
}

impl Authority for TixAuthority {
    fn authorize(
        &mut self,
        assignment: &Assignment,
        gate: Gate,
    ) -> std::result::Result<String, AuthorityDenied> {
        if assignment != &self.assignment || self.check_files().is_err() {
            return Err(AuthorityDenied);
        }
        let binding = self.binding();
        self.call(&["session", "check"])?;
        let output = self.call(&["pubkey"])?;
        let signer = std::str::from_utf8(&output)
            .map_err(|_| AuthorityDenied)?
            .trim();
        if signer != binding.signer {
            return Err(AuthorityDenied);
        }
        let base = format!("/tasks/{}", binding.task);
        let enrollment = self.get(&format!(
            "{base}/claim-enrollment?grant={}&generation={}&claim_id={}",
            binding.grant, binding.lease_generation, binding.claim_id
        ))?;
        self.check_enrollment(&enrollment)?;
        let status = self.get(&format!("{base}/status"))?;
        let now = unix_seconds().ok_or(AuthorityDenied)?;
        if status["id"] != binding.task
            || status["path"] != binding.task_path
            || status["status"] != "claimed"
            || status["claimant"] != binding.signer
            || status["generation"] != binding.lease_generation
            || status["expires_at"]
                .as_u64()
                .is_none_or(|expiry| expiry <= now)
        {
            return Err(AuthorityDenied);
        }
        if assignment.launch.engine == Engine::OpenCode {
            self.require_unprotected()?;
        }
        if matches!(gate, Gate::Bootstrap) {
            let brief = self.get(&format!("{base}/execution-brief"))?;
            binding
                .check_envelope(&brief)
                .map_err(|_| AuthorityDenied)?;
        }
        Ok(signer.to_owned())
    }
}

fn hex(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn protected(path: &Path, uid: u32) -> Result<fs::Metadata> {
    if !path.is_absolute()
        || fs::canonicalize(path).map_err(|_| Error::Pin)?.as_os_str() != path.as_os_str()
    {
        return Err(Error::Pin);
    }
    for parent in path.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(parent).map_err(|_| Error::Pin)?;
        if !metadata.is_dir()
            || !matches!(metadata.uid(), 0) && metadata.uid() != uid
            || metadata.mode() & 0o022 != 0 && metadata.mode() & 0o1000 == 0
        {
            return Err(Error::Pin);
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Pin)?;
    if metadata.uid() != uid && metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(Error::Pin);
    }
    Ok(metadata)
}

fn unix_seconds() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|time| time.as_secs())
}
