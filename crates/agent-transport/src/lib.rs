//! Persistent native CLI transport for a single pinned session per fresh home.
//!
//! Use independently trusted executables and local plugin sources. A turn is
//! accepted only after a native receipt, and only the native protocol marks a
//! completed turn. Callers must preserve uncertainty across transport failure.

mod chatgpt;
mod claude;
mod codex;
mod launch;
mod observer;
mod opencode;
mod process;
mod wire;

pub use process::{ProcessBootScope, ProcessIdentity};

use claude::Claude;
use codex::Codex;
use opencode::OpenCode;
use serde_json::Value;
use wire::{Budget, Wire};

use std::{collections::BTreeSet, net::SocketAddrV4, path::PathBuf, time::Duration};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Engine {
    Codex,
    Sol,
    Claude,
    OpenCode,
}

/// Pinned native launch policy. The process inherits no caller environment.
pub struct Launch {
    pub engine: Engine,
    /// Canonical path to a trusted local CLI executable.
    pub executable: PathBuf,
    pub worktree: PathBuf,
    /// An owned, empty 0700 directory separate from the worktree. Each launch consumes it.
    pub home: PathBuf,
    pub model: String,
    pub plugins: Vec<Plugin>,
    /// Optional loopback model gateway. No provider or signer credentials are inherited.
    pub loopback: Option<SocketAddrV4>,
    pub startup_timeout: Duration,
    pub turn_timeout: Duration,
}

pub struct Plugin {
    /// The complete native identifier, including the marketplace or source suffix.
    pub id: String,
    /// A Codex marketplace directory or Claude inline plugin directory. Use
    /// None for an expected Claude builtin. Claude bare mode suppresses hooks.
    pub source: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct StartupReceipt {
    /// The launch backend. Sol is a Codex session reporting the pinned Sol model.
    pub engine: Engine,
    /// The session identity reported by the native CLI.
    pub session_id: String,
    /// The active model reported by the native CLI.
    pub model: String,
    /// The installed plugin identities reported by the native CLI.
    pub plugins: BTreeSet<String>,
    /// The launch home. Codex also reports its configuration directory inside
    /// this home. Claude's native init does not report a home path.
    pub home: PathBuf,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Accepted {
    pub session_id: String,
    pub turn_id: String,
}

#[derive(Clone, Debug)]
pub struct Completed {
    pub session_id: String,
    pub turn_id: String,
    pub outcome: TurnOutcome,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnOutcome {
    Succeeded,
    Failed,
    Interrupted,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid native transport policy")]
    InvalidLaunch,
    #[error("native transport is unsupported by this CLI")]
    Unsupported,
    #[error("native launch identity does not match the pin")]
    IdentityMismatch,
    #[error("native transport exceeded its deadline")]
    Timeout,
    #[error("native protocol failed")]
    Protocol,
    #[error("native transport I/O failed")]
    Io,
    #[error("a turn is already outstanding")]
    Outstanding,
    #[error("turn outcome is uncertain; inspect the original receipt before retrying")]
    Uncertain,
}

pub type Result<T> = std::result::Result<T, Error>;

// The signed brief, its envelope allowance, the role prompt, and two separators.
pub(crate) const MAX_PROMPT: usize = 512 * 1024 + 128 + 1024 + 2;
const MAX_TURNS: usize = 1024;

pub use observer::{Observation, Observations, Observer, observation_channel};

pub struct Session {
    wire: Wire,
    native: Native,
    startup: StartupReceipt,
    worktree: PathBuf,
    turn_timeout: Duration,
    pending: Option<(Accepted, Budget)>,
    seen: BTreeSet<String>,
    uncertain: bool,
    chatgpt: Option<chatgpt::ChatGpt>,
    chatgpt_completed: bool,
}

enum Native {
    Codex(Codex),
    Claude(Claude),
    OpenCode(OpenCode),
}

impl Session {
    /// Verify identity and consume a fresh home before allowing caller input.
    pub fn start(launch: &Launch) -> Result<Self> {
        Self::start_inner(launch, None, None)
    }

    pub fn start_observed(launch: &Launch, observer: Observer) -> Result<Self> {
        Self::start_inner(launch, Some(observer), None)
    }

    /// Start a local ChatGPT-plan session using a caller-owned OAuth token.
    /// A dedicated private home binds the persistent thread to the selected
    /// account, model and checkout across app-server restarts.
    pub fn start_chatgpt(launch: &Launch, account: &str, access_token: &str) -> Result<Self> {
        Self::start_inner(launch, None, Some((account, access_token)))
    }

    pub fn start_chatgpt_observed(
        launch: &Launch,
        account: &str,
        access_token: &str,
        observer: Observer,
    ) -> Result<Self> {
        Self::start_inner(launch, Some(observer), Some((account, access_token)))
    }

    fn start_inner(
        launch: &Launch,
        observer: Option<Observer>,
        credential: Option<(&str, &str)>,
    ) -> Result<Self> {
        let (mut command, manifests, mut chatgpt) = match credential {
            Some((account, access_token)) => {
                let (command, chatgpt) = chatgpt::ChatGpt::prepare(launch, account, access_token)?;
                (command, Vec::new(), Some(chatgpt))
            }
            None => {
                let (command, manifests) = launch::prepare(launch)?;
                (command, manifests, None)
            }
        };
        let mut native = match launch.engine {
            Engine::OpenCode => {
                OpenCode::command(&mut command, launch)?;
                Native::OpenCode(OpenCode::default())
            }
            Engine::Claude => Native::Claude(Claude::command(&mut command, launch)?),
            Engine::Codex | Engine::Sol => {
                if chatgpt.is_none() {
                    Codex::command(&mut command);
                }
                Native::Codex(Codex::default())
            }
        };
        let mut wire = Wire::spawn(command, launch.engine, observer)?;
        let mut budget = Budget::new(launch.startup_timeout);
        let startup = match &mut native {
            Native::Codex(codex) => {
                codex.start(&mut wire, &mut budget, launch, &manifests, chatgpt.as_ref())?
            }
            Native::OpenCode(opencode) => opencode.start(&mut wire, &mut budget, launch)?,
            Native::Claude(claude) => claude.start(&mut wire, &mut budget, &launch.home)?,
        };
        if let Some(chatgpt) = &mut chatgpt {
            chatgpt.record_thread(&startup.session_id)?;
        }
        wire.mark_ready();
        Ok(Self {
            wire,
            native,
            startup,
            worktree: launch.worktree.clone(),
            turn_timeout: launch.turn_timeout,
            pending: None,
            seen: BTreeSet::new(),
            uncertain: false,
            chatgpt,
            chatgpt_completed: false,
        })
    }

    pub fn startup(&self) -> &StartupReceipt {
        &self.startup
    }

    /// Send one prompt and wait for its native acknowledgement. Errors after a
    /// possible send poison the session and surface as uncertainty.
    pub fn submit(&mut self, prompt: &str) -> Result<Accepted> {
        if self.uncertain {
            return Err(Error::Uncertain);
        }
        if self.pending.is_some() {
            return Err(Error::Outstanding);
        }
        if prompt.is_empty() || prompt.len() > MAX_PROMPT || self.seen.len() >= MAX_TURNS {
            return Err(Error::InvalidLaunch);
        }
        self.chatgpt_completed = false;
        let mut budget = if self.chatgpt.is_some() {
            Budget::chatgpt_turn(self.turn_timeout)
        } else {
            Budget::new(self.turn_timeout)
        };
        let reply = match &mut self.native {
            Native::Codex(codex) => {
                if let Some(chatgpt) = &self.chatgpt {
                    chatgpt.begin_turn()?;
                } else {
                    let plugins = codex.inventory(&mut self.wire, &mut budget, &self.worktree)?;
                    if plugins != self.startup.plugins {
                        return Err(Error::IdentityMismatch);
                    }
                }
                codex.submit(
                    &mut self.wire,
                    &mut budget,
                    &self.startup.session_id,
                    prompt,
                )
            }
            Native::OpenCode(opencode) => opencode.submit(
                &mut self.wire,
                &mut budget,
                &self.startup.session_id,
                prompt,
            ),
            Native::Claude(claude) => claude.submit(&mut self.wire, &mut budget, prompt),
        };
        let turn_id = match reply {
            Ok(turn_id) if self.seen.insert(turn_id.clone()) => turn_id,
            _ => return Err(self.poison()),
        };
        let accepted = Accepted {
            session_id: self.startup.session_id.clone(),
            turn_id,
        };
        self.pending = Some((accepted.clone(), budget));
        Ok(accepted)
    }

    /// Read the boundary for the exact acknowledged turn.
    pub fn wait(&mut self, accepted: &Accepted) -> Result<Completed> {
        if self.uncertain {
            return Err(Error::Uncertain);
        }
        let Some((pending, mut budget)) = self.pending.take() else {
            return Err(Error::Protocol);
        };
        if pending != *accepted {
            self.pending = Some((pending, budget));
            return Err(Error::Protocol);
        }
        let reply = match &mut self.native {
            Native::Codex(codex) => codex.wait(
                &mut self.wire,
                &mut budget,
                &accepted.session_id,
                &accepted.turn_id,
            ),
            Native::OpenCode(opencode) => opencode.wait(
                &mut self.wire,
                &mut budget,
                &accepted.session_id,
                &accepted.turn_id,
            ),
            Native::Claude(claude) => claude.wait(&mut self.wire, &mut budget, &accepted.turn_id),
        };
        match reply {
            Ok(outcome) => {
                if self
                    .chatgpt
                    .as_ref()
                    .is_some_and(|chatgpt| chatgpt.finish_turn().is_err())
                {
                    return Err(self.poison());
                }
                self.chatgpt_completed =
                    self.chatgpt.is_some() && outcome == TurnOutcome::Succeeded;
                Ok(Completed {
                    session_id: accepted.session_id.clone(),
                    turn_id: accepted.turn_id.clone(),
                    outcome,
                })
            }
            Err(_) => Err(self.poison()),
        }
    }

    /// Return the assistant text of the most recent successful ChatGPT-plan turn.
    pub fn chatgpt_output(&self) -> Option<&str> {
        match &self.native {
            Native::Codex(codex) if self.chatgpt_completed => Some(codex.output()),
            _ => None,
        }
    }

    /// Return the kernel identity captured when this native process was spawned.
    pub fn process_identity(&self) -> Result<ProcessIdentity> {
        Ok(self.wire.process_identity().clone())
    }

    /// At a confirmed turn boundary, close the native input channel and allow
    /// a bounded graceful exit before stopping and verifying the process group.
    /// An outstanding or uncertain turn returns an error and triggers emergency
    /// teardown when the consumed transport is dropped.
    pub fn drain(mut self) -> Result<()> {
        if self.uncertain {
            return Err(Error::Uncertain);
        }
        if self.pending.is_some() {
            return Err(Error::Outstanding);
        }
        self.wire.drain()
    }

    /// Stop the owned process group. The caller owns the provisioned home.
    pub fn stop(mut self) -> Result<()> {
        self.wire.stop()
    }

    fn poison(&mut self) -> Error {
        self.uncertain = true;
        let _ = self.wire.stop();
        Error::Uncertain
    }
}

pub(crate) fn native_id(value: &Value) -> Result<String> {
    value
        .as_str()
        .filter(|id| launch::identifier(id))
        .map(ToOwned::to_owned)
        .ok_or(Error::Protocol)
}
