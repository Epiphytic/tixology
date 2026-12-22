//! Bind the durable input queue, live Tix authority and native transport.

mod authority;
pub mod capture;
pub mod model_access;
mod process;

pub use authority::{AuthorityConfig, ClaimBinding, TixAuthority};
use tixology_agent_adapters::{
    Assignment, Delivery, Enqueue, Queue, SignedBrief, StartupReceipt, Status,
};

use std::{
    collections::BTreeMap,
    net::SocketAddrV4,
    path::{Path, PathBuf},
};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid session or authority pin")]
    Pin,
    #[error("signed execution brief does not match the assignment pin")]
    Brief,
    #[error("session recovery is unsafe or uncertain")]
    Recovery,
    #[error("session recovery storage failed")]
    RecoveryIo(#[from] std::io::Error),
    #[error("capture setup refused or unavailable")]
    Capture,
    #[error(transparent)]
    Queue(#[from] tixology_agent_adapters::Error),
}

type Result<T> = std::result::Result<T, Error>;

mod native;

const MAX_BRIEF_BYTES: usize = 512 * 1024;

pub struct ManagedSession {
    queue: Queue,
    queue_path: PathBuf,
    assignment: Assignment,
    recovery_authorized: bool,
    authority: TixAuthority,
    transport: native::NativeTransport,
}

impl ManagedSession {
    pub fn create(path: &Path, assignment: &Assignment, config: AuthorityConfig) -> Result<Self> {
        Self::connect(path, assignment, config, Queue::create)
    }

    pub fn open(path: &Path, assignment: &Assignment, config: AuthorityConfig) -> Result<Self> {
        Self::connect(path, assignment, config, Queue::open)
    }

    fn connect(
        path: &Path,
        assignment: &Assignment,
        config: AuthorityConfig,
        queue: impl FnOnce(&Path, &Assignment) -> tixology_agent_adapters::Result<Queue>,
    ) -> Result<Self> {
        let transport = native::NativeTransport::new(
            config.binding.plugin_sources.clone(),
            config
                .binding
                .opencode_loopback
                .or(config.binding.claude_loopback),
        );
        let authority = TixAuthority::new(config, assignment)?;
        Ok(Self {
            queue: queue(path, assignment)?,
            queue_path: path.into(),
            assignment: assignment.clone(),
            recovery_authorized: false,
            authority,
            transport,
        })
    }

    pub fn start(&mut self, brief: &SignedBrief) -> Result<StartupReceipt> {
        if self.authority.binding().recovery_from.is_some()
            && !std::mem::take(&mut self.recovery_authorized)
        {
            return Err(Error::Recovery);
        }
        self.authority
            .binding()
            .check_brief(&brief.brief.tix_brief)?;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|time| u64::try_from(time.as_millis()).ok())
            .ok_or(Error::Pin)?;
        let result = self
            .queue
            .start(&mut self.transport, &mut self.authority, brief, now_ms);
        if result.is_err() {
            self.transport.stop();
        }
        Ok(result?)
    }

    /// Cloneable enqueue-only access while this session waits for a native turn.
    pub fn inbox(&self) -> tixology_agent_adapters::Inbox {
        self.queue.inbox()
    }

    pub fn enqueue(&mut self, id: &str, input: &str) -> Result<Enqueue> {
        Ok(self.queue.enqueue(id, input)?)
    }

    pub fn drive_next(&mut self) -> Result<Option<Delivery>> {
        let result = self
            .queue
            .drive_next(&mut self.transport, &mut self.authority);
        if result.is_err() {
            self.transport.stop();
        }
        Ok(result?)
    }

    pub fn delivery(&self, id: &str) -> Result<Option<Delivery>> {
        Ok(self.queue.delivery(id)?)
    }

    pub fn status(&self) -> Result<Status> {
        Ok(self.queue.status()?)
    }
}

type PluginSources = BTreeMap<String, Option<PathBuf>>;
type Loopback = Option<SocketAddrV4>;

pub mod recovery;
