use std::time::Duration;

use tixology_agent_adapters as queue;
use tixology_agent_transport as engine;

use crate::{Loopback, PluginSources};

pub(crate) struct NativeTransport {
    sources: PluginSources,
    loopback: Loopback,
    session: Option<engine::Session>,
    pub(crate) observer: Option<engine::Observer>,
    pub(crate) journal: Option<crate::recovery::Journal>,
}

impl NativeTransport {
    pub fn new(sources: PluginSources, loopback: Loopback) -> Self {
        Self {
            sources,
            loopback,
            session: None,
            observer: None,
            journal: None,
        }
    }

    pub(crate) fn has_process(&self) -> bool {
        self.session.is_some()
    }

    pub(crate) fn drain(&mut self) -> crate::Result<()> {
        self.session
            .take()
            .ok_or(crate::Error::Recovery)?
            .drain()
            .map_err(|_| crate::Error::Recovery)
    }

    pub fn stop(&mut self) {
        if let Some(session) = self.session.take() {
            let _ = session.stop();
        }
    }
}

fn error(error: engine::Error) -> queue::TransportError {
    match error {
        engine::Error::Unsupported => queue::TransportError::Unsupported,
        _ => queue::TransportError::Uncertain,
    }
}

impl queue::Transport for NativeTransport {
    fn start(
        &mut self,
        pin: &queue::Launch,
    ) -> Result<queue::StartupReceipt, queue::TransportError> {
        if self.session.is_some() || self.sources.keys().ne(pin.plugins.iter()) {
            return Err(queue::TransportError::Uncertain);
        }
        let launch = engine::Launch {
            engine: match pin.engine {
                queue::Engine::Codex => engine::Engine::Codex,
                queue::Engine::Sol => engine::Engine::Sol,
                queue::Engine::Claude => engine::Engine::Claude,
                queue::Engine::OpenCode => engine::Engine::OpenCode,
            },
            executable: pin.executable.clone(),
            worktree: pin.worktree.clone(),
            home: pin.home.clone(),
            model: pin.model.clone(),
            plugins: self
                .sources
                .iter()
                .map(|(id, source)| engine::Plugin {
                    id: id.clone(),
                    source: source.clone(),
                })
                .collect(),
            loopback: self.loopback,
            startup_timeout: Duration::from_millis(pin.startup_timeout_ms),
            turn_timeout: Duration::from_millis(pin.turn_timeout_ms),
        };
        if let Some(journal) = &mut self.journal {
            journal
                .starting()
                .map_err(|_| queue::TransportError::Uncertain)?;
        }
        let session = match self.observer.take() {
            Some(observer) => engine::Session::start_observed(&launch, observer),
            None => engine::Session::start(&launch),
        }
        .map_err(error)?;
        if let Some(journal) = &mut self.journal {
            let identity = session.process_identity().map_err(error)?;
            journal
                .identify(identity)
                .map_err(|_| queue::TransportError::Uncertain)?;
        }
        let actual = session.startup();
        let receipt = queue::StartupReceipt {
            engine: match actual.engine {
                engine::Engine::Codex => queue::Engine::Codex,
                engine::Engine::Sol => queue::Engine::Sol,
                engine::Engine::Claude => queue::Engine::Claude,
                engine::Engine::OpenCode => queue::Engine::OpenCode,
            },
            session_id: actual.session_id.clone(),
            home: actual.home.clone(),
            model: actual.model.clone(),
            plugins: actual.plugins.clone(),
        };
        self.session = Some(session);
        Ok(receipt)
    }

    fn submit(&mut self, input: &str) -> Result<queue::Accepted, queue::TransportError> {
        let accepted = self
            .session
            .as_mut()
            .ok_or(queue::TransportError::Uncertain)?
            .submit(input)
            .map_err(error)?;
        Ok(queue::Accepted {
            session_id: accepted.session_id,
            turn_id: accepted.turn_id,
        })
    }

    fn wait(
        &mut self,
        accepted: &queue::Accepted,
    ) -> Result<queue::Completed, queue::TransportError> {
        let done = self
            .session
            .as_mut()
            .ok_or(queue::TransportError::Uncertain)?
            .wait(&engine::Accepted {
                session_id: accepted.session_id.clone(),
                turn_id: accepted.turn_id.clone(),
            })
            .map_err(error)?;
        Ok(queue::Completed {
            session_id: done.session_id,
            turn_id: done.turn_id,
            outcome: match done.outcome {
                engine::TurnOutcome::Succeeded => queue::TurnOutcome::Succeeded,
                engine::TurnOutcome::Failed => queue::TurnOutcome::Failed,
                engine::TurnOutcome::Interrupted => queue::TurnOutcome::Interrupted,
            },
        })
    }
}
