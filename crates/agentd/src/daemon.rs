use std::{
    collections::BTreeMap,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use tokio::{
    net::UnixListener,
    signal::unix::{SignalKind, signal},
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};

use crate::{
    Result,
    files::{Config, Desired, Root, SocketPath, valid_id},
    protocol::{self, AgentStatus, CONTROL_TIMEOUT, MAX_CLIENTS, Reply, Request, Status},
};

const AGENT_MAILBOX: usize = 4;

struct Agent {
    notify: mpsc::Sender<oneshot::Sender<()>>,
    events: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Agent {
    fn spawn() -> Self {
        let (notify, mut inbox) = mpsc::channel::<oneshot::Sender<()>>(AGENT_MAILBOX);
        let events = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&events);
        let task = tokio::spawn(async move {
            while let Some(received) = inbox.recv().await {
                let _ = count.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
                    current.checked_add(1)
                });
                let _ = received.send(());
            }
        });
        Self {
            notify,
            events,
            task,
        }
    }

    async fn signal(&self) -> Result<()> {
        let (ack, completion) = oneshot::channel();
        self.notify
            .try_send(ack)
            .map_err(|_| "agent mailbox is unavailable")?;
        timeout(CONTROL_TIMEOUT, completion).await??;
        Ok(())
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Default)]
struct Supervisor {
    agents: BTreeMap<String, Agent>,
    revision: u64,
}

impl Supervisor {
    fn apply(&mut self, desired: Desired) {
        let mut previous = std::mem::take(&mut self.agents);
        self.agents = desired
            .config
            .agents
            .into_iter()
            .map(|agent| {
                let listener = previous.remove(&agent.id).unwrap_or_else(Agent::spawn);
                (agent.id, listener)
            })
            .collect();
        self.revision = desired.revision;
    }

    fn status(&self) -> Status {
        Status {
            pid: std::process::id(),
            revision: self.revision,
            agents: self
                .agents
                .iter()
                .map(|(id, agent)| AgentStatus {
                    id: id.clone(),
                    events: agent.events.load(Ordering::Relaxed),
                })
                .collect(),
        }
    }

    async fn notify(&self, id: &str) -> Result<()> {
        if !valid_id(id) {
            return Err("invalid agent ID".into());
        }
        self.agents.get(id).ok_or("unknown agent")?.signal().await
    }

    fn prepare_reload(&self, root: &Root) -> Result<Desired> {
        let config: Config = root.config()?;
        let revision = self
            .revision
            .checked_add(1)
            .ok_or("configuration revision exhausted")?;
        Ok(Desired { revision, config })
    }
}

pub async fn run(root: &Root) -> Result<()> {
    let _lock = root.lock()?;
    let path = root.socket();
    SocketPath::remove_stale(&path).await?;
    let desired = root.desired()?;
    let mut supervisor = Supervisor::default();
    supervisor.apply(desired);
    let mut term = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let listener = UnixListener::bind(&path)?;
    let socket = SocketPath::secure(path)?;

    let (send, mut receive) = mpsc::channel::<protocol::Command>(MAX_CLIENTS);
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = interrupt.recv() => break,
            _ = clients.join_next(), if !clients.is_empty() => {}
            connection = listener.accept(), if clients.len() < MAX_CLIENTS => {
                let (stream, _) = connection?;
                clients.spawn(protocol::serve(stream, send.clone()));
            }
            Some(command) = receive.recv() => {
                let result = match command.request {
                    Request::Stop => {
                        let _ = command.respond.send(Reply::Success(supervisor.status()));
                        break;
                    }
                    Request::Status => Ok(()),
                    Request::Notify { id } => supervisor.notify(&id).await,
                    Request::Reload => match supervisor.prepare_reload(root) {
                        Ok(desired) => {
                            // A storage error can include an uncertain rename.
                            // Stop and let the next startup read durable state.
                            root.persist(&desired)?;
                            supervisor.apply(desired);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    },
                };
                let reply = match result {
                    Ok(()) => Reply::Success(supervisor.status()),
                    Err(error) => Reply::Error { error: error.to_string() },
                };
                let _ = command.respond.send(reply);
            }
        }
    }
    drop(listener);
    drop(socket);
    drop(receive);
    drop(send);
    let _ = timeout(CONTROL_TIMEOUT, async {
        while clients.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}
