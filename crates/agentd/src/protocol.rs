use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{fs, time::Duration};
use tixology_agent_host::{AgentControl, AgentReport, Signed};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{mpsc, oneshot},
    time::timeout,
};

use crate::{
    Result,
    files::{Root, uid, verify_socket},
    lifecycle::LifecycleStatus,
};

pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(3);
pub const MAX_CLIENTS: usize = 32;
pub const MAX_SIGNED_INPUT: usize = 16 * 1024;
const MAX_REQUEST: usize = MAX_SIGNED_INPUT + 1024;
const MAX_REPLY: usize = 65_536;

#[derive(Deserialize, Serialize)]
#[serde(tag = "command", rename_all = "snake_case", from = "RequestFields")]
pub enum Request {
    Status,
    RecoveryStatus,
    RecoveryHealth,
    Reload,
    Notify {
        id: String,
    },
    LifecycleStatus {
        id: String,
    },
    LifecycleReport {
        signed: Box<Signed<AgentReport>>,
    },
    LifecycleControl {
        signed: Box<Signed<AgentControl>>,
    },
    CiListener {
        id: String,
        operation: crate::ci_listener::Operation,
    },
    FleetStatus,
    FleetDrain {
        reason: String,
        timeout_secs: u64,
    },
    FleetResume,
    FleetReconcile {
        envelope: Box<crate::fleet_orchestrator::SignedSnapshotEnvelope>,
        #[serde(default)]
        fallback_presets: Vec<String>,
        #[serde(default = "default_fleet_max_recovery")]
        max_recovery_attempts: u32,
    },
    DoctorStatus,
    DoctorTickTrigger {
        #[serde(default)]
        hourly: bool,
    },
    DoctorTick {
        input: Box<crate::agent_doctor::DoctorDiagnosisInput>,
    },
    Stop,
}

fn default_fleet_max_recovery() -> u32 {
    crate::fleet_orchestrator::DEFAULT_MAX_RECOVERY_ATTEMPTS
}

// Internally tagged unit variants ignore remaining fields in serde. Decode
// through struct variants so the empty commands also enforce their field set.
#[derive(Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
enum RequestFields {
    Status {},
    RecoveryStatus {},
    RecoveryHealth {},
    Reload {},
    Notify {
        id: String,
    },
    LifecycleStatus {
        id: String,
    },
    LifecycleReport {
        signed: Box<Signed<AgentReport>>,
    },
    LifecycleControl {
        signed: Box<Signed<AgentControl>>,
    },
    CiListener {
        id: String,
        operation: crate::ci_listener::Operation,
    },
    FleetStatus {},
    FleetDrain {
        reason: String,
        timeout_secs: u64,
    },
    FleetResume {},
    FleetReconcile {
        envelope: Box<crate::fleet_orchestrator::SignedSnapshotEnvelope>,
        #[serde(default)]
        fallback_presets: Vec<String>,
        #[serde(default = "default_fleet_max_recovery")]
        max_recovery_attempts: u32,
    },
    DoctorStatus {},
    DoctorTickTrigger {
        #[serde(default)]
        hourly: bool,
    },
    DoctorTick {
        input: Box<crate::agent_doctor::DoctorDiagnosisInput>,
    },
    Stop {},
}

impl From<RequestFields> for Request {
    fn from(value: RequestFields) -> Self {
        match value {
            RequestFields::Status {} => Self::Status,
            RequestFields::RecoveryStatus {} => Self::RecoveryStatus,
            RequestFields::RecoveryHealth {} => Self::RecoveryHealth,
            RequestFields::Reload {} => Self::Reload,
            RequestFields::Notify { id } => Self::Notify { id },
            RequestFields::LifecycleStatus { id } => Self::LifecycleStatus { id },
            RequestFields::LifecycleReport { signed } => Self::LifecycleReport { signed },
            RequestFields::LifecycleControl { signed } => Self::LifecycleControl { signed },
            RequestFields::CiListener { id, operation } => Self::CiListener { id, operation },
            RequestFields::FleetStatus {} => Self::FleetStatus,
            RequestFields::FleetDrain {
                reason,
                timeout_secs,
            } => Self::FleetDrain {
                reason,
                timeout_secs,
            },
            RequestFields::FleetResume {} => Self::FleetResume,
            RequestFields::FleetReconcile {
                envelope,
                fallback_presets,
                max_recovery_attempts,
            } => Self::FleetReconcile {
                envelope,
                fallback_presets,
                max_recovery_attempts,
            },
            RequestFields::DoctorStatus {} => Self::DoctorStatus,
            RequestFields::DoctorTickTrigger { hourly } => Self::DoctorTickTrigger { hourly },
            RequestFields::DoctorTick { input } => Self::DoctorTick { input },
            RequestFields::Stop {} => Self::Stop,
        }
    }
}

#[derive(Deserialize, Serialize)]
pub struct AgentStatus {
    pub id: String,
    pub events: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ci: Option<crate::ci_listener::Status>,
}

#[derive(Deserialize, Serialize)]
pub struct Status {
    pub pid: u32,
    #[serde(default)]
    pub paused: bool,
    pub revision: u64,
    pub agents: Vec<AgentStatus>,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
pub enum Reply {
    Success(Status),
    Lifecycle(Box<LifecycleStatus>),
    CiListener(crate::ci_listener::Status),
    Error { error: String },
    Fleet { fleet: serde_json::Value },
    Doctor { doctor: serde_json::Value },
}

impl Reply {
    pub fn lifecycle(status: LifecycleStatus) -> Self {
        Self::Lifecycle(Box::new(status))
    }
}

pub struct Command {
    pub request: Request,
    pub respond: oneshot::Sender<Reply>,
}

async fn read<T: DeserializeOwned>(stream: &mut UnixStream, max: usize) -> Result<T> {
    let bounded = stream.take((max + 1) as u64);
    let mut line = Vec::new();
    BufReader::new(bounded).read_until(b'\n', &mut line).await?;
    if line.len() > max || line.last() != Some(&b'\n') {
        return Err("invalid control frame".into());
    }
    Ok(serde_json::from_slice(&line)?)
}

async fn write(stream: &mut UnixStream, message: &impl Serialize, max: usize) -> Result<()> {
    let mut bytes = serde_json::to_vec(message)?;
    bytes.push(b'\n');
    if bytes.len() > max {
        return Err("control message exceeds frame limit".into());
    }
    stream.write_all(&bytes).await?;
    Ok(())
}

fn peer(stream: &UnixStream) -> Result<()> {
    if stream.peer_cred()?.uid() != uid() {
        return Err("control peer does not own this daemon".into());
    }
    Ok(())
}

pub async fn client(root: &Root, request: Request) -> Result<Reply> {
    match client_reply(root, request).await? {
        Reply::Error { error } => Err(error.into()),
        other => Ok(other),
    }
}

pub(crate) async fn client_reply(root: &Root, request: Request) -> Result<Reply> {
    let path = root.socket();
    verify_socket(&fs::symlink_metadata(&path)?)?;
    timeout(CONTROL_TIMEOUT, async {
        let mut stream = UnixStream::connect(path).await?;
        peer(&stream)?;
        write(&mut stream, &request, MAX_REQUEST).await?;
        read(&mut stream, MAX_REPLY).await
    })
    .await?
}

pub async fn serve(mut stream: UnixStream, send: mpsc::Sender<Command>) {
    if peer(&stream).is_err() {
        return;
    }
    let _ = timeout(CONTROL_TIMEOUT, async {
        let reply = match read(&mut stream, MAX_REQUEST).await {
            Ok(request) => {
                let (respond, reply) = oneshot::channel();
                if send.send(Command { request, respond }).await.is_err() {
                    return Ok::<_, crate::Error>(());
                }
                match reply.await {
                    Ok(reply) => reply,
                    Err(_) => return Ok(()),
                }
            }
            Err(_) => Reply::Error {
                error: "invalid control request".into(),
            },
        };
        write(&mut stream, &reply, MAX_REPLY).await
    })
    .await;
}
