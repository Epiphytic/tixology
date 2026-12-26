pub mod agent_doctor;
pub mod ci_listener;
pub mod ci_review;
mod daemon;
pub mod daemon_cli;
pub mod detached_integrator;
mod files;
pub mod fleet_orchestrator;
pub mod lifecycle;
pub mod manager;
mod protocol;
pub mod push_pr_broker;
pub mod recovery;
mod recovery_guard;
pub mod release_agent;
pub mod review_fix;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

use tixology_agent_upgrade::RECOVERY_FORMAT;

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
