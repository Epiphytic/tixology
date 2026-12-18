mod daemon;
pub mod daemon_cli;
mod files;
mod lifecycle;
mod manager;
mod protocol;
pub mod recovery;
mod recovery_guard;

type Error = Box<dyn std::error::Error + Send + Sync>;
type Result<T> = std::result::Result<T, Error>;

const RECOVERY_FORMAT: u32 = 1;

fn runtime() -> Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
