//! Isolated ephemeral VM operations for the managed provider ledger.

mod adapter;
mod files;
mod lima;
mod model;

pub use adapter::LocalVm;
pub use lima::{Container, Lima, WarmAssignment, WarmIsolation, lima_vz_config};
pub use model::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Definition,
    Material,
}

impl std::fmt::Display for Error {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Definition => "invalid reviewed local VM definition",
            Self::Material => "local VM image or export failed verification",
        };
        output.write_str(message)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;
