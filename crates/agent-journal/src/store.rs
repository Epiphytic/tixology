use std::path::Path;

use rusqlite::{Connection, ErrorCode, Transaction};

pub type Result<T> = std::result::Result<T, JournalError>;

#[derive(Debug)]
pub enum JournalError {
    Busy,
    InvalidPath,
    AlreadyExists,
    Missing,
    InvalidDatabase,
    InstanceMismatch,
    Rollback,
    Limit,
    Sqlite(rusqlite::Error),
    Io(std::io::Error),
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl std::error::Error for JournalError {}

impl From<rusqlite::Error> for JournalError {
    fn from(error: rusqlite::Error) -> Self {
        match error.sqlite_error_code() {
            Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) => Self::Busy,
            _ => Self::Sqlite(error),
        }
    }
}

impl From<std::io::Error> for JournalError {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error)
    }
}

pub struct Journal {
    pub(crate) conn: Connection,
}

impl Journal {
    pub fn create(_path: &Path, _instance_id: &str, _generation: u64) -> Result<Self> {
        Err(JournalError::InvalidDatabase)
    }

    pub fn open(
        _path: &Path,
        _instance_id: &str,
        _minimum_generation: u64,
        _minimum_watermark: u64,
    ) -> Result<Self> {
        Err(JournalError::InvalidDatabase)
    }
}

pub(crate) fn generation(_tx: &Transaction<'_>) -> Result<u64> {
    Err(JournalError::InvalidDatabase)
}

pub(crate) fn bump_watermark(_tx: &Transaction<'_>) -> Result<u64> {
    Err(JournalError::InvalidDatabase)
}
