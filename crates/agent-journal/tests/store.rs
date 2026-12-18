use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
};

use rusqlite::{Connection, TransactionBehavior};
use tixology_agent_journal::{Journal, JournalError};

fn set_mode(path: &std::path::Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn private_dir() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    set_mode(directory.path(), 0o700);
    directory
}

#[test]
fn create_is_exclusive_and_reopen_checks_identity_and_floors() {
    let directory = private_dir();
    let path = directory.path().join("journal.sqlite3");
    assert!(matches!(
        Journal::open(&path, "authority", 1, 0),
        Err(JournalError::Missing)
    ));
    drop(Journal::create(&path, "authority", 2).unwrap());
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(matches!(
        Journal::create(&path, "authority", 2),
        Err(JournalError::AlreadyExists)
    ));
    assert!(matches!(
        Journal::open(&path, "foreign", 2, 0),
        Err(JournalError::InstanceMismatch)
    ));
    assert!(matches!(
        Journal::open(&path, "authority", 3, 0),
        Err(JournalError::Rollback)
    ));
    assert!(matches!(
        Journal::open(&path, "authority", 2, 1),
        Err(JournalError::Rollback)
    ));
    Journal::open(&path, "authority", 2, 0).unwrap();
}

#[test]
fn rejected_files_remain_unchanged_and_never_gain_sidecars() {
    let directory = private_dir();
    for (name, bytes) in [("empty", b"".as_slice()), ("invalid", b"not a database")] {
        let path = directory.path().join(name);
        fs::write(&path, bytes).unwrap();
        set_mode(&path, 0o600);
        assert!(matches!(
            Journal::open(&path, "authority", 1, 0),
            Err(JournalError::InvalidDatabase)
        ));
        assert!(matches!(
            Journal::create(&path, "authority", 1),
            Err(JournalError::AlreadyExists)
        ));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    let foreign = directory.path().join("foreign");
    Connection::open(&foreign)
        .unwrap()
        .execute_batch("CREATE TABLE foreign_data (data TEXT)")
        .unwrap();
    set_mode(&foreign, 0o600);
    let original = fs::read(&foreign).unwrap();
    assert!(matches!(
        Journal::open(&foreign, "authority", 1, 0),
        Err(JournalError::InvalidDatabase)
    ));
    assert_eq!(fs::read(&foreign).unwrap(), original);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 3);
}

#[test]
fn refuses_symlinks_hardlinks_and_shared_permissions() {
    let directory = private_dir();
    let path = directory.path().join("journal.sqlite3");
    drop(Journal::create(&path, "authority", 1).unwrap());
    let alias = directory.path().join("alias");
    symlink(&path, &alias).unwrap();
    assert!(matches!(
        Journal::open(&alias, "authority", 1, 0),
        Err(JournalError::InvalidPath)
    ));
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&path, &alias).unwrap();
    assert!(matches!(
        Journal::open(&path, "authority", 1, 0),
        Err(JournalError::InvalidPath)
    ));
    fs::remove_file(&alias).unwrap();

    for suffix in ["-wal", "-shm", "-journal"] {
        let sidecar = directory.path().join(format!("journal.sqlite3{suffix}"));
        if sidecar.exists() {
            fs::remove_file(&sidecar).unwrap();
        }
        symlink(&alias, &sidecar).unwrap();
        assert!(matches!(
            Journal::open(&path, "authority", 1, 0),
            Err(JournalError::InvalidPath)
        ));
        assert!(!alias.exists());
        fs::remove_file(sidecar).unwrap();
    }

    set_mode(&path, 0o644);
    assert!(matches!(
        Journal::open(&path, "authority", 1, 0),
        Err(JournalError::InvalidPath)
    ));
    set_mode(&path, 0o600);
    set_mode(directory.path(), 0o750);
    assert!(matches!(
        Journal::open(&path, "authority", 1, 0),
        Err(JournalError::InvalidPath)
    ));
}

#[test]
fn unexpected_database_schema_is_preserved() {
    let directory = private_dir();
    let path = directory.path().join("journal.sqlite3");
    drop(Journal::create(&path, "authority", 1).unwrap());
    let connection = Connection::open(&path).unwrap();
    connection
        .execute_batch("CREATE TABLE extra (value TEXT)")
        .unwrap();
    drop(connection);
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        Journal::open(&path, "authority", 1, 0),
        Err(JournalError::InvalidDatabase)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
}

#[test]
fn simultaneous_creates_leave_one_intact_journal() {
    let directory = private_dir();
    let path = directory.path().join("journal.sqlite3");
    let barrier = std::sync::Barrier::new(2);
    let (first, second) = std::thread::scope(|scope| {
        let create = || {
            barrier.wait();
            Journal::create(&path, "authority", 1).map(drop)
        };
        let second = scope.spawn(create);
        (create(), second.join().unwrap())
    });
    assert!(matches!(
        (first, second),
        (Ok(()), Err(JournalError::AlreadyExists)) | (Err(JournalError::AlreadyExists), Ok(()))
    ));
    Journal::open(&path, "authority", 1, 0).unwrap();
}

#[test]
fn concurrent_connection_can_open_while_writer_holds_reservation() {
    let directory = private_dir();
    let path = directory.path().join("journal.sqlite3");
    drop(Journal::create(&path, "authority", 1).unwrap());
    let mut blocker = Connection::open(&path).unwrap();
    let lock = blocker
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    Journal::open(&path, "authority", 1, 0).unwrap();
    drop(lock);
    Journal::open(&path, "authority", 1, 0).unwrap();
}

#[test]
fn exclusive_create_does_not_adopt_orphan_sidecars() {
    let directory = private_dir();
    let path = directory.path().join("journal");
    let sidecar = directory.path().join("journal-wal");
    fs::write(&sidecar, b"old write-ahead log").unwrap();
    set_mode(&sidecar, 0o600);
    assert!(matches!(
        Journal::create(&path, "authority", 1),
        Err(JournalError::InvalidPath)
    ));
    assert!(!path.exists());
    assert_eq!(fs::read(sidecar).unwrap(), b"old write-ahead log");
}
