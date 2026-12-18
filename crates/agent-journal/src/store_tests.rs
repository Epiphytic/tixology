use super::*;

#[test]
fn inspection_preserves_other_sqlite_connection_locks() {
    const CHILD_DB: &str = "TIX_TEST_JOURNAL_LOCK_DB";
    if let Some(path) = std::env::var_os(CHILD_DB) {
        use std::os::fd::AsRawFd;
        let file = File::open(path).unwrap();
        // Probe SQLite's shared-reader lock range from a different process.
        // F_GETLK only reports locks held by another process.
        let mut probe: libc::flock = unsafe { std::mem::zeroed() };
        probe.l_type = i16::try_from(i64::from(libc::F_WRLCK)).unwrap();
        probe.l_whence = i16::try_from(libc::SEEK_SET).unwrap();
        probe.l_start = 0x4000_0002;
        probe.l_len = 510;
        let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) };
        assert_eq!(result, 0);
        assert_eq!(i64::from(probe.l_type), i64::from(libc::F_RDLCK));
        return;
    }
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = directory.path().canonicalize().unwrap().join("journal");
    let mut journal = Journal::create(&path, "authority", 1).unwrap();
    let tx = journal.conn.transaction().unwrap();
    assert_eq!(generation(&tx).unwrap(), 1);
    crate::inspect_journal(&path, "authority", 1, 0).unwrap();
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::tests::inspection_preserves_other_sqlite_connection_locks",
        ])
        .env(CHILD_DB, &path)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

#[test]
fn write_contention_maps_to_busy_and_counter_advances_only_with_commit() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = directory.path().join("journal");
    drop(Journal::create(&path, "authority", 2).unwrap());
    let backup = directory.path().join("old-backup");
    fs::copy(&path, &backup).unwrap();
    let mut first = Journal::open(&path, "authority", 2, 0).unwrap();
    let mut second = Journal::open(&path, "authority", 2, 0).unwrap();
    let transaction = first
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(generation(&transaction).unwrap(), 2);
    assert_eq!(bump_watermark(&transaction).unwrap(), 1);
    let error = second
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap_err();
    assert!(matches!(JournalError::from(error), JournalError::Busy));
    assert_eq!(second.watermark().unwrap(), 0);
    transaction.rollback().unwrap();
    let transaction = second
        .conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .unwrap();
    assert_eq!(bump_watermark(&transaction).unwrap(), 1);
    transaction.commit().unwrap();
    let floor = first.watermark().unwrap();
    assert_eq!(floor, 1);
    assert!(matches!(
        Journal::open(&backup, "authority", 2, floor),
        Err(JournalError::Rollback)
    ));
    assert_eq!(
        Journal::open(&path, "authority", 2, 1)
            .unwrap()
            .watermark()
            .unwrap(),
        1
    );
}

#[test]
fn reopen_cannot_take_a_rollback_reader_lock_during_creation() {
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = directory.path().join("journal");

    let mut competing_reader = None;
    let created = Journal::initialize(&path, "authority", 1, |canonical_path| {
        // Pause the creator just after the schema transaction commits.
        // Mirror open's preflight and first database read, holding the read
        // transaction long enough to exercise a concurrent mode change.
        if check_application_marker(canonical_path).is_ok() {
            let conn = connect(canonical_path, OpenFlags::SQLITE_OPEN_READ_WRITE).unwrap();
            conn.execute_batch("BEGIN").unwrap();
            assert_eq!(read_generation(&conn).unwrap(), 1);
            competing_reader = Some(conn);
        }
    });
    assert!(
        created.is_ok(),
        "creator must finish while reopen probes the database: {:?}",
        created.err()
    );
    assert!(competing_reader.is_none());
    Journal::open(&path, "authority", 1, 0).unwrap();
}

#[test]
fn completed_create_survives_exit_without_sqlite_close() {
    const CHILD_DB: &str = "TIX_TEST_CRASH_AFTER_CREATE";
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let _journal = Journal::create(Path::new(&path), "authority", 4).unwrap();
        // Exit without running Connection's destructor or its close checkpoint.
        std::process::exit(59);
    }
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = directory.path().join("journal");
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::tests::completed_create_survives_exit_without_sqlite_close",
        ])
        .env(CHILD_DB, &path)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(59),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let journal = Journal::open(&path, "authority", 4, 0).unwrap();
    assert_eq!(journal.generation().unwrap(), 4);
    assert_eq!(journal.watermark().unwrap(), 0);
}

#[test]
fn exit_before_checkpoint_leaves_unpublished_journal_untouched() {
    const CHILD_DB: &str = "TIX_TEST_CRASH_BEFORE_FIRST_CHECKPOINT";
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let _result =
            Journal::initialize(Path::new(&path), "authority", 4, |_| std::process::exit(60));
        panic!("creation skipped the fault injection");
    }
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = directory.path().join("journal");
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::tests::exit_before_checkpoint_leaves_unpublished_journal_untouched",
        ])
        .env(CHILD_DB, &path)
        .output()
        .unwrap();
    assert_eq!(
        result.status.code(),
        Some(60),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let wal = directory.path().join("journal-wal");
    let original = (fs::read(&path).unwrap(), fs::read(&wal).unwrap());
    assert!(matches!(
        Journal::open(&path, "authority", 4, 0),
        Err(JournalError::InvalidDatabase)
    ));
    assert!(matches!(
        Journal::create(&path, "authority", 4),
        Err(JournalError::AlreadyExists)
    ));
    assert_eq!(
        (fs::read(&path).unwrap(), fs::read(&wal).unwrap()),
        original
    );
}

#[test]
fn offline_inspection_reads_crash_wal_without_changing_durable_bytes() {
    const CHILD_DB: &str = "TIX_TEST_INSPECTION_DB";
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let path = Path::new(&path);
        let mut journal = Journal::create(path, "inspection-test", 3).unwrap();
        let transaction = journal.conn.transaction().unwrap();
        assert_eq!(bump_watermark(&transaction).unwrap(), 1);
        transaction.commit().unwrap();
        std::process::exit(89);
    }

    use crate::inspect_journal;
    let directory = tempfile::tempdir().unwrap();
    fs::set_permissions(
        directory.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let path = directory.path().join("journal");
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::tests::offline_inspection_reads_crash_wal_without_changing_durable_bytes",
        ])
        .env(CHILD_DB, &path)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(89));

    // A restored offline journal can have committed WAL with no shared index.
    fs::remove_file(directory.path().join("journal-shm")).unwrap();
    let database_before = fs::read(&path).unwrap();
    let wal = directory.path().join("journal-wal");
    let wal_before = fs::read(&wal).unwrap();
    assert!(!wal_before.is_empty());

    let report = inspect_journal(&path, "inspection-test", 3, 1).unwrap();
    assert_eq!(report.schema_version, 1);
    assert_eq!(report.generation, 3);
    assert_eq!(report.watermark, 1);
    assert_eq!(report.pending_effects, 0);
    assert_eq!(report.held_effects, 0);
    assert_eq!(report.pending_deliveries, 0);
    assert_eq!(report.held_deliveries, 0);
    assert!(matches!(
        inspect_journal(&path, "foreign", 3, 1),
        Err(JournalError::InstanceMismatch)
    ));
    assert!(matches!(
        inspect_journal(&path, "inspection-test", 3, 2),
        Err(JournalError::Rollback)
    ));
    assert_eq!(fs::read(&path).unwrap(), database_before);
    assert_eq!(fs::read(&wal).unwrap(), wal_before);
}
