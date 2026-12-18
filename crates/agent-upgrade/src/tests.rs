use super::*;
use sha2::{Digest, Sha256};
use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;

const PRIOR: &[u8] = b"prior executable";
const NEXT: &[u8] = b"candidate executable";

struct Fixture {
    _dir: tempfile::TempDir,
    daemon: PathBuf,
    candidate: PathBuf,
    upgrade: Upgrade,
}

impl Fixture {
    fn new() -> Self {
        let home = std::env::var_os("HOME").expect("test requires a private home");
        let dir = tempfile::Builder::new()
            .permissions(Permissions::from_mode(0o700))
            .tempdir_in(home)
            .unwrap();
        let real_dir = dir.path().canonicalize().unwrap();
        let daemon = real_dir.join("tix-agentd");
        let candidate = real_dir.join("download");
        executable(&daemon, PRIOR);
        fs::write(&candidate, NEXT).unwrap();
        let upgrade = Upgrade::new(&daemon).unwrap();
        Self {
            _dir: dir,
            daemon,
            candidate,
            upgrade,
        }
    }

    fn install(&self) -> io::Result<()> {
        self.upgrade
            .install(&self.candidate, &digest(NEXT), RECOVERY_FORMAT, probe)
    }

    fn phase(&self) -> Phase {
        self.upgrade.status().unwrap().unwrap().phase
    }
}

fn executable(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn probe(path: &Path) -> io::Result<u32> {
    assert!(
        [PRIOR, NEXT, b"next upgrade", b"broken"].contains(&fs::read(path).unwrap().as_slice())
    );
    Ok(1)
}

#[test]
fn check_candidate_copy_before_probe_and_restore_prior_after_verification() {
    let f = Fixture::new();
    assert!(f.upgrade.status().unwrap().is_none());
    f.upgrade
        .install(&f.candidate, &digest(NEXT), 1, |path| {
            assert_ne!(path, f.candidate);
            assert_ne!(path, f.daemon);
            assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o500);
            probe(path)
        })
        .unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
    assert_eq!(fs::metadata(&f.daemon).unwrap().mode() & 0o777, 0o500);
    assert_eq!(
        fs::metadata(&f.upgrade.state_dir).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(f.upgrade.state_dir.join("state.json"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(f.upgrade.backup(&digest(PRIOR)))
            .unwrap()
            .mode()
            & 0o777,
        0o500
    );
    assert_eq!(f.phase(), Phase::Swapped);
    f.upgrade.verify().unwrap();
    assert_eq!(f.phase(), Phase::Verified);
    f.upgrade.rollback(1).unwrap();
    f.upgrade.rollback(1).unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
    assert_eq!(f.phase(), Phase::RolledBack);
}

#[test]
fn wrong_digest_never_reaches_probe_and_leaves_no_active_state() {
    let f = Fixture::new();
    let err = f
        .upgrade
        .install(&f.candidate, &digest(PRIOR), 1, |_| {
            panic!("unverified install ran a probe")
        })
        .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
    assert!(f.upgrade.status().unwrap().is_none());
    assert_eq!(f.daemon.parent().unwrap().read_dir().unwrap().count(), 2);
}

#[test]
fn rejects_unsafe_destination_and_ancestor_paths() {
    let f = Fixture::new();
    let alias = f.daemon.with_file_name("alias");
    symlink(&f.daemon, &alias).unwrap();
    assert!(Upgrade::new(&alias).is_err());
    let base = f.daemon.parent().unwrap();
    let subdir = base.join("unsafe");
    fs::DirBuilder::new().mode(0o700).create(&subdir).unwrap();
    fs::set_permissions(&subdir, Permissions::from_mode(0o775)).unwrap();
    let daemon = subdir.join("tix-agentd");
    executable(&daemon, PRIOR);
    assert!(Upgrade::new(&daemon).is_err());
    fs::set_permissions(&f.daemon, Permissions::from_mode(0o722)).unwrap();
    assert!(Upgrade::new(&f.daemon).is_err());
}

#[test]
fn rejects_incompatible_candidate_and_prevents_rollback_below_advanced_floor() {
    let f = Fixture::new();
    assert!(
        f.upgrade
            .install(&f.candidate, &digest(NEXT), 2, probe)
            .is_err()
    );
    f.upgrade
        .install(&f.candidate, &digest(NEXT), 2, |path| {
            let bytes = fs::read(path)?;
            Ok(if bytes == NEXT { 2 } else { 1 })
        })
        .unwrap();
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(f.phase(), Phase::Swapped);
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
}

#[test]
fn preserves_foreign_executable_on_verify_and_rollback() {
    let f = Fixture::new();
    f.install().unwrap();
    let foreign = f.daemon.with_file_name("foreign");
    executable(&foreign, b"foreign");
    fs::rename(foreign, &f.daemon).unwrap();
    assert!(f.upgrade.verify().is_err());
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(fs::read(&f.daemon).unwrap(), b"foreign");
}

#[test]
fn permits_second_verified_upgrade_and_rollback_to_immediately_prior() {
    let f = Fixture::new();
    f.install().unwrap();
    f.upgrade.verify().unwrap();
    fs::write(&f.candidate, b"next upgrade").unwrap();
    f.upgrade
        .install(&f.candidate, &digest(b"next upgrade"), 1, probe)
        .unwrap();
    f.upgrade.rollback(1).unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
}

fn interrupt(expected: Point) -> impl FnMut(Point) -> io::Result<()> {
    move |point| {
        if point == expected {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(())
    }
}

#[test]
fn resumes_durable_stage_and_both_unrecorded_renames() {
    let f = Fixture::new();
    for point in [Point::StageRecorded, Point::CandidateRenamed] {
        let upgrade = Upgrade::new(&f.daemon).unwrap();
        assert_eq!(
            upgrade
                .install_with(
                    &f.candidate,
                    &digest(NEXT),
                    1,
                    PriorCheck::Probe,
                    probe,
                    interrupt(point)
                )
                .unwrap_err()
                .kind(),
            io::ErrorKind::Interrupted
        );
        assert_eq!(f.phase(), Phase::Staged);
    }
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
    assert_eq!(
        Upgrade::new(&f.daemon)
            .unwrap()
            .rollback_with(1, interrupt(Point::PriorRenamed))
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert_eq!(f.phase(), Phase::RollingBack);
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
    Upgrade::new(&f.daemon).unwrap().rollback(1).unwrap();
    assert_eq!(f.phase(), Phase::RolledBack);
    assert!(
        !f.daemon.parent().unwrap().read_dir().unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(STAGE_PREFIX)
        })
    );
}

#[test]
fn rejects_corrupted_backup_and_keeps_candidate() {
    let f = Fixture::new();
    f.install().unwrap();
    let backup = f.upgrade.backup(&digest(PRIOR));
    fs::set_permissions(&backup, Permissions::from_mode(0o700)).unwrap();
    fs::write(&backup, b"tampered").unwrap();
    fs::set_permissions(&backup, Permissions::from_mode(0o500)).unwrap();
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
}

#[test]
fn cancels_staged_install_and_keeps_foreign_staging_file() {
    let f = Fixture::new();
    assert!(
        f.upgrade
            .install_with(
                &f.candidate,
                &digest(NEXT),
                1,
                PriorCheck::Probe,
                probe,
                interrupt(Point::StageRecorded)
            )
            .is_err()
    );
    let state = f.upgrade.load().unwrap().unwrap();
    let stage = f.upgrade.stage(&state).unwrap();
    let foreign = f.daemon.with_file_name("foreign");
    executable(&foreign, b"foreign");
    fs::rename(foreign, &stage).unwrap();
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(f.phase(), Phase::Staged);
    assert_eq!(fs::read(&stage).unwrap(), b"foreign");

    executable(&stage, NEXT);
    fs::set_permissions(&stage, Permissions::from_mode(0o500)).unwrap();
    f.upgrade.rollback(1).unwrap();
    assert_eq!(f.phase(), Phase::RolledBack);
    assert!(!stage.exists());
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
}

#[test]
fn records_new_floor_from_rejected_retry_and_blocks_verification() {
    let f = Fixture::new();
    f.install().unwrap();
    assert!(
        f.upgrade
            .install(&f.candidate, &digest(NEXT), 2, |_| {
                panic!("retry probed already recorded executable")
            })
            .is_err()
    );
    let state = f.upgrade.status().unwrap().unwrap();
    assert_eq!(state.format_floor, 2);
    assert!(f.upgrade.verify().is_err());
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
}

#[test]
fn staged_probes_can_execute_read_only_copies() {
    let f = Fixture::new();
    let prior = b"#!/bin/sh\nprintf '1\\n'\n";
    let candidate = b"#!/bin/sh\nprintf '2\\n'\n";
    executable(&f.daemon, prior);
    fs::write(&f.candidate, candidate).unwrap();
    f.upgrade
        .install(&f.candidate, &digest(candidate), 1, |path| {
            let out = std::process::Command::new(path)
                .arg("--recovery-format")
                .env_clear()
                .current_dir(f.daemon.parent().unwrap())
                .output()?;
            assert!(out.status.success());
            Ok(std::str::from_utf8(&out.stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap())
        })
        .unwrap();
    let status = f.upgrade.status().unwrap().unwrap();
    assert_eq!(status.prior_format, Some(1));
    assert_eq!(status.candidate_format, 2);
}

#[test]
fn rescues_truncated_daemon_and_preserves_unverified_prior_bytes() {
    let f = Fixture::new();
    executable(&f.daemon, b"");
    let mut normal_probes = 0;
    assert!(
        f.upgrade
            .install(&f.candidate, &digest(NEXT), 1, |path| {
                normal_probes += 1;
                if fs::read(path)?.is_empty() {
                    return Err(io::ErrorKind::Unsupported.into());
                }
                Ok(1)
            })
            .is_err()
    );
    assert_eq!(normal_probes, 2);
    assert_eq!(fs::read(&f.daemon).unwrap(), b"");
    assert!(f.upgrade.status().unwrap().is_none());

    let mut rescue_probes = 0;
    f.upgrade
        .install_without_rollback(&f.candidate, &digest(NEXT), 1, |path| {
            rescue_probes += 1;
            assert_eq!(fs::read(path)?, NEXT);
            Ok(1)
        })
        .unwrap();
    assert_eq!(rescue_probes, 1);
    let backup = f.upgrade.backup(&digest(b""));
    assert_eq!(fs::read(&backup).unwrap(), b"");
    let status = Upgrade::new(&f.daemon).unwrap().status().unwrap().unwrap();
    assert_eq!(status.prior_format, None);
    assert_eq!(status.prior_sha256, digest(b""));
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
    f.upgrade.verify().unwrap();

    fs::write(&f.candidate, b"next upgrade").unwrap();
    f.upgrade
        .install(&f.candidate, &digest(b"next upgrade"), 1, probe)
        .unwrap();
    f.upgrade.rollback(1).unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
    assert_eq!(fs::read(&backup).unwrap(), b"");
}

#[test]
fn rejects_unverified_or_incompatible_rescue_candidate() {
    let f = Fixture::new();
    assert!(
        f.upgrade
            .install_without_rollback(&f.candidate, &digest(PRIOR), 1, |_| {
                panic!("probe received unverified bytes")
            })
            .is_err()
    );
    let incompatible = f
        .upgrade
        .install_without_rollback(&f.candidate, &digest(NEXT), 2, |path| {
            assert_eq!(fs::read(path)?, NEXT);
            Ok(1)
        })
        .unwrap_err();
    assert!(incompatible.to_string().contains("below required format"));
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
    assert!(f.upgrade.status().unwrap().is_none());
}

#[test]
fn rescues_again_after_unverified_candidate_fails_health_check() {
    let f = Fixture::new();
    f.upgrade
        .install_without_rollback(&f.candidate, &digest(NEXT), 1, |path| {
            assert_eq!(fs::read(path)?, NEXT);
            Ok(1)
        })
        .unwrap();
    assert_eq!(f.phase(), Phase::Swapped);
    fs::write(&f.candidate, b"next upgrade").unwrap();
    let expected = digest(b"next upgrade");
    assert!(
        f.upgrade
            .install(&f.candidate, &expected, 1, |_| {
                panic!("normal install bypassed unverified upgrade")
            })
            .is_err()
    );
    f.upgrade
        .install_without_rollback(&f.candidate, &expected, 1, |path| {
            assert_eq!(fs::read(path)?, b"next upgrade");
            Ok(1)
        })
        .unwrap();
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(fs::read(f.upgrade.backup(&digest(PRIOR))).unwrap(), PRIOR);
    assert_eq!(fs::read(f.upgrade.backup(&digest(NEXT))).unwrap(), NEXT);
    f.upgrade.verify().unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), b"next upgrade");
}

#[test]
fn rescue_retry_requires_opt_in_and_checks_installed_digest() {
    let f = Fixture::new();
    assert_eq!(
        f.upgrade
            .install_with(
                &f.candidate,
                &digest(NEXT),
                1,
                PriorCheck::Skip,
                |path| {
                    assert_eq!(fs::read(path)?, NEXT);
                    Ok(1)
                },
                interrupt(Point::StageRecorded),
            )
            .unwrap_err()
            .kind(),
        io::ErrorKind::Interrupted
    );
    assert!(
        f.upgrade
            .install(&f.candidate, &digest(NEXT), 1, |_| {
                panic!("probe of already staged candidate")
            })
            .is_err()
    );
    assert!(f.upgrade.rollback(1).is_err());
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);

    f.upgrade
        .install_without_rollback(&f.candidate, &digest(NEXT), 1, |_| {
            panic!("probe of already staged candidate")
        })
        .unwrap();
    let foreign = f.daemon.with_file_name("foreign");
    executable(&foreign, b"foreign");
    fs::rename(foreign, &f.daemon).unwrap();
    fs::write(&f.candidate, b"next upgrade").unwrap();
    assert!(
        f.upgrade
            .install_without_rollback(&f.candidate, &digest(b"next upgrade"), 1, |_| {
                panic!("probe with foreign installed executable")
            })
            .is_err()
    );
    assert_eq!(fs::read(&f.daemon).unwrap(), b"foreign");
    assert_eq!(fs::read(f.upgrade.backup(&digest(PRIOR))).unwrap(), PRIOR);
}

#[test]
#[ignore = "profiles a representative release executable size"]
fn profile_32_mib_upgrade_and_rollback() {
    use std::time::{Duration, Instant};
    const SIZE: usize = 32 * 1024 * 1024;
    let prior = vec![0x11; SIZE];
    let candidate = vec![0x22; SIZE];
    let expected = digest(&candidate);
    let mut installs = Vec::<Duration>::new();
    let mut rollbacks = Vec::<Duration>::new();
    for _ in 0..5 {
        let f = Fixture::new();
        executable(&f.daemon, &prior);
        fs::write(&f.candidate, &candidate).unwrap();
        let now = Instant::now();
        f.upgrade
            .install_supervised(&f.candidate, &expected, 1, |_| Ok(1))
            .unwrap();
        installs.push(now.elapsed());
        let now = Instant::now();
        f.upgrade.rollback(1).unwrap();
        rollbacks.push(now.elapsed());
    }
    installs.sort();
    rollbacks.sort();
    eprintln!(
        "{SIZE} bytes per executable, 5 runs: install median {:?}, range {:?}–{:?}; rollback median {:?}, range {:?}–{:?}",
        installs[2], installs[0], installs[4], rollbacks[2], rollbacks[0], rollbacks[4],
    );
}

#[test]
fn rescue_cannot_discard_an_unverified_normal_upgrade_rollback() {
    let f = Fixture::new();
    f.install().unwrap();
    let original = f.upgrade.status().unwrap().unwrap();
    let rescue = b"different rescue candidate";
    fs::write(&f.candidate, rescue).unwrap();
    assert!(
        f.upgrade
            .install_without_rollback(&f.candidate, &digest(rescue), 1, |_| Ok(1))
            .is_err()
    );
    assert_eq!(f.upgrade.status().unwrap().unwrap(), original);
    assert_eq!(fs::read(&f.daemon).unwrap(), NEXT);
    f.upgrade.rollback(1).unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
}

#[test]
fn supervised_install_requires_compatible_prior_and_never_resumes_an_interruption() {
    let f = Fixture::new();
    let checked = |path: &Path| Ok(if fs::read(path)? == NEXT { 2 } else { 1 });
    assert!(
        f.upgrade
            .install_supervised(&f.candidate, &digest(NEXT), 2, checked)
            .is_err()
    );
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
    assert!(f.upgrade.status().unwrap().is_none());

    f.upgrade
        .install_supervised(&f.candidate, &digest(NEXT), 1, checked)
        .unwrap();
    assert_eq!(f.phase(), Phase::Swapped);
    assert!(
        f.upgrade
            .install_supervised(&f.candidate, &digest(NEXT), 1, |_| {
                panic!("interrupted candidate must require explicit recovery")
            })
            .is_err()
    );
    f.upgrade.rollback(1).unwrap();
    assert_eq!(fs::read(&f.daemon).unwrap(), PRIOR);
}
