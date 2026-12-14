use std::{
    env, process, thread,
    time::{Duration, Instant},
};

use super::*;

const TEST_ROOT: &str = "TIX_REHEARSAL_TEST_ROOT";
const TEST_MODE: &str = "TIX_REHEARSAL_TEST_MODE";

fn candidate(root: &Path, gate: bool) -> Qualified {
    resolution::qualify(
        &root.join(format!("candidate-{gate}.json")),
        &root.join(format!("candidate-{gate}.lock")),
    )
    .unwrap()
}

fn pause(root: &Path) -> ! {
    fs::write(root.join("ready"), b"reached interruption point").unwrap();
    loop {
        thread::park();
    }
}

#[test]
fn interrupted_rehearsal_install_recovers_exact_prior_lock() {
    if let Some(root) = env::var_os(TEST_ROOT) {
        let root = PathBuf::from(root);
        let mode = env::var(TEST_MODE).unwrap();
        let bundle = candidate(&root, true);
        update(
            &root.join(REHEARSAL_DIR),
            1,
            |state| state.install(bundle),
            || {
                if mode == "staged" {
                    pause(&root);
                }
            },
        )
        .unwrap();
        assert_eq!(mode, "committed");
        pause(&root);
    }

    for mode in ["staged", "committed"] {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let directory = root.join(REHEARSAL_DIR);
        let baseline = resolution::test_candidate(root, false);
        let baseline_lock = baseline.lock.clone();
        let baseline_digest = baseline.lock_digest.clone();
        let successor = resolution::test_candidate(root, true).lock_digest;
        update(&directory, 0, |state| state.install(baseline), || {}).unwrap();
        update(&directory, 1, |state| state.pin("existing"), || {}).unwrap();
        let prior = fs::read(directory.join(STATE)).unwrap();
        let user_file = directory.join(format!("{STAGE_PREFIX}personal-notes"));
        fs::write(&user_file, b"preserve this file").unwrap();

        let mut child = process::Command::new(env::current_exe().unwrap())
            .args(["--exact", "workflow_catalog::rehearsal::tests::interrupted_rehearsal_install_recovers_exact_prior_lock"])
            .env(TEST_ROOT, root)
            .env(TEST_MODE, mode)
            .spawn().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while !root.join("ready").exists() && Instant::now() < deadline {
            assert!(
                child.try_wait().unwrap().is_none(),
                "child did not stage lock"
            );
            thread::sleep(Duration::from_millis(5));
        }
        let reached = root.join("ready").exists();
        let competing =
            (mode == "staged" && reached).then(|| update(&directory, 1, State::rollback, || {}));
        child.kill().unwrap();
        assert!(!child.wait().unwrap().success());
        assert!(reached, "failed to hit interruption point");
        if let Some(result) = competing {
            assert!(
                result.is_err(),
                "another process acquired the rehearsal write lock"
            );
            assert!(
                fs::read_dir(&directory)
                    .unwrap()
                    .any(|entry| is_stage(&entry.unwrap().file_name()))
            );
        }

        let observed = State::read(&directory).unwrap();
        assert_eq!(observed.pins["existing"].lock_digest, baseline_digest);
        assert_eq!(observed.versions[&baseline_digest].lock, baseline_lock);
        let expected = if mode == "staged" {
            assert_eq!(fs::read(directory.join(STATE)).unwrap(), prior);
            assert_eq!(observed.active.as_deref(), Some(baseline_digest.as_str()));
            1
        } else {
            assert_eq!(observed.active.as_deref(), Some(successor.as_str()));
            2
        };
        assert_eq!(observed.generation, expected);
        let replay = candidate(root, true);
        let active = update(&directory, expected, |state| state.install(replay), || {}).unwrap();
        assert_eq!(active.generation, 2);
        assert_eq!(active.active.as_deref(), Some(successor.as_str()));
        let rolled_back = update(&directory, 2, State::rollback, || {}).unwrap();
        assert_eq!(rolled_back.generation, 3);
        assert_eq!(
            rolled_back.active.as_deref(),
            Some(baseline_digest.as_str())
        );
        assert_eq!(rolled_back.pins["existing"].generation, 1);
        assert_eq!(rolled_back.versions[&baseline_digest].lock, baseline_lock);
        assert_eq!(fs::read(&user_file).unwrap(), b"preserve this file");
        let staged_files: Vec<_> = fs::read_dir(&directory)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.file_name()
                    .unwrap()
                    .to_string_lossy()
                    .starts_with(STAGE_PREFIX)
            })
            .collect();
        assert_eq!(staged_files, [user_file]);
    }
}

#[cfg(unix)]
#[test]
fn releasing_rehearsal_lock_with_a_shared_open_description() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join(STATE);
    let lock_path = path.with_extension("json.lock");
    let acquire = || lock_for_write(directory.path(), &path, &lock_path);
    let guard = RehearsalLock(acquire().unwrap());

    // A duplicated descriptor retains the same open file description as an
    // inherited descriptor between a concurrent fork and its exec.
    let inherited = guard.0.try_clone().unwrap();
    assert!(acquire().is_err(), "another writer acquired the live lock");
    drop(guard);
    assert!(acquire().is_ok(), "the inherited descriptor kept the lock");
    drop(inherited);
}
