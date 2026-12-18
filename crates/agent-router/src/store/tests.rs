use std::fs::OpenOptions;
use std::os::unix::fs::OpenOptionsExt;
use std::process::Command;

use crate::RoutingContext;

use super::*;

fn private_directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn pin() -> Pin {
    let public_key = tixology_identity::public_key(&format!("{:064x}", 1)).unwrap();
    Pin {
        project: "fleet".into(),
        task: "task".into(),
        reader: public_key.clone(),
        publisher: public_key,
        generation: 1,
        selector: RoutingContext {
            role: "worker".into(),
            project: "fleet".into(),
            workflow: None,
            task: "task".into(),
            supervisor: None,
            lifecycle: "ready".into(),
        },
    }
}

#[test]
fn process_exit_before_publish_can_retry_initialization() {
    const CHILD_DB: &str = "TIX_ROUTER_TEST_INTERRUPTED_INIT";
    if let Some(path) = std::env::var_os(CHILD_DB) {
        let _ = Router::create_with(Path::new(&path), &pin(), || std::process::exit(31));
        panic!("child did not reach the crash point");
    }
    let dir = private_directory();
    let path = dir.path().join("router.sqlite");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "store::tests::process_exit_before_publish_can_retry_initialization",
        ])
        .env(CHILD_DB, &path)
        .output()
        .unwrap();
    assert_eq!(status.status.code(), Some(31), "{status:?}");
    assert!(!path.exists());
    Router::create(&path, &pin()).unwrap();
    let router = Router::open(&path, &pin()).unwrap();
    assert_eq!(router.status().unwrap().sequence, 0);
    assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
}

#[test]
fn publishing_does_not_replace_foreign_database() {
    let dir = private_directory();
    let path = dir.path().join("router.sqlite");
    let created = Router::create_with(&path, &pin(), || {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .expect("target should be free before publication");
        Ok(())
    });
    assert!(matches!(created, Err(Error::Invalid)));
    assert_eq!(fs::read(&path).unwrap(), b"");
    assert!(matches!(Router::create(&path, &pin()), Err(Error::Invalid)));
    assert!(matches!(Router::open(&path, &pin()), Err(Error::Invalid)));
    assert_eq!(fs::read(path).unwrap(), b"");
}
