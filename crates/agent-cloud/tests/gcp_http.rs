use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    time::{Duration, Instant},
};
use tixology_agent_cloud::gcp::{
    ComputeTransport,
    http::{GcloudTransport, probe_inventory},
};

struct Inventory(VecDeque<(String, Value)>);

impl ComputeTransport for Inventory {
    fn project(&self) -> &str {
        "reviewed-project"
    }

    fn get(&mut self, path: &str, _: Instant) -> Option<Value> {
        let (expected, response) = self.0.pop_front().unwrap();
        assert_eq!(path, expected);
        Some(response)
    }

    fn insert(&mut self, _: &str, _: &Value, _: Instant) -> Option<Value> {
        panic!("inventory must be read-only")
    }
}

#[test]
fn validates_project_and_insert_scope() {
    assert!(GcloudTransport::read_only("project/other").is_none());
    assert!(
        GcloudTransport::reviewed_insert(
            "reviewed-project",
            "../other",
            "runner@reviewed-project.iam.gserviceaccount.com"
        )
        .is_none()
    );
    let mut transport = GcloudTransport::read_only("reviewed-project").unwrap();
    let deadline = Instant::now() + Duration::from_secs(1);
    assert!(transport.get("//example.com/instances", deadline).is_none());
    assert!(
        transport
            .insert(
                "zones/us-central1-a/instances?requestId=00000000-0000-0000-0000-000000000001",
                &json!({}),
                deadline
            )
            .is_none()
    );
}

#[test]
fn paginates_inventory_and_rejects_incomplete_scope() {
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut inventory = Inventory(VecDeque::from([
        (
            "zones/us-central1-a/instances".into(),
            json!({"items": [{"name": "external"}], "nextPageToken": "next+/="}),
        ),
        (
            "zones/us-central1-a/instances?pageToken=next%2B%2F%3D".into(),
            json!({"items": []}),
        ),
    ]));
    assert_eq!(
        probe_inventory(&mut inventory, Some("us-central1-a"), deadline)
            .unwrap()
            .instances,
        1
    );
    let mut inventory = Inventory(VecDeque::from([(
        "aggregated/instances?returnPartialSuccess=true".into(),
        json!({"items": {"zones/us-central1-a":{"warning": {"code": "UNREACHABLE"}}}}),
    )]));
    assert!(probe_inventory(&mut inventory, None, deadline).is_none());
}

#[test]
fn probe_subprocesses_bound_output_and_keep_credentials_in_the_pipe() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    let directory = tempfile::tempdir().unwrap();
    let script = |name, body: &str| {
        let path = directory.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    script("gcloud", "printf '%s\\n' 'private-bearer-token'");
    script(
        "curl",
        r#"
case "$*" in *private-bearer-token*) exit 1;; esac
[ "$1" = --disable ] || exit 1
IFS= read -r header
[ "$header" = 'header = "Authorization: Bearer private-bearer-token"' ] || exit 1
if IFS= read -r extra; then exit 1; fi
printf '%s' '{"items":[{"labels":{"tix-managed":"true"}}]}200'
"#,
    );
    let probe = || {
        Command::new(env!("CARGO_BIN_EXE_tix-gcp"))
            .env("PATH", directory.path())
            .args([
                "probe",
                "--project",
                "reviewed-project",
                "--zone",
                "us-central1-a",
            ])
            .output()
            .unwrap()
    };
    let result = probe();
    assert!(result.status.success());
    assert_eq!(result.stdout, b"instances=1 managed_instances=1\n");
    assert!(result.stderr.is_empty());

    script("curl", "printf '{}'\nprintf '302'");
    let result = probe();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());

    script(
        "gcloud",
        "printf 'private-bearer-token\\n' >&2\nexec /usr/bin/yes private-bearer-token",
    );
    let result = probe();
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("private-bearer-token"));
}
