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

#[test]
fn help_needs_no_credentials() {
    use std::process::Command;

    for args in [&["--help"][..], &["probe", "--help"][..]] {
        let result = Command::new(env!("CARGO_BIN_EXE_tix-gcp"))
            .env("PATH", "")
            .args(args)
            .output()
            .unwrap();
        assert!(result.status.success());
        let help = String::from_utf8(result.stdout).unwrap();
        assert!(help.contains("read-only"));
        assert!(help.contains("tix-managed=true"));
        assert!(result.stderr.is_empty());
    }
}

#[test]
fn reviewed_insert_uses_only_the_pinned_scope_and_impersonated_account() {
    use std::{fs, os::unix::fs::PermissionsExt, process::Command};

    let directory = tempfile::tempdir().unwrap();
    let script = |name, body: &str| {
        let path = directory.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    };
    script(
        "gcloud",
        r#"
[ "$*" = 'auth print-access-token --quiet --impersonate-service-account=runner@reviewed-project.iam.gserviceaccount.com' ] || exit 1
[ -z "$CLOUDSDK_AUTH_ACCESS_TOKEN" ] && [ -z "$CLOUDSDK_AUTH_ACCESS_TOKEN_FILE" ] || exit 1
printf 'auth\n' >> "$TIX_GCP_TEST_LOG"
[ -z "$TIX_GCP_TEST_AUTH_FAIL" ] || exit 1
printf 'scoped-test-token\n'
"#,
    );
    script(
        "curl",
        r#"
case "$*" in *scoped-test-token*) exit 1;; esac
[ "$1" = --disable ] || exit 1
for arg; do :; done
IFS= read -r header
[ "$header" = 'header = "Authorization: Bearer scoped-test-token"' ] || exit 1
case "$arg" in
    'https://compute.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-v20260101')
        if IFS= read -r extra; then exit 1; fi
        printf 'image\n' >> "$TIX_GCP_TEST_LOG"
        ;;
    'https://compute.googleapis.com/compute/v1/projects/reviewed-project/zones/us-central1-a/instances/instance-one')
        if IFS= read -r extra; then exit 1; fi
        printf 'get\n' >> "$TIX_GCP_TEST_LOG"
        ;;
    'https://compute.googleapis.com/compute/v1/projects/reviewed-project/zones/us-central1-a/instances?requestId=00000000-0000-0000-0000-000000000001')
        IFS= read -r content_type
        IFS= read -r data
        [ "$content_type" = 'header = "Content-Type: application/json"' ] || exit 1
        [ "$data" = 'data-binary = "{\"metadata\":{\"note\":\"a \\\"quote\\\"\"}}"' ] || exit 1
        if IFS= read -r extra; then exit 1; fi
        printf 'insert\n' >> "$TIX_GCP_TEST_LOG"
        ;;
    *) exit 1;;
esac
printf '{}200'
"#,
    );
    let log = directory.path().join("log");
    let result = Command::new(std::env::current_exe().unwrap())
        .env("PATH", directory.path())
        .env("TIX_GCP_TEST_LOG", &log)
        .env("TIX_GCP_TEST_CHILD", "1")
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "unscoped-test-token")
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "unscoped-test-file")
        .args(["--exact", "reviewed_insert_child", "--ignored"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(
        fs::read_to_string(&log).unwrap(),
        "auth\nget\nauth\nimage\nauth\ninsert\n"
    );

    fs::remove_file(&log).unwrap();
    let result = Command::new(std::env::current_exe().unwrap())
        .env("PATH", directory.path())
        .env("TIX_GCP_TEST_LOG", &log)
        .env("TIX_GCP_TEST_CHILD", "1")
        .env("TIX_GCP_TEST_AUTH_FAIL", "1")
        .args(["--exact", "reviewed_insert_child", "--ignored"])
        .output()
        .unwrap();
    assert!(result.status.success());
    assert_eq!(fs::read_to_string(&log).unwrap(), "auth\nauth\nauth\n");
}

#[test]
#[ignore = "invoked in isolation by the reviewed insertion test"]
fn reviewed_insert_child() {
    if std::env::var_os("TIX_GCP_TEST_CHILD").is_none() {
        return;
    }
    let mut transport = GcloudTransport::reviewed_insert(
        "reviewed-project",
        "us-central1-a",
        "runner@reviewed-project.iam.gserviceaccount.com",
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    let body = json!({"metadata": {"note": "a \"quote\""}});
    let get = "zones/us-central1-a/instances/instance-one";
    let insert = "zones/us-central1-a/instances?requestId=00000000-0000-0000-0000-000000000001";
    assert!(
        transport
            .get(&get.replace("central1-a", "central1-b"), deadline)
            .is_none()
    );
    assert!(
        transport
            .insert(&insert.replace("central1-a", "central1-b"), &body, deadline)
            .is_none()
    );
    let expected = std::env::var_os("TIX_GCP_TEST_AUTH_FAIL")
        .is_none()
        .then(|| json!({}));
    assert_eq!(transport.get(get, deadline), expected);
    assert_eq!(
        transport.get(
            "public/debian-cloud/global/images/debian-12-v20260101",
            deadline
        ),
        expected
    );
    for path in [
        "public/other/global/images/debian-12",
        "public/debian-cloud/global/images/../debian-12",
        "public/debian-cloud/global/images/debian-12?x=1",
    ] {
        assert!(transport.get(path, deadline).is_none());
        assert!(transport.insert(path, &body, deadline).is_none());
    }
    assert_eq!(transport.insert(insert, &body, deadline), expected);
}
