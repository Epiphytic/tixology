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
fn all_zones_inventory_accepts_ai_and_standard_zones() {
    for scope in [
        "zones/us-central1-a",
        "zones/europe-west4-ai1a",
        "zones/us-south1-ai1b",
    ] {
        let mut inventory = Inventory(VecDeque::from([(
            "aggregated/instances?returnPartialSuccess=true".into(),
            json!({"items": { (scope): {"instances": [{"name": "external"}]} }}),
        )]));
        let report = probe_inventory(
            &mut inventory,
            None,
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap_or_else(|| panic!("valid scope rejected: {scope}"));
        assert_eq!(report.instances, 1);
        assert_eq!(report.managed_instances, 0);
    }
}

#[test]
fn all_zones_inventory_rejects_malformed_zone_suffixes() {
    for scope in [
        "zones/us-central1-ai",
        "zones/us-central1-ai1",
        "zones/us-central1-1a",
        "zones/us-central1-ab",
        "zones/us-central1-aia",
        "zones/us-central1-ai1ab",
    ] {
        let mut inventory = Inventory(VecDeque::from([(
            "aggregated/instances?returnPartialSuccess=true".into(),
            json!({"items": { (scope): {"instances": [{"name": "external"}]} }}),
        )]));
        assert!(
            probe_inventory(
                &mut inventory,
                None,
                Instant::now() + Duration::from_secs(1)
            )
            .is_none(),
            "invalid scope accepted: {scope}"
        );
    }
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

#[test]
fn disposable_transport_dispatches_the_real_adapter_payload_once() {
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
[ "$*" = 'auth print-access-token --quiet --account=owner@example.com' ] || exit 1
[ -z "$CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT" ] || exit 1
[ -z "$CLOUDSDK_AUTH_ACCESS_TOKEN" ] || exit 1
printf 'disposable-test-token\n'
"#,
    );
    script(
        "curl",
        r#"
for arg; do :; done
case "$arg" in
    'https://compute.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-v20260101')
        printf '%s' '{"id":"1234","diskSizeGb":"10","status":"READY","selfLink":"https://compute.googleapis.com/compute/v1/projects/debian-cloud/global/images/debian-12-v20260101"}200'
        ;;
    'https://compute.googleapis.com/compute/v1/projects/reviewed-project/zones/us-central1-a/instances?requestId='*)
        IFS= read -r header
        [ "$header" = 'header = "Authorization: Bearer disposable-test-token"' ] || exit 1
        IFS= read -r content_type
        [ "$content_type" = 'header = "Content-Type: application/json"' ] || exit 1
        IFS= read -r data
        case "$data" in *'block-project-ssh-keys'*'TRUE'*) ;; *) exit 1;; esac
        printf 'insert\n' >> "$TIX_GCP_TEST_LOG"
        printf '%s' '{"status":"PENDING"}200'
        ;;
    *) printf '%s' '{"items":[]}200';;
esac
"#,
    );
    let log = directory.path().join("log");
    let result = Command::new(std::env::current_exe().unwrap())
        .env("PATH", directory.path())
        .env("TIX_GCP_TEST_LOG", &log)
        .env("TIX_GCP_DISPOSABLE_CHILD", "1")
        .env("CLOUDSDK_AUTH_ACCESS_TOKEN", "unscoped-test-token")
        .env(
            "CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT",
            "other@example.com",
        )
        .args(["--exact", "real_adapter_child", "--ignored"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert_eq!(fs::read_to_string(log).unwrap_or_default(), "insert\n");
}

#[test]
#[ignore = "invoked in isolation using fake subprocesses"]
fn real_adapter_child() {
    use std::time::{SystemTime, UNIX_EPOCH};
    use tixology_agent_cloud::{CloudApi, Create, Definition, Placement, gcp::Compute};
    use tixology_agent_provider::Fence;

    if std::env::var_os("TIX_GCP_DISPOSABLE_CHILD").is_none() {
        return;
    }
    let now: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap();
    let definition = Definition {
        provider: "gcp".into(),
        account: "reviewed-project".into(),
        image: "1234".into(),
        region: "us-central1".into(),
        machines: [(1, "e2-micro".into())].into(),
        capabilities: [
            "gcp-zone-us-central1-a",
            "gcp-subnetwork-internal",
            "gcp-image-debian-12-v20260101",
            "gcp-debian-cloud",
        ]
        .map(str::to_string)
        .into(),
        unit_cost: 1,
        max_instance_cost: 1,
        max_total_cost: 1,
        max_concurrency: 1,
        provision_until_ms: now + 30_000,
        instance_expiry_ms: now + 60_000,
        resize: false,
    };
    let request = Create {
        owner: Fence {
            project: "local".into(),
            provider: "gcp".into(),
            generation: 1,
            shortage: "test".into(),
            token: [1; 32],
            definition: definition.digest().unwrap(),
            host_key: "test-host".into(),
        },
        placement: Placement {
            account: definition.account.clone(),
            image: definition.image.clone(),
            region: definition.region.clone(),
            machine: "e2-micro".into(),
            units: 1,
            expires_at_ms: definition.instance_expiry_ms,
        },
        token: "test-create".into(),
    };
    let transport =
        GcloudTransport::disposable_test(&definition.account, "us-central1-a", "owner@example.com")
            .unwrap();
    let mut compute = Compute::new(definition, "us-central1-a", "internal", transport).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    assert!(compute.create(&request, deadline).is_none());
    assert!(compute.create(&request, deadline).is_none());
}

#[test]
fn full_inventory_reports_only_managed_or_expected_numeric_ids() {
    use tixology_agent_cloud::gcp::http::{
        allowed_get, evaluate_inventory_pages, evaluate_inventory_snapshot_json,
        probe_full_inventory,
    };
    let zone = Some("us-central1-a");
    for path in [
        "zones/us-central1-a/disks",
        "zones/us-central1-a/disks?pageToken=next",
    ] {
        assert!(allowed_get(path, zone));
        assert!(!allowed_get(path, Some("us-central1-b")));
    }
    for path in [
        "aggregated/disks?returnPartialSuccess=true",
        "aggregated/disks?returnPartialSuccess=true&pageToken=next",
    ] {
        assert!(allowed_get(path, None));
        assert!(!allowed_get(path, zone));
    }
    let mut transport = Inventory(VecDeque::from([
        ("zones/us-central1-a/instances".into(), json!({"items":[]})),
        (
            "zones/us-central1-a/disks".into(),
            json!({"items":[], "nextPageToken":"next"}),
        ),
        (
            "zones/us-central1-a/disks?pageToken=next".into(),
            json!({"items":[]}),
        ),
    ]));
    assert!(
        probe_full_inventory(
            &mut transport,
            zone,
            &[],
            Instant::now() + Duration::from_secs(1)
        )
        .unwrap()
        .clean
    );
    let result = evaluate_inventory_snapshot_json(&json!({
        "instances":[
            {"id":"1","labels":{"tix-managed":"true"},"selfLink":"https://www.googleapis.com/compute/v1/projects/reviewed-project/zones/us-central1-a/instances/managed"},
            {"id":"2","name":"private-vm"}],
        "disks":[{"id":"3","labels":{"tix-managed":"true"}},
            {"id":"4","users":["https://www.googleapis.com/compute/v1/projects/reviewed-project/zones/us-central1-a/instances/managed"]},
            {"id":"5","name":"private-disk"}]
    }).to_string(), zone, &["2".into(), "5".into()]).unwrap();
    assert!(!result.clean);
    assert_eq!(result.leftover_managed_instance_ids, ["1"]);
    assert_eq!(result.leftover_managed_disk_ids, ["3", "4"]);
    assert_eq!(result.matched_expected_absent_ids, ["2", "5"]);
    assert!(!serde_json::to_string(&result).unwrap().contains("private-"));
    for pages in [
        vec![json!({"items":[],"nextPageToken":"next"})],
        vec![json!({"items":[],"unreachables":["zone"]})],
        vec![json!({"items":[],"error":{}})],
        vec![json!({"items":[],"warning":{"code":"UNREACHABLE"}})],
        vec![json!({"items":[],"nextPageToken":"next"}); 2],
    ] {
        assert!(evaluate_inventory_pages(&[json!({"items":[]})], &pages, zone, &[]).is_none());
    }
}

#[test]
fn inventory_snapshot_rejects_mismatched_project_or_zone_self_links() {
    use tixology_agent_cloud::gcp::http::{
        evaluate_inventory_snapshot_json, evaluate_inventory_snapshot_json_for_project,
    };

    let project = Some("reviewed-project");
    let zone = Some("us-central1-a");
    for collection in ["instances", "disks"] {
        for (link_project, link_zone) in [
            ("other-project", "us-central1-a"),
            ("reviewed-project", "us-west1-a"),
        ] {
            let mut snapshot = json!({"instances": [], "disks": []});
            snapshot[collection] = json!([{
                "id": "101",
                "selfLink": format!(
                    "https://www.googleapis.com/compute/v1/projects/{link_project}/zones/{link_zone}/{collection}/vm"
                ),
            }]);
            let raw = snapshot.to_string();
            assert!(
                evaluate_inventory_snapshot_json_for_project(&raw, project, zone, &[]).is_none(),
                "{raw}"
            );
            let all_zones = evaluate_inventory_snapshot_json_for_project(&raw, project, None, &[]);
            if Some(link_project) == project {
                assert!(all_zones.unwrap().clean, "{raw}");
                assert!(
                    evaluate_inventory_snapshot_json(&raw, zone, &[]).is_none(),
                    "{raw}"
                );
            } else {
                assert!(all_zones.is_none(), "{raw}");
            }
        }
    }

    let snapshot = json!({
        "project": project,
        "zone": zone,
        "instances": [],
        "disks": [],
    });
    assert!(
        evaluate_inventory_snapshot_json_for_project(&snapshot.to_string(), project, zone, &[])
            .unwrap()
            .clean
    );
    for (field, wrong) in [("project", "other-project"), ("zone", "us-west1-a")] {
        let mut mismatched = snapshot.clone();
        mismatched[field] = json!(wrong);
        assert!(
            evaluate_inventory_snapshot_json_for_project(
                &mismatched.to_string(),
                project,
                zone,
                &[]
            )
            .is_none(),
            "{mismatched}"
        );
    }
}

#[test]
fn inventory_snapshot_validates_page_self_link_scope_keys_and_all_zones() {
    use tixology_agent_cloud::gcp::http::{
        evaluate_inventory_snapshot_json_all_zones, evaluate_inventory_snapshot_json_for_project,
    };

    let project = Some("reviewed-project");
    let zone = Some("us-central1-a");
    for (page_key, collection) in [("instance_pages", "instances"), ("disk_pages", "disks")] {
        for (link_project, link_zone) in [
            ("other-project", "us-central1-a"),
            ("reviewed-project", "us-central1-b"),
        ] {
            let mut snapshot = json!({
                "instance_pages": [{"items": []}],
                "disk_pages": [{"items": []}],
            });
            snapshot[page_key][0]["selfLink"] = json!(format!(
                "https://www.googleapis.com/compute/v1/projects/{link_project}/zones/{link_zone}/{collection}"
            ));
            let raw = snapshot.to_string();
            assert!(
                evaluate_inventory_snapshot_json_for_project(&raw, project, zone, &[]).is_none(),
                "{raw}"
            );
        }
    }

    for instance_page in [
        json!({
            "selfLink": "https://www.googleapis.com/compute/v1/projects/other-project/aggregated/instances",
            "items": {},
        }),
        json!({"items": {"projects/other": {"instances": []}}}),
        json!({"items": {"regions/us-central1": {"instances": []}}}),
    ] {
        let raw = json!({
            "instance_pages": [instance_page],
            "disk_pages": [{"items": {}}],
        })
        .to_string();
        assert!(
            evaluate_inventory_snapshot_json_for_project(&raw, project, None, &[]).is_none(),
            "{raw}"
        );
    }

    for mut snapshot in [
        json!({"instance_pages": [{"items": {}}], "disk_pages": [{"items": {}}]}),
        json!({"instances": [], "disks": []}),
    ] {
        snapshot["zone"] = json!("us-central1-a");
        assert!(
            evaluate_inventory_snapshot_json_all_zones(&snapshot.to_string(), project, &[])
                .is_none(),
            "{snapshot}"
        );
    }
}

#[test]
fn all_zones_inventory_accepts_unmanaged_regional_persistent_disks() {
    use tixology_agent_cloud::gcp::http::{
        evaluate_inventory_snapshot_json_all_zones, evaluate_inventory_snapshot_json_for_project,
        probe_full_inventory,
    };

    let project = Some("reviewed-project");
    let zone = Some("us-central1-a");
    let disk = json!({
        "id": "42",
        "name": "regional-data",
        "selfLink": "https://www.googleapis.com/compute/v1/projects/reviewed-project/regions/us-central1/disks/regional-data",
        "region": "https://www.googleapis.com/compute/v1/projects/reviewed-project/regions/us-central1",
    });
    let instances = json!({"items": {}});
    let disks = json!({"items": {"regions/us-central1": {"disks": [&disk]}}});
    let mut transport = Inventory(VecDeque::from([
        (
            "aggregated/instances?returnPartialSuccess=true".into(),
            instances.clone(),
        ),
        (
            "aggregated/disks?returnPartialSuccess=true".into(),
            disks.clone(),
        ),
    ]));
    let live = probe_full_inventory(
        &mut transport,
        None,
        &[],
        Instant::now() + Duration::from_secs(1),
    )
    .expect("complete all-zones scan with a regional disk");
    assert!(transport.0.is_empty());

    let snapshot = json!({"instance_pages": [instances], "disk_pages": [disks]});
    let offline = evaluate_inventory_snapshot_json_all_zones(&snapshot.to_string(), project, &[])
        .expect("complete all-zones snapshot with a regional disk");
    for report in [live, offline] {
        assert_eq!(report.disks, 1);
        assert_eq!(report.managed_disks, 0);
        assert!(report.clean);
    }

    for (field, wrong_link) in [
        (
            "selfLink",
            "https://www.googleapis.com/compute/v1/projects/other-project/regions/us-central1/disks/regional-data",
        ),
        (
            "region",
            "https://www.googleapis.com/compute/v1/projects/reviewed-project/regions/us-west1",
        ),
    ] {
        let mut invalid = snapshot.clone();
        invalid["disk_pages"][0]["items"]["regions/us-central1"]["disks"][0][field] =
            json!(wrong_link);
        assert!(
            evaluate_inventory_snapshot_json_all_zones(&invalid.to_string(), project, &[])
                .is_none(),
            "{field}"
        );
    }

    let mut pinned_transport = Inventory(VecDeque::from([
        ("zones/us-central1-a/instances".into(), json!({"items": []})),
        (
            "zones/us-central1-a/disks".into(),
            json!({"items": [&disk]}),
        ),
    ]));
    assert!(
        probe_full_inventory(
            &mut pinned_transport,
            zone,
            &[],
            Instant::now() + Duration::from_secs(1),
        )
        .is_none()
    );
    assert!(pinned_transport.0.is_empty());

    let pinned = json!({
        "instance_pages": [{"items": []}],
        "disk_pages": [{"items": [disk]}],
    });
    assert!(
        evaluate_inventory_snapshot_json_for_project(&pinned.to_string(), project, zone, &[])
            .is_none()
    );
}

#[test]
fn is_prod_project_id_catches_embedded_prod_tokens_without_false_positives() {
    use tixology_agent_cloud::gcp::metering::is_prod_project_id;

    for project in [
        "prj-prod1-core",
        "prodcore-app",
        "myprod-app",
        "prj-p-core",
        "prj-p1-core",
        "prj-prod-foo",
        "my-production-app",
        "myproduction1",
        "org-prd-1",
        "prd1-app",
        "myprd-app",
        "prod-uct",
        "prodtest-1",
    ] {
        assert!(is_prod_project_id(project), "{project}");
    }
    for project in [
        "prj-np-devex-backstage-z3brs",
        "badal-sandbox-309813",
        "reviewed-project",
        "tix-test-project",
        "dev-product-catalog",
        "dev-products-ui",
        "pro-dev-sandbox",
        "repro-dev-01",
    ] {
        assert!(!is_prod_project_id(project), "{project}");
    }
}

#[test]
fn billing_export_is_exact_fresh_attributed_and_capped() {
    use tixology_agent_cloud::gcp::metering::{
        MeterCheckOptions, MeterStatus, evaluate_bq_export_json, validate_bq_table_id,
    };
    let mut opts = MeterCheckOptions {
        expected_project: "reviewed-project".into(),
        expected_billing_account: Some("billing".into()),
        expected_currency: "USD".into(),
        spend_cap_micros: 300_001,
        max_lag_seconds: 14400,
        now_ms: 1_800_000_000_000,
    };
    let good = json!({"project":{"id":"reviewed-project"}, "billing_account_id":"billing",
        "currency":"USD","export_time":"1799999999.25","cost":"0.1000001",
        "credits":[{"amount":-0.01}],"labels":[{"key":"tix-managed","value":"true"}]});
    let mut other = good.clone();
    other["cost"] = json!(0.2);
    let result = evaluate_bq_export_json(&json!({"rows":[good,other]}).to_string(), &opts).unwrap();
    assert!(result.ok);
    assert_eq!(result.status, MeterStatus::Ok);
    assert_eq!(result.gross_cost_micros, 300_001);
    assert_eq!(result.managed_gross_micros, 300_001);
    assert_eq!(result.net_cost_micros, 280_001);
    assert_eq!(result.managed_row_count, 2);
    for (field, value, status) in [
        ("export_time", json!("1799982000"), MeterStatus::Stale),
        ("billing_account_id", json!("other"), MeterStatus::Mismatch),
        (
            "project",
            json!({"id":"other-project"}),
            MeterStatus::Mismatch,
        ),
        ("project", json!({"id":"prj-p-core"}), MeterStatus::Mismatch),
        ("currency", json!("EUR"), MeterStatus::Mismatch),
        ("cost", json!("1"), MeterStatus::CapExceeded),
    ] {
        let mut row = good.clone();
        row[field] = value;
        let result = evaluate_bq_export_json(&json!([row]).to_string(), &opts).unwrap();
        assert!(!result.ok);
        assert_eq!(result.status, status, "{field}");
    }
    assert_eq!(
        evaluate_bq_export_json("[]", &opts).unwrap().status,
        MeterStatus::NoData
    );
    opts.expected_project = "prj-prod-foo".into();
    let result = evaluate_bq_export_json(&json!([good]).to_string(), &opts).unwrap();
    assert_eq!(result.status, MeterStatus::Mismatch);
    assert!(result.errors.iter().any(|e| e.contains("prod")));
    assert!(validate_bq_table_id("badal-sandbox-309813.gcp_billing_test.gcp_billing_export_resource_v1_01DEF7_F9833E_AD765A").is_ok());
    for table in [
        "prj-p-core.data.table",
        "safe-project.data",
        "safe-project.data.table; SELECT 1",
    ] {
        assert!(validate_bq_table_id(table).is_err());
    }
}

#[test]
fn billing_timestamps_accept_supported_utc_and_epoch_encodings() {
    use tixology_agent_cloud::gcp::parse_utc_timestamp_ms;
    for timestamp in [
        "2027-01-15T08:00:00.125000Z",
        "2027-01-15 08:00:00.125 UTC",
        "2027-01-15T02:30:00.125-05:30",
        "2027-01-15T13:30:00.125+05:30",
        "2027-01-15 08:00:00.125+00",
        "2027-01-15 10:00:00.125+02",
        "2027-01-15T03:00:00.125-05",
        "1800000000.125",
        "1.800000000125e9",
    ] {
        assert_eq!(
            parse_utc_timestamp_ms(timestamp),
            Some(1_800_000_000_125),
            "{timestamp}"
        );
    }
    for timestamp in [
        "2027-02-29T08:00:00Z",
        "2027-01-15T08:00:00+25:00",
        "2027-01-15 08:00:00+24",
        "2027-01-15 08:00:00+25",
        "1800000000.",
        "NaN",
    ] {
        assert_eq!(parse_utc_timestamp_ms(timestamp), None, "{timestamp}");
    }
}

#[test]
fn inventory_flags_orphaned_tix_named_boot_disk_without_labels() {
    use tixology_agent_cloud::gcp::http::evaluate_inventory_snapshot_json;
    let orphan_name = format!("tix-{}", "a".repeat(59));
    let result = evaluate_inventory_snapshot_json(
        &json!({
            "instances": [],
            "disks": [
                {"id": "10", "name": orphan_name},
                {"id": "11", "name": "labeled-disk", "labels": {"tix-managed": "true"}},
                {"id": "12", "name": "tix-short"},
                {"id": "13", "name": "other-disk"}
            ]
        })
        .to_string(),
        Some("us-central1-a"),
        &[],
    )
    .unwrap();
    assert!(!result.clean);
    assert_eq!(result.instances, 0);
    assert_eq!(result.disks, 4);
    assert_eq!(result.managed_disks, 2);
    assert_eq!(result.leftover_managed_disk_ids, ["10", "11"]);
    let serialized = serde_json::to_string(&result).unwrap();
    assert!(!serialized.contains(&orphan_name));
    assert!(!serialized.contains("labeled-disk"));
    assert!(!serialized.contains("other-disk"));

    let clean = evaluate_inventory_snapshot_json(
        &json!({
            "instances": [],
            "disks": [
                {"id": "12", "name": "tix-short"},
                {"id": "13", "name": "other-disk"}
            ]
        })
        .to_string(),
        Some("us-central1-a"),
        &[],
    )
    .unwrap();
    assert!(clean.clean);
    assert_eq!(clean.managed_disks, 0);
}
