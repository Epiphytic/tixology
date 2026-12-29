use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::{Command, Output},
    time::{SystemTime, UNIX_EPOCH},
};

use serde_json::{Value, json};
use tixology_agent_cloud::gcp::{format_utc_timestamp_ms, parse_utc_timestamp_ms};

const PROJECT: &str = "prj-np-devex-backstage-z3brs";
const BQ_TABLE: &str =
    "badal-sandbox-309813.gcp_billing_test.gcp_billing_export_resource_v1_01DEF7_F9833E_AD765A";
const FLAGS: &[&str] = &[
    "--subnetwork",
    "tix-dev-subnet",
    "--provisioning-sa",
    "tix-provisioner@prj-np-devex-backstage-z3brs.iam.gserviceaccount.com",
    "--spending-cap-micros",
    "1000",
    "--image-id",
    "1234",
    "--image-name",
    "reviewed-image",
];

struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Self {
        let fixture = Self(tempfile::tempdir().unwrap());
        fs::create_dir(fixture.0.path().join(".tixology")).unwrap();
        fixture.config(true, PROJECT, true);
        fixture
    }
    fn config(&self, enabled: bool, project: &str, zone: bool) {
        let zone = if zone { "zone = \"us-central1-a\"" } else { "" };
        fs::write(self.0.path().join(".tixology/config.toml"), format!(
            "schema_version = 1\n[clouds.gcp]\nenabled = {enabled}\nproject_id = \"{project}\"\nregion = \"us-central1\"\n{zone}\n"
        )).unwrap();
    }
    fn script(&self, name: &str, body: &str) {
        let path = self.0.path().join(name);
        fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fn invoke(&self, subcommand: &str, args: &[&str]) -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .current_dir(self.0.path())
            .env("PATH", self.0.path())
            .args(["cloud", subcommand, "--no-overlay", "--json"])
            .args(args)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-bearer"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-bearer"));
        output
    }
    fn run(&self, subcommand: &str, args: &[&str], success: bool) -> Value {
        let output = self.invoke(subcommand, args);
        assert_eq!(
            output.status.success(),
            success,
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).unwrap()
    }
    fn input(&self, value: Value) {
        fs::write(self.0.path().join("input.json"), value.to_string()).unwrap();
    }
}

#[test]
fn canary_preflight_and_plan_refuse_unsafe_config() {
    let fixture = Fixture::new();
    let digest = format!("sha256:{}", "a".repeat(64));
    let mut flags = FLAGS.to_vec();
    flags.extend(["--image-digest", &digest]);
    assert_eq!(fixture.run("preflight", &flags, true)["ok"], true);
    let mut plan_flags = flags.clone();
    plan_flags.extend(["--now-ms", "1800000000000"]);
    let plan = fixture.run("canary-plan", &plan_flags, true);
    assert!(plan["definition_digest"].is_string());
    assert_eq!(plan["instance_termination_action"], "DELETE");
    assert_eq!(plan["boot_disk_auto_delete"], true);
    assert_eq!(plan["service_accounts"], json!([]));
    assert_eq!(plan["stack_type"], "IPV4_ONLY");
    for (enabled, project, zone) in [
        (false, PROJECT, true),
        (true, "placeholder-project", true),
        (true, "prj-p-core", true),
        (true, PROJECT, false),
    ] {
        fixture.config(enabled, project, zone);
        fixture.run("preflight", &flags, false);
        fixture.run("canary-plan", &flags, false);
    }
    fixture.config(true, PROJECT, true);
    for missing in ["--subnetwork", "--spending-cap-micros"] {
        let incomplete: Vec<_> = flags
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|pair| pair[0] != missing)
            .flatten()
            .copied()
            .collect();
        fixture.run("preflight", &incomplete, false);
    }
    for (field, unsafe_value) in [
        ("--image-digest", "sha256:placeholder"),
        (
            "--provisioning-sa",
            "1234567890-compute@developer.gserviceaccount.com",
        ),
    ] {
        let mut unsafe_flags = flags.clone();
        unsafe_flags[flags.iter().position(|arg| *arg == field).unwrap() + 1] = unsafe_value;
        fixture.run("preflight", &unsafe_flags, false);
    }
    fs::remove_file(fixture.0.path().join(".tixology/config.toml")).unwrap();
    fixture.run("preflight", &flags, false);
}

#[test]
fn probe_and_live_inventory_use_only_fake_read_only_tools() {
    let fixture = Fixture::new();
    fixture.script(
        "gcloud",
        "printf '%s' called > called; printf '%s\\n' fixture-bearer",
    );
    fixture.script(
        "curl",
        r#"
case "$*" in *fixture-bearer*) exit 1;; esac
IFS= read -r line
[ "$line" = 'header = "Authorization: Bearer fixture-bearer"' ] || exit 1
if IFS= read -r extra; then exit 1; fi
printf '%s' '{"items":[]}200'
"#,
    );
    assert_eq!(fixture.run("probe", &[], true)["instances"], 0);
    assert_eq!(fixture.run("inventory", &[], true)["clean"], true);
    for (instances, disks, field, id) in [
        (
            r#"[{"id":"1","labels":{"tix-managed":"true"}}]"#,
            "[]",
            "leftover_managed_instance_ids",
            "1",
        ),
        (
            "[]",
            r#"[{"id":"2","labels":{"tix-managed":"true"}}]"#,
            "leftover_managed_disk_ids",
            "2",
        ),
        (
            "[]",
            r#"[{"id":"3","name":"private-disk"}]"#,
            "matched_expected_absent_ids",
            "3",
        ),
    ] {
        fixture.script(
            "curl",
            &format!(
                r#"
IFS= read -r header
[ "$header" = 'header = "Authorization: Bearer fixture-bearer"' ] || exit 1
case "$*" in
    */instances) printf '%s' '{{"items":{instances}}}200' ;;
    */disks) printf '%s' '{{"items":{disks}}}200' ;;
    *) exit 1 ;;
esac
"#
            ),
        );
        let report = fixture.run("inventory", &["--expect-absent-id", "3"], false);
        assert_eq!(report[field], json!([id]));
        assert!(!report.to_string().contains("private-disk"));
    }

    fs::remove_file(fixture.0.path().join("called")).unwrap();
    for (enabled, project) in [
        (false, PROJECT),
        (true, "placeholder-project"),
        (true, "prj-prod-foo"),
    ] {
        fixture.config(enabled, project, true);
        fixture.run("probe", &[], false);
        assert!(!fixture.0.path().join("called").exists());
    }
    fixture.config(true, PROJECT, true);
    fixture.script("curl", "printf '%s' '{\"items\":[]}302'");
    fixture.run("probe", &[], false);
    fixture.script(
        "curl",
        "printf '%s' '{\"items\":[],\"nextPageToken\":\"loop\"}200'",
    );
    fixture.run("probe", &[], false);
}

#[test]
fn offline_meter_and_inventory_report_failed_checks() {
    let fixture = Fixture::new();
    let flags = [
        "--input",
        "input.json",
        "--spending-cap-micros",
        "1000",
        "--now-ms",
        "1800000000000",
        "--max-lag-seconds",
        "14400",
        "--billing-account-id",
        "billing",
    ];
    let good = json!({"project":{"id":PROJECT},"billing_account_id":"billing","currency":"USD",
        "export_time":"1799999999","cost":"0.001"});
    fixture.input(json!([good]));
    fixture.run("meter-check", &flags, true);
    let mut unsafe_target = flags.to_vec();
    unsafe_target.extend(["--project", "prj-prod-foo"]);
    assert_eq!(
        fixture.run("meter-check", &unsafe_target, false)["code"],
        "prod_project_refused"
    );
    for (field, value, status) in [
        ("export_time", json!("1799982000"), "stale"),
        ("billing_account_id", json!("wrong"), "mismatch"),
        ("project", json!({"id":"prj-prod-foo"}), "mismatch"),
        ("cost", json!("0.0010001"), "cap_exceeded"),
    ] {
        let mut bad = good.clone();
        bad[field] = value;
        fixture.input(json!([bad]));
        assert_eq!(fixture.run("meter-check", &flags, false)["status"], status);
    }
    let orphan_name = format!("tix-{}", "b".repeat(59));
    for (instances, disks, clean) in [
        (json!([]), json!([]), true),
        (
            json!([{"id":"1","labels":{"tix-managed":"true"}}]),
            json!([]),
            false,
        ),
        (
            json!([]),
            json!([{"id":"2","labels":{"tix-managed":"true"}}]),
            false,
        ),
        (json!([]), json!([{"id":"3","name":"private-disk"}]), false),
        (json!([]), json!([{"id":"4","name":orphan_name}]), false),
    ] {
        fixture.input(json!({"instances":instances,"disks":disks}));
        let report = fixture.run(
            "inventory",
            &["--input", "input.json", "--expect-absent-id", "3"],
            clean,
        );
        assert_eq!(report["clean"], clean);
        assert!(!report.to_string().contains(&orphan_name));
    }
}

fn wall_clock_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis()
        .try_into()
        .unwrap()
}

fn utc(ms: u64) -> String {
    format_utc_timestamp_ms(ms).unwrap()
}

fn billing_row(export_time: &str) -> Value {
    json!([{"project_id": PROJECT, "billing_account_id": "billing", "currency": "USD",
        "export_time": export_time, "cost": "0.001"}])
}

fn fake_billing_query(fixture: &Fixture, export_time: &str) {
    fixture.script(
        "bq",
        &format!(
            r#"
printf '%s\n' "$@" > bq-called
printf '%s\n' bq >> requests
case "$*" in
    *--project_id=badal-sandbox-309813*--use_legacy_sql=false*--maximum_bytes_billed=*'--parameter=project:STRING:{PROJECT}'*"FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E*SZ', export_time) AS export_time"*) ;;
    *) exit 1 ;;
esac
case "$*" in
    *"CAST(export_time AS STRING)"*) exit 1 ;;
esac
case "$*" in
    *'_PARTITIONTIME >= TIMESTAMP_SUB(TIMESTAMP_TRUNC(@since_utc, DAY), INTERVAL 1 DAY)'*) ;;
    *) exit 1 ;;
esac
printf '%s' '{}'
"#,
            billing_row(export_time)
        ),
    );
}

fn queried_since_ms(fixture: &Fixture) -> u64 {
    let args = fs::read_to_string(fixture.0.path().join("bq-called")).unwrap();
    let mut since_parameters = args
        .lines()
        .filter_map(|arg| arg.strip_prefix("--parameter=since_utc:TIMESTAMP:"));
    let since = since_parameters
        .next()
        .expect("missing since_utc query parameter");
    assert!(since_parameters.next().is_none(), "{args}");
    assert!(args.contains("@since_utc"), "{args}");
    parse_utc_timestamp_ms(since).expect("invalid since_utc query parameter")
}

fn assert_query_window(fixture: &Fixture, before: u64, after: u64, hours: u64) {
    let window = hours * 3_600_000;
    // BigQuery parameters can use whole-second precision.
    assert!((before - window - 1000..=after - window + 1000).contains(&queried_since_ms(fixture)));
}

#[test]
fn billing_query_pins_the_dev_job_project_and_rejects_unsafe_tables() {
    let fixture = Fixture::new();
    let called = fixture.0.path().join("bq-called");
    let flags = [
        "--bq-table",
        BQ_TABLE,
        "--spending-cap-micros",
        "1000",
        "--max-lag-seconds",
        "14400",
    ];
    fake_billing_query(&fixture, &utc(wall_clock_ms() - 1000));
    let mut overridden_clock = flags.to_vec();
    overridden_clock.extend(["--now-ms", "1800000000000"]);
    assert_eq!(
        fixture.run("meter-check", &overridden_clock, false)["code"],
        "now_ms_refused_live"
    );
    assert!(!called.exists());

    for (age_ms, should_pass, status) in [(1000, true, "ok"), (21_600_000, false, "stale")] {
        let before = wall_clock_ms();
        fake_billing_query(&fixture, &utc(before - age_ms));
        assert_eq!(
            fixture.run("meter-check", &flags, should_pass)["status"],
            status
        );
        assert_query_window(&fixture, before, wall_clock_ms(), 24);
        fs::remove_file(&called).unwrap();
    }

    let before = wall_clock_ms();
    fake_billing_query(&fixture, &utc(before - 1000));
    let mut bounded = flags.to_vec();
    bounded.extend(["--window-hours", "6"]);
    assert_eq!(fixture.run("meter-check", &bounded, true)["status"], "ok");
    assert_query_window(&fixture, before, wall_clock_ms(), 6);
    fs::remove_file(&called).unwrap();

    let since = utc(before - 3_600_000);
    let mut explicit = flags.to_vec();
    explicit.extend(["--since-utc", &since]);
    assert_eq!(fixture.run("meter-check", &explicit, true)["status"], "ok");
    assert_eq!(queried_since_ms(&fixture), before - 3_600_000);
    fs::remove_file(&called).unwrap();

    let future = utc(before + 3_600_000);
    let too_old = utc(before - 745 * 3_600_000);
    for extra in [
        &["--window-hours", "0"][..],
        &["--since-utc", "invalid"],
        &["--since-utc", &future],
        &["--since-utc", "20261228"],
        &["--since-utc", &too_old],
        &["--since-utc", &since, "--window-hours", "6"],
    ] {
        let mut invalid = flags.to_vec();
        invalid.extend(extra);
        let output = fixture.invoke("meter-check", &invalid);
        assert!(!output.status.success(), "{extra:?}");
        assert!(!called.exists(), "{extra:?}");
    }
    for table in [
        "prj-prod-foo.data.table",
        "safe-project.data.table; SELECT 1",
    ] {
        let mut unsafe_table = flags;
        unsafe_table[1] = table;
        fixture.run("meter-check", &unsafe_table, false);
        assert!(!called.exists(), "{table}");
    }

    fixture.input(billing_row(&utc(wall_clock_ms() - 1000)));
    let offline = ["--input", "input.json", "--spending-cap-micros", "1000"];
    fixture.run("meter-check", &offline, true);
    for extra in [["--window-hours", "6"], ["--since-utc", &since]] {
        let mut invalid = offline.to_vec();
        invalid.extend(extra);
        assert!(
            !fixture.invoke("meter-check", &invalid).status.success(),
            "{extra:?}"
        );
        assert!(!called.exists(), "{extra:?}");
    }
}

#[test]
fn allow_project_pins_target_dev_project() {
    let fixture = Fixture::new();
    let called = fixture.0.path().join("tools-called");
    fixture.script(
        "gcloud",
        "printf 'gcloud\n' >> tools-called; printf 'fixture-bearer\n'",
    );
    fixture.script(
        "curl",
        "printf 'curl\n' >> tools-called; printf '%s' '{\"items\":[]}200'",
    );
    fixture.script("bq", "printf 'bq\n' >> tools-called; exit 1");

    let digest = format!("sha256:{}", "a".repeat(64));
    let mut canary = FLAGS.to_vec();
    canary.extend(["--image-digest", &digest]);
    let meter = ["--input", "input.json", "--spending-cap-micros", "1000"];
    for (subcommand, base) in [
        ("probe", &[][..]),
        ("inventory", &[]),
        ("meter-check", &meter),
        ("preflight", &canary),
        ("canary-plan", &canary),
    ] {
        fixture.input(billing_row(&utc(wall_clock_ms() - 1000)));
        let mut flags = base.to_vec();
        flags.extend(["--allow-project", PROJECT]);
        fixture.run(subcommand, &flags, true);
        if matches!(subcommand, "probe" | "inventory") {
            fs::remove_file(&called).unwrap();
        }
        for (allow, code) in [
            ("other-dev-project", "project_not_allowlisted"),
            ("prj-prod1-core", "prod_project_refused"),
        ] {
            *flags.last_mut().unwrap() = allow;
            assert_eq!(
                fixture.run(subcommand, &flags, false)["code"],
                code,
                "{subcommand}"
            );
            assert!(!called.exists(), "{subcommand} {allow}");
        }
    }
    for (allow, code) in [
        ("other-dev-project", "project_not_allowlisted"),
        ("prj-prod1-core", "prod_project_refused"),
    ] {
        assert_eq!(
            fixture.run(
                "meter-check",
                &[
                    "--bq-table",
                    BQ_TABLE,
                    "--spending-cap-micros",
                    "1000",
                    "--allow-project",
                    allow
                ],
                false
            )["code"],
            code
        );
        assert!(!called.exists());
    }
}

#[test]
fn inventory_all_zones_scans_aggregated_and_conflicts_with_zone() {
    let fixture = Fixture::new();
    fixture.script("gcloud", "printf 'fixture-bearer\n'");
    fixture.script(
        "curl",
        &format!(
            r#"
for url; do :; done
case "$url" in
    'https://compute.googleapis.com/compute/v1/projects/{PROJECT}/aggregated/instances?returnPartialSuccess=true')
        printf 'instances\n' >> inventory-requests ;;
    'https://compute.googleapis.com/compute/v1/projects/{PROJECT}/aggregated/disks?returnPartialSuccess=true')
        printf 'disks\n' >> inventory-requests ;;
    *) exit 1 ;;
esac
printf '%s' '{{"items":{{}}}}200'
"#
        ),
    );
    assert_eq!(
        fixture.run("inventory", &["--all-zones"], true)["clean"],
        true
    );
    let requests = fixture.0.path().join("inventory-requests");
    assert_eq!(fs::read_to_string(&requests).unwrap(), "instances\ndisks\n");
    fs::remove_file(&requests).unwrap();
    let conflict = fixture.invoke("inventory", &["--all-zones", "--zone", "us-central1-a"]);
    assert_eq!(conflict.status.code(), Some(2));
    assert!(!requests.exists());

    fixture.input(json!({
        "zone": "us-central1-a",
        "instances": [],
        "disks": [],
    }));
    fixture.run(
        "inventory",
        &["--all-zones", "--input", "input.json"],
        false,
    );
    assert!(!requests.exists());

    for (project, zone, all_zones, succeeds) in [
        ("other-project", "us-central1-a", false, false),
        ("other-project", "us-central1-a", true, false),
        (PROJECT, "us-west1-a", false, false),
        (PROJECT, "us-west1-a", true, true),
    ] {
        fixture.input(json!({
            "instances": [{
                "id": "101",
                "selfLink": format!(
                    "https://www.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances/vm"
                ),
            }],
            "disks": []
        }));
        let mut flags = vec!["--input", "input.json"];
        if all_zones {
            flags.push("--all-zones");
        }
        let report = fixture.run("inventory", &flags, succeeds);
        if succeeds {
            assert_eq!(report["clean"], true);
            assert_eq!(report["instances"], 1);
        }
        assert!(!requests.exists());
    }
}

fn fake_canary_compute(fixture: &Fixture) {
    fixture.script(
        "gcloud",
        &format!(
            r#"
printf '%s\n' "$@" >> auth-args
case "$*" in
    'auth print-access-token --quiet'|'auth print-access-token --quiet --impersonate-service-account=tix-provisioner@{PROJECT}.iam.gserviceaccount.com')
        printf 'fixture-bearer\n' ;;
    *) exit 1 ;;
esac
"#
        ),
    );
    let curl = fixture.0.path().join("curl");
    fs::write(
        &curl,
        r#"#!/usr/bin/python3
import json
import pathlib
import sys
import urllib.parse

with open("curl-called", "a") as log:
    print("curl", file=log)
args = sys.argv[1:]
headers = sys.stdin.read().splitlines()
url = args[args.index("--url") + 1]
project = "prj-np-devex-backstage-z3brs"
base = f"https://compute.googleapis.com/compute/v1/projects/{project}/"
zone = base + "zones/us-central1-a"
image = base + "global/images/reviewed-image"
boot = zone + "/disks/boot-disk"
state = pathlib.Path("created-instance")
instance = json.loads(state.read_text()) if state.exists() else None

def record(event):
    with open("requests", "a") as log:
        print(event, file=log)

body_lines = [line for line in headers if line.startswith("data-binary = ")]
if body_lines or "/instances?requestId=" in url or "POST" in args:
    record("insert")
    assert not state.exists()
    assert pathlib.Path("auth-args").read_text().splitlines()[-1] == (
        f"--impersonate-service-account=tix-provisioner@{project}.iam.gserviceaccount.com"
    )
    assert headers == [
        'header = "Authorization: Bearer fixture-bearer"',
        'header = "Content-Type: application/json"',
        body_lines[0],
    ]
    assert not any("fixture-bearer" in arg for arg in args)
    request_url = urllib.parse.urlsplit(url)
    assert url.startswith(zone + "/instances?")
    [request_id] = urllib.parse.parse_qs(request_url.query)["requestId"]
    body = json.loads(json.loads(body_lines[0].split(" = ", 1)[1]))
    receipt = pathlib.Path("receipts/canary-receipt.json")
    assert receipt.stat().st_mode & 0o777 == 0o600
    intent = json.loads(receipt.read_text())
    assert intent["status"] == "insert_dispatched"
    assert intent["instance_name"] == body["name"]
    assert intent["request_id"] == request_id
    assert intent["instance_id"] is None and not intent["instance_id_resolved"]
    state.write_text(json.dumps(body))
    response = {
        "status": "DONE", "operationType": "insert",
        "clientOperationId": request_id, "targetId": "101",
        "targetLink": zone + "/instances/" + body["name"], "zone": zone,
    }
else:
    assert headers == ['header = "Authorization: Bearer fixture-bearer"']
    assert not any("fixture-bearer" in arg for arg in args)
    if url == zone + "/instances":
        record("post-instances" if instance is not None else "pre-instances")
        item = {"id": "987", "name": "unmanaged-private-vm"}
        if pathlib.Path("dirty").exists():
            item["labels"] = {"tix-managed": "true"}
        if instance is not None and pathlib.Path("present-after-expiry").exists():
            item["id"] = "101"
        response = {"items": [item]}
    elif url == zone + "/disks":
        record("post-disks" if instance is not None else "pre-disks")
        response = {"items": [{"id": "988", "name": "unmanaged-private-disk"}]}
    elif url == image:
        record("image")
        response = {"id": "1234", "diskSizeGb": "10", "status": "READY", "selfLink": image}
    elif instance is not None and url == zone + "/instances/" + instance["name"]:
        record("instance")
        instance.update(id="101", status="RUNNING", zone=zone, selfLink=url,
                        machineType=zone + "/machineTypes/e2-micro")
        instance["networkInterfaces"][0]["subnetwork"] = base + "regions/us-central1/subnetworks/tix-dev-subnet"
        instance["disks"][0]["source"] = boot
        instance["resourceStatus"] = {"scheduling": {
            "terminationTimestamp": instance["scheduling"]["terminationTime"],
        }}
        response = instance
    elif url == boot:
        record("boot-disk")
        response = {
            "selfLink": boot, "sourceImage": image, "sourceImageId": "1234",
            "sizeGb": "10", "type": zone + "/diskTypes/pd-standard",
        }
    else:
        raise AssertionError(url)

print(json.dumps(response) + "200", end="")
"#,
    )
    .unwrap();
    fs::set_permissions(curl, fs::Permissions::from_mode(0o700)).unwrap();
}

fn create_receipt_directory(fixture: &Fixture, name: &str, mode: u32) {
    let path = fixture.0.path().join(name);
    fs::create_dir(&path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn assert_sha256_hex(value: &Value) {
    let digest = value.as_str().expect("expected a SHA-256 digest");
    assert_eq!(digest.len(), 64);
    assert!(
        digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
}

#[test]
fn billing_currency_cli_supports_cad_and_refuses_invalid_or_mismatch() {
    let fixture = Fixture::new();
    let cad = json!({
        "project": {"id": PROJECT},
        "billing_account_id": "billing",
        "currency": "CAD",
        "export_time": "1799999999",
        "cost": "0.0005",
    });
    let mut meter = [
        "--input",
        "input.json",
        "--spending-cap-micros",
        "1000",
        "--now-ms",
        "1800000000000",
        "--currency",
        "CAD",
    ];
    fixture.input(json!([cad]));
    let report = fixture.run("meter-check", &meter, true);
    assert_eq!(report["ok"], true);
    assert_eq!(report["currency"], "CAD");

    let mut usd = cad.clone();
    usd["currency"] = json!("USD");
    fixture.input(json!([cad, usd]));
    assert_eq!(
        fixture.run("meter-check", &meter, false)["status"],
        "mismatch"
    );

    fixture.input(json!([cad]));
    for currency in ["cad", "US", "US1", "", "USDD"] {
        *meter.last_mut().unwrap() = currency;
        assert_eq!(
            fixture.run("meter-check", &meter, false)["code"],
            "invalid_billing_currency",
            "{currency:?}"
        );
    }

    let digest = format!("sha256:{}", "a".repeat(64));
    let mut dry_flags = [
        "--subnetwork",
        "tix-dev-subnet",
        "--provisioning-sa",
        "tix-provisioner@prj-np-devex-backstage-z3brs.iam.gserviceaccount.com",
        "--image-id",
        "1234",
        "--image-name",
        "reviewed-image",
        "--image-digest",
        &digest,
        "--max-lifetime-minutes",
        "5",
        "--spending-cap-micro-usd",
        "1000",
        "--allow-project",
        PROJECT,
        "--now-ms",
        "1800000000000",
        "--currency",
        "CAD",
    ];
    assert_eq!(
        fixture.run("canary-run", &dry_flags, true)["currency"],
        "CAD"
    );
    *dry_flags.last_mut().unwrap() = "cad";
    assert_eq!(
        fixture.run("canary-run", &dry_flags, false)["code"],
        "invalid_billing_currency"
    );
}

#[test]
fn canary_run_dry_run_and_execute_safety_gates() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let base = [
        "--subnetwork",
        "tix-dev-subnet",
        "--provisioning-sa",
        "tix-provisioner@prj-np-devex-backstage-z3brs.iam.gserviceaccount.com",
        "--image-id",
        "1234",
        "--image-name",
        "reviewed-image",
        "--image-digest",
        &digest,
        "--max-lifetime-minutes",
        "5",
        "--spending-cap-micro-usd",
        "1000",
        "--allow-project",
        PROJECT,
    ];
    let fixture = Fixture::new();
    fake_canary_compute(&fixture);
    fixture.script("bq", "printf 'bq\n' >> requests; exit 1");
    let root = fixture.0.path();
    let requests = root.join("requests");
    let mut dry_flags = base.to_vec();
    dry_flags.extend(["--now-ms", "1800000000000"]);
    let plan = fixture.run("canary-run", &dry_flags, true);
    assert_eq!(fixture.run("canary-run", &dry_flags, true), plan);
    for (field, expected) in [
        ("dry_run", json!(true)),
        ("non_executing", json!(true)),
        ("serviceAccounts", json!([])),
        ("stack_type", json!("IPV4_ONLY")),
        ("instance_termination_action", json!("DELETE")),
        ("boot_disk_auto_delete", json!(true)),
    ] {
        assert_eq!(plan[field], expected, "{field}");
    }
    assert_sha256_hex(&plan["plan_digest"]);
    assert_sha256_hex(&plan["definition_digest"]);
    assert!(!requests.exists());
    assert!(!root.join("auth-args").exists());

    assert!(!root.join("curl-called").exists());

    let mut conflicting_caps = dry_flags.clone();
    conflicting_caps.extend(["--spending-cap-micros", "1000"]);
    let conflict = fixture.invoke("canary-run", &conflicting_caps);
    assert_eq!(
        conflict.status.code(),
        Some(2),
        "{} {}",
        String::from_utf8_lossy(&conflict.stdout),
        String::from_utf8_lossy(&conflict.stderr)
    );

    let mut confirm_without_execute = base.to_vec();
    confirm_without_execute.extend(["--confirm", "canary-dev-30m"]);
    assert!(
        !fixture
            .invoke("canary-run", &confirm_without_execute)
            .status
            .success()
    );
    assert!(!requests.exists());
    assert!(!root.join("auth-args").exists());
    assert!(!root.join("curl-called").exists());

    create_receipt_directory(&fixture, "receipts", 0o700);
    create_receipt_directory(&fixture, "open-receipts", 0o755);
    create_receipt_directory(&fixture, "used-receipts", 0o700);
    fs::write(root.join("used-receipts/existing"), "keep").unwrap();
    fs::write(root.join("receipt-file"), "keep").unwrap();
    symlink(root.join("receipts"), root.join("receipt-link")).unwrap();

    let mut valid = base.to_vec();
    valid.extend(["--confirm", "canary-dev-30m", "--receipt-dir", "receipts"]);
    for (field, replacement) in [
        ("--confirm", None),
        ("--confirm", Some("wrong")),
        ("--max-lifetime-minutes", None),
        ("--max-lifetime-minutes", Some("0")),
        ("--max-lifetime-minutes", Some("31")),
        ("--spending-cap-micro-usd", None),
        ("--spending-cap-micro-usd", Some("0")),
        (
            "--provisioning-sa",
            Some("1234567890-compute@developer.gserviceaccount.com"),
        ),
        ("--provisioning-sa", Some("person@example.com")),
        (
            "--provisioning-sa",
            Some("tix-provisioner@prj-prod1-core.iam.gserviceaccount.com"),
        ),
        ("--image-id", None),
        ("--image-name", None),
        ("--image-digest", None),
        ("--allow-project", Some("other-dev-project")),
        ("--receipt-dir", None),
        ("--receipt-dir", Some("missing-receipts")),
        ("--receipt-dir", Some("receipt-file")),
        ("--receipt-dir", Some("receipt-link")),
        ("--receipt-dir", Some("open-receipts")),
        ("--receipt-dir", Some("used-receipts")),
        ("--now-ms", Some("1800000000000")),
    ] {
        let mut flags = vec!["--execute"];
        for pair in valid
            .as_chunks::<2>()
            .0
            .iter()
            .filter(|pair| pair[0] != field)
        {
            flags.extend_from_slice(pair);
        }
        if let Some(value) = replacement {
            flags.extend([field, value]);
        }
        let output = fixture.invoke("canary-run", &flags);
        assert!(!output.status.success(), "{field} {replacement:?}");
        assert!(
            !fs::read_to_string(&requests)
                .unwrap_or_default()
                .lines()
                .any(|event| event == "insert"),
            "{field} {replacement:?}"
        );
        assert!(!root.join("receipts/canary-receipt.json").exists());
        if requests.exists() {
            fs::remove_file(&requests).unwrap();
        }
    }
    assert_eq!(
        fs::read_to_string(root.join("used-receipts/existing")).unwrap(),
        "keep"
    );

    fs::write(root.join("dirty"), "").unwrap();
    valid.push("--execute");
    assert!(!fixture.invoke("canary-run", &valid).status.success());
    assert_eq!(
        fs::read_to_string(&requests).unwrap(),
        "pre-instances\npre-disks\n"
    );
    assert!(!root.join("receipts/canary-receipt.json").exists());

    for (use_digest, verify_post_expiry, instance_remains) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (false, true, true),
    ] {
        let fixture = Fixture::new();
        fake_canary_compute(&fixture);
        create_receipt_directory(&fixture, "receipts", 0o700);
        let root = fixture.0.path();
        if instance_remains {
            fs::write(root.join("present-after-expiry"), "").unwrap();
        }
        let mut flags = base.to_vec();
        flags.extend(["--receipt-dir", "receipts"]);
        if verify_post_expiry {
            // Use the shortest positive lifetime for the post-expiry checks.
            let maximum = flags
                .iter()
                .position(|arg| *arg == "--max-lifetime-minutes")
                .unwrap();
            flags[maximum + 1] = "1";
            flags.extend(["--verify-post-expiry", "--bq-table", BQ_TABLE]);
            fake_billing_query(&fixture, &utc(wall_clock_ms() - 1000));
        }
        let confirmation = if use_digest {
            let reviewed = fixture.run("canary-run", &flags, true);
            reviewed["plan_digest"].as_str().unwrap().to_owned()
        } else {
            "canary-dev-30m".to_owned()
        };
        flags.extend(["--execute", "--confirm", &confirmation]);
        let before = wall_clock_ms();
        let output = fixture.run("canary-run", &flags, !instance_remains);
        let after = wall_clock_ms();

        let mut expected = vec![
            "pre-instances",
            "pre-disks",
            "image",
            "insert",
            "instance",
            "boot-disk",
            "instance",
        ];
        if verify_post_expiry {
            let attempts = output["post_expiry"]["attempts"].as_u64().unwrap();
            if instance_remains {
                assert!(attempts > 1);
            } else {
                assert_eq!(attempts, 1);
            }
            for _ in 0..attempts {
                expected.extend(["post-instances", "post-disks"]);
            }
            expected.push("bq");
            let since = queried_since_ms(&fixture);
            assert!((before - 86_401_000..=after).contains(&since));
        }
        let requests = fs::read_to_string(root.join("requests")).unwrap();
        assert_eq!(requests.lines().collect::<Vec<_>>(), expected);
        assert!(
            fs::read_to_string(root.join("auth-args")).unwrap().lines().any(|arg| {
                arg == "--impersonate-service-account=tix-provisioner@prj-np-devex-backstage-z3brs.iam.gserviceaccount.com"
            })
        );

        let body: Value =
            serde_json::from_slice(&fs::read(root.join("created-instance")).unwrap()).unwrap();
        let fence = body["name"].as_str().unwrap().strip_prefix("tix-").unwrap();
        assert!(!fence.is_empty());
        let labels = json!({"tix-managed": "true", "tix-fence": fence});
        assert_eq!(body["labels"], labels);
        assert_eq!(body["disks"][0]["initializeParams"]["labels"], labels);
        assert_eq!(body["disks"][0]["boot"], true);
        assert_eq!(body["disks"][0]["autoDelete"], true);
        assert_eq!(body["scheduling"]["instanceTerminationAction"], "DELETE");
        let termination =
            parse_utc_timestamp_ms(body["scheduling"]["terminationTime"].as_str().unwrap())
                .unwrap();
        let lifetime_ms = if verify_post_expiry { 60_000 } else { 300_000 };
        assert!((before + lifetime_ms - 1000..=after + lifetime_ms + 1000).contains(&termination));
        assert_eq!(body["serviceAccounts"], json!([]));
        assert_eq!(body["networkInterfaces"][0]["stackType"], "IPV4_ONLY");
        assert!(body["networkInterfaces"][0].get("accessConfigs").is_none());
        assert!(
            body["networkInterfaces"][0]["subnetwork"]
                .as_str()
                .unwrap()
                .ends_with("/regions/us-central1/subnetworks/tix-dev-subnet")
        );
        assert!(
            body["metadata"]["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| { item["key"] == "block-project-ssh-keys" && item["value"] == "TRUE" })
        );

        let path = root.join("receipts/canary-receipt.json");
        let metadata = fs::metadata(&path).unwrap();
        assert!(metadata.permissions().mode() & 0o777 == 0o600);
        let raw = fs::read_to_string(path).unwrap();
        for private in [
            "fixture-bearer",
            "unmanaged-private-vm",
            "unmanaged-private-disk",
        ] {
            assert!(!raw.contains(private), "{private}");
            assert!(!output.to_string().contains(private), "{private}");
        }
        let receipt: Value = serde_json::from_str(&raw).unwrap();
        assert_sha256_hex(&receipt["pre_inventory_digest"]);
        assert_eq!(receipt["pre_inventory"]["instances"], 1);
        assert_eq!(receipt["pre_inventory"]["disks"], 1);
        assert_eq!(receipt["pre_inventory"]["managed_instances"], 0);
        assert_eq!(receipt["pre_inventory"]["managed_disks"], 0);
        assert_eq!(receipt["instance_id"], "101");
        assert_eq!(
            receipt["cleanup_verification"]["all_disks_auto_delete"],
            true
        );
        if verify_post_expiry {
            let inventory = &receipt["post_expiry"]["inventory"];
            assert_eq!(inventory["clean"], !instance_remains);
            let matched = if instance_remains {
                json!(["101"])
            } else {
                json!([])
            };
            assert_eq!(inventory["matched_expected_absent_ids"], matched);
            assert_eq!(receipt["post_expiry"]["meter_check"]["status"], "ok");
        }
    }
}
