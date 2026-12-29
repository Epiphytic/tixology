use std::{fs, os::unix::fs::PermissionsExt, process::Command};

use serde_json::{Value, json};

const PROJECT: &str = "prj-np-devex-backstage-z3brs";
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
    fn run(&self, subcommand: &str, args: &[&str], success: bool) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_tix"))
            .current_dir(self.0.path())
            .env("PATH", self.0.path())
            .args(["cloud", subcommand, "--no-overlay", "--json"])
            .args(args)
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&output.stdout).contains("fixture-bearer"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("fixture-bearer"));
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
            .chunks_exact(2)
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

#[test]
fn billing_query_pins_the_dev_job_project_and_rejects_unsafe_tables() {
    let fixture = Fixture::new();
    let mut flags = [
        "--bq-table",
        "badal-sandbox-309813.gcp_billing_test.gcp_billing_export_resource_v1_01DEF7_F9833E_AD765A",
        "--spending-cap-micros",
        "1000",
        "--now-ms",
        "1800000000000",
        "--max-lag-seconds",
        "14400",
    ];
    for (export_time, should_pass, expected_status) in [
        ("2027-01-15 07:59:59+00", true, "ok"),
        ("2027-01-15T07:59:59Z", true, "ok"),
        ("2027-01-15 02:00:00+00", false, "stale"),
    ] {
        fixture.script(
            "bq",
            &format!(
                r#"
printf '%s' called > bq-called
case "$*" in
    *--project_id=badal-sandbox-309813*--use_legacy_sql=false*--maximum_bytes_billed=*'--parameter=project:STRING:prj-np-devex-backstage-z3brs'*"FORMAT_TIMESTAMP('%Y-%m-%dT%H:%M:%E*SZ', export_time) AS export_time"*) ;;
    *) exit 1 ;;
esac
case "$*" in
    *"CAST(export_time AS STRING)"*) exit 1 ;;
esac
printf '%s' '[{{"project_id":"prj-np-devex-backstage-z3brs","billing_account_id":"billing","currency":"USD","export_time":"{export_time}","cost":"0.001"}}]'
"#
            ),
        );
        let report = fixture.run("meter-check", &flags, should_pass);
        assert_eq!(report["status"], expected_status, "{export_time}");
    }
    fs::remove_file(fixture.0.path().join("bq-called")).unwrap();
    for table in [
        "prj-prod-foo.data.table",
        "safe-project.data.table; SELECT 1",
    ] {
        flags[1] = table;
        fixture.run("meter-check", &flags, false);
        assert!(!fixture.0.path().join("bq-called").exists());
    }
}
