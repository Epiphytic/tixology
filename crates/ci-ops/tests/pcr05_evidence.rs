//! Rust port of `docs/ci-migration/test_{baseline,inventory,evidence}.py` plus
//! parity and negative-suite tests for `shadow_audit` (`claims`/`observations`
//! Python modules remain on disk for `qa/ticket_ci_hosts.py` / `tix-shadow.yml`)
//! and mock `GhApiClient` tests for `export_live`, `export_billing`, `export_pins`, and `export_baseline`.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    error::CiResult,
    migration::{evidence, shadow_audit},
    process::{canonical_json_sha256, sha256_hex},
};

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn read_csv(path: &Path) -> Vec<BTreeMap<String, String>> {
    let text = fs::read_to_string(path).unwrap();
    evidence::parse_csv(&text).unwrap()
}

struct MockGh(BTreeMap<String, Value>);

impl evidence::GhApiClient for MockGh {
    fn get_json(&mut self, endpoint: &str) -> CiResult<Value> {
        self.0.get(endpoint).cloned().ok_or_else(|| {
            tixology_ci_ops::CiOpsError::new("not_found", format!("unmocked endpoint: {endpoint}"))
        })
    }
}

#[test]
fn baseline_job_sanitization_distribution_occupancy_and_cancellations() {
    let job = json!({
        "id": 10,
        "run_id": 100,
        "run_attempt": 2,
        "name": "checks / quality (lint, secret)",
        "labels": ["secret", "Linux", "ARM64"],
        "conclusion": "success",
        "runner_name": "secret",
        "created_at": "2026-12-24T00:00:00Z",
        "started_at": "2026-12-24T00:00:01Z",
        "completed_at": "2026-12-24T00:00:04Z",
    });
    let row = evidence::classify_job_row(&job).unwrap();
    assert!(!row.to_string().contains("secret"));
    assert_eq!(row["pool"], json!("linux-arm64"));
    assert_eq!(row["stage"], json!("checks"));
    for bad_field in ["created_at", "conclusion", "id"] {
        let mut bad = job.clone();
        bad[bad_field] = json!("secret");
        let _ = evidence::classify_job_row(&bad);
    }

    let vals: Vec<i64> = (1..=20).collect();
    assert_eq!(evidence::distribution(&vals), json!([20, 10.5, 19, 20]));

    let hist = repo_root().join("docs/ci-migration/historical");
    let attempts = read_csv(&hist.join("attempts.csv"));
    let mut jobs = read_csv(&hist.join("jobs.csv"));
    let cancels = read_csv(&hist.join("cancellations.csv"));
    assert_eq!(attempts.len(), 77);
    assert_eq!(jobs.len(), 1092);
    assert_eq!(cancels.len(), 28);
    evidence::attach_cancellations(&mut jobs, &cancels).unwrap();
    let assigned_cancels = jobs
        .iter()
        .filter(|j| j["outcome"] == "cancelled" && evidence::duration_seconds(j).is_some())
        .count();
    assert_eq!(assigned_cancels, 12);

    // Altered cancellation evidence must fail.
    assert!(
        evidence::attach_cancellations(&mut jobs.clone(), &cancels[..cancels.len() - 1]).is_err()
    );

    let (actual, _) = evidence::executions(&attempts, &jobs).unwrap();
    assert_eq!(actual.len(), 1092 - 200 - 216);
    let x64_secs: i64 = actual
        .iter()
        .filter(|r| r["pool"] == "linux-x64")
        .filter_map(evidence::duration_seconds)
        .sum();
    assert_eq!(x64_secs, 176_714);

    // Missing earlier producer fails.
    let no_att1: Vec<_> = jobs.into_iter().filter(|j| j["attempt"] != "1").collect();
    assert!(evidence::executions(&attempts, &no_att1).is_err());

    // Cancellation row strictness.
    let cjob = json!({
        "id": 1, "run_id": 2, "run_attempt": 1, "conclusion": "cancelled",
        "runner_id": 1234, "steps": [{ "name": "private" }],
    });
    let crow = evidence::cancellation_row(&cjob).unwrap();
    assert_eq!(crow["assigned"], "1");
    assert_eq!(crow["steps"], "1");
    for bad in [
        json!({ "id": 1, "run_id": 2, "run_attempt": 1, "runner_id": null, "steps": [{ "name": "x" }] }),
        json!({ "id": 1, "run_id": 2, "run_attempt": 1, "runner_id": 0, "steps": [{ "name": "x" }] }),
        json!({ "id": 1, "run_id": 2, "run_attempt": 1, "runner_id": 1234, "steps": [] }),
    ] {
        assert!(evidence::cancellation_row(&bad).is_err());
    }
    let unassigned = evidence::cancellation_row(&json!({
        "id": 1, "run_id": 2, "run_attempt": 1, "runner_id": null, "steps": [],
    }))
    .unwrap();
    assert_eq!(unassigned["assigned"], "0");
    assert_eq!(unassigned["steps"], "0");
}

#[test]
fn inventory_pinned_plan_matches_contract() {
    let root = repo_root();
    let plan = evidence::source_inventory(root, evidence::DEFAULT_INVENTORY_BASE).unwrap();
    let again = evidence::source_inventory(root, evidence::DEFAULT_INVENTORY_BASE).unwrap();
    assert_eq!(plan, again);
    assert_eq!(plan["workflows"].as_object().unwrap().len(), 8);
    let jobs = plan["jobs"].as_object().unwrap();
    assert_eq!(jobs.len(), 16);
    assert_eq!(jobs["release/build"]["rows"].as_array().unwrap().len(), 4);
    assert_eq!(
        jobs["release-checks/codex-native"]["rows"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(jobs["release/checks"]["calls"], json!("phase-checks"));
    assert!(
        plan["actions"]
            .as_object()
            .unwrap()
            .contains_key("rust-cache")
    );
    assert!(
        plan["inputs"]
            .as_object()
            .unwrap()
            .contains_key(".github/scripts/publish.sh")
    );
}

#[test]
fn evidence_rows_telemetry_billing_pins_and_tamper_detection() {
    let root = repo_root();
    let ev_dir = root.join("docs/ci-migration/evidence");
    let manifest = root.join("docs/ci-migration/evidence.md");

    // live_job_row
    let ljob = json!({
        "id": 42,
        "name": "checks / quality (unit-tests, secret-label, Linux, ARM64)",
        "conclusion": "success",
        "created_at": "2026-12-24T13:17:48Z",
        "started_at": "2026-12-24T13:17:51Z",
        "completed_at": "2026-12-24T13:18:16Z",
        "platform": "Linux/ARM64",
        "assigned_runner_present": true,
        "runner_name": "secret-runner-name",
        "steps": [{ "number": 1 }],
        "observed_queued": [
            "2026-12-24T13:17:50.123456+00:00",
            "2026-12-24T13:18:20.654321+00:00",
        ],
        "admit_minus_start_s": 3.172,
    });
    let lrow = evidence::live_job_row(51592902277, 1, &ljob).unwrap();
    assert!(!format!("{lrow:?}").contains("secret"));
    assert_eq!(lrow["pool"], "linux-arm64");
    assert_eq!(lrow["row"], "unit-tests");
    assert_eq!(lrow["first_queued_utc"], "2026-12-24T13:17:50Z");
    assert_eq!(lrow["last_queued_utc"], "2026-12-24T13:18:20Z");
    assert_eq!(lrow["admit_minus_start_s"], "3.172");

    // billing_row
    let brow = evidence::billing_row(&json!({
        "date": "2026-12-24T00:00:00Z",
        "sku": "Actions storage",
        "unitType": "GigabyteHours",
        "quantity": 103.055079945,
        "grossAmount": 0.034628557,
        "discountAmount": 0.034628557,
        "netAmount": 0,
        "organization": "secret",
    }))
    .unwrap();
    assert!(!format!("{brow:?}").contains("secret"));
    assert_eq!(brow["sku"], "Actions storage");
    assert_eq!(brow["net_usd"], "0");
    assert!(
        evidence::billing_row(&json!({
            "date": "2026-12-24T00:00:00Z", "sku": "Other", "unitType": "Bytes",
            "quantity": 1, "grossAmount": 1, "discountAmount": 0, "netAmount": 1,
        }))
        .is_err()
    );

    // Telemetry + billing + pins + digest verification
    let hist_jobs = read_csv(&root.join("docs/ci-migration/historical/jobs.csv"));
    let telemetry = read_csv(&ev_dir.join("case_study_telemetry.csv"));
    assert_eq!(telemetry.len(), 20);
    evidence::verify_case_study_telemetry(&telemetry, &hist_jobs).unwrap();
    let mut bad_tel = telemetry.clone();
    bad_tel[0].insert("pool".into(), "linux-x64".into());
    assert!(evidence::verify_case_study_telemetry(&bad_tel, &hist_jobs).is_err());

    let attempts = read_csv(&ev_dir.join("live_attempts.csv"));
    let jobs = read_csv(&ev_dir.join("live_jobs.csv"));
    assert_eq!(attempts.len(), 4);
    assert_eq!(jobs.len(), 91);
    let (_actual, carried) = evidence::executions(&attempts, &jobs).unwrap();
    assert_eq!(carried, 16);

    let billing = read_csv(&ev_dir.join("billing_2026_12.csv"));
    assert_eq!(billing.len(), 26);
    evidence::verify_billing(&billing).unwrap();
    let mut bad_bill = billing.clone();
    bad_bill[0].insert("gross_usd".into(), "9.99".into());
    bad_bill[0].insert("discount_usd".into(), "0.00".into());
    bad_bill[0].insert("net_usd".into(), "0.00".into());
    assert!(evidence::verify_billing(&bad_bill).is_err());

    evidence::verify_pins(root, &ev_dir.join("pins.json")).unwrap();
    let verified = evidence::verify_digests(&ev_dir, &manifest).unwrap();
    assert_eq!(verified.len(), 5);

    // Digest tamper detection
    let tmp = tempfile::tempdir().unwrap();
    let copy_dir = tmp.path().join("evidence");
    fs::create_dir_all(&copy_dir).unwrap();
    for entry in fs::read_dir(&ev_dir).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), copy_dir.join(entry.file_name())).unwrap();
    }
    let pins_copy = copy_dir.join("pins.json");
    let orig_pins = fs::read_to_string(&pins_copy).unwrap();
    fs::write(&pins_copy, orig_pins.replacen("32", "33", 1)).unwrap();
    assert!(evidence::verify_digests(&copy_dir, &manifest).is_err());
    fs::write(&pins_copy, orig_pins).unwrap();
    fs::create_dir(copy_dir.join("extra")).unwrap();
    assert!(evidence::verify_digests(&copy_dir, &manifest).is_err());
}

#[test]
fn evidence_and_baseline_exporters_with_mock_gh_client() {
    let root = repo_root();
    let tmp = tempfile::tempdir().unwrap();

    // 1. export_billing
    let mut gh_bill = MockGh(BTreeMap::from([(
        "orgs/Epiphytic/settings/billing/usage?year=2026&month=12".to_owned(),
        json!({
            "usageItems": [
                {
                    "repositoryName": "tixology", "product": "actions",
                    "date": "2026-12-24T00:00:00Z", "sku": "Actions Linux",
                    "unitType": "Minutes", "quantity": 5,
                    "grossAmount": 0.04, "discountAmount": 0.04, "netAmount": 0,
                },
                {
                    "repositoryName": "other", "product": "actions",
                    "date": "2026-12-24T00:00:00Z", "sku": "Actions Linux",
                    "unitType": "Minutes", "quantity": 99,
                    "grossAmount": 0.99, "discountAmount": 0, "netAmount": 0.99,
                }
            ]
        }),
    )]));
    let bill_dir = tmp.path().join("bill");
    let bill_res = evidence::export_billing(&bill_dir, &mut gh_bill).unwrap();
    assert_eq!(bill_res["billing_rows"], json!(1));
    let bill_rows = read_csv(&bill_dir.join("billing_2026_12.csv"));
    assert_eq!(bill_rows.len(), 1);
    assert_eq!(bill_rows[0]["quantity"], "5");

    // 2. export_live
    let src_dir = tmp.path().join("live_src");
    fs::create_dir_all(&src_dir).unwrap();
    let mut live_map = BTreeMap::new();
    live_map.insert(
        "repos/Epiphytic/tixology/releases/tags/v1.51.0".to_owned(),
        json!({ "published_at": "2026-12-24T16:20:50Z" }),
    );
    for (run_id, pr_num) in evidence::LIVE_SPECS {
        let head = "a".repeat(40);
        fs::write(
            src_dir.join(format!("{run_id}-snap.json")),
            serde_json::to_vec(&json!({
                "run_attempt": 1,
                "head_sha": head,
                "samples_sha256": "b".repeat(64),
                "timing": { "run_duration_ms": 1000, "billable": { "MACOS": { "jobs": 1, "total_ms": 60000 } } },
                "jobs": [{
                    "id": run_id + 1, "attempt": 1, "name": "checks / smoke",
                    "conclusion": "success", "platform": "Linux/ARM64",
                    "created_at": "2026-12-24T13:00:00Z",
                    "started_at": "2026-12-24T13:00:05Z",
                    "completed_at": "2026-12-24T13:01:00Z",
                    "assigned_runner_present": true,
                    "steps": [{ "number": 1 }],
                    "observed_queued": ["2026-12-24T13:00:01+00:00"],
                    "admit_minus_start_s": 2.5,
                }],
            }))
            .unwrap(),
        )
        .unwrap();
        live_map.insert(
            format!("repos/Epiphytic/tixology/pulls/{pr_num}"),
            json!({ "merged_at": "2026-12-24T13:16:43Z" }),
        );
        live_map.insert(
            format!("repos/Epiphytic/tixology/actions/runs/{run_id}/attempts/1"),
            json!({
                "head_sha": head, "conclusion": "success",
                "created_at": "2026-12-24T13:00:00Z",
                "run_started_at": "2026-12-24T13:00:05Z",
                "updated_at": "2026-12-24T13:01:00Z",
            }),
        );
    }
    let live_dir = tmp.path().join("live_out");
    let live_res = evidence::export_live(&src_dir, &live_dir, &mut MockGh(live_map)).unwrap();
    assert_eq!(live_res["live_attempts"], json!(3));
    assert_eq!(live_res["live_jobs"], json!(3));
    assert_eq!(read_csv(&live_dir.join("live_attempts.csv")).len(), 3);
    assert_eq!(read_csv(&live_dir.join("live_jobs.csv")).len(), 3);

    // 3. export_pins
    let sup_path = tmp.path().join("supervisor.json");
    fs::write(
        &sup_path,
        serde_json::to_vec(&json!({
            "architecture": "arm64", "platform": "darwin",
            "cpu_count": 10, "memory_mib": 16384,
            "job_limits": { "linux-arm64": 4, "macos": 4 },
            "max_ready_listeners": 32, "poll_seconds": 10, "discovery_seconds": 60,
            "runner_release": { "version": "2.338.2", "sha256": {} },
            "tart_actual_version": "2.40.1",
        }))
        .unwrap(),
    )
    .unwrap();
    let mut gh_pins = MockGh(BTreeMap::from([(
        "repos/Epiphytic/tixology/releases/tags/v1.51.0".to_owned(),
        json!({
            "tag_name": "v1.51.0",
            "target_commitish": "9364ce76bb4c81d827d8e2d71e71e262a5422dd4",
            "created_at": "2026-12-24T16:15:00Z",
            "published_at": "2026-12-24T16:20:50Z",
            "assets": [{ "name": "a.bin", "size": 123, "digest": format!("sha256:{}", "a".repeat(64)) }],
        }),
    )]));
    let pins_dir = tmp.path().join("pins_out");
    let pins_res = evidence::export_pins(root, &pins_dir, Some(&sup_path), &mut gh_pins).unwrap();
    assert_eq!(pins_res["commits"], json!(3));
    assert_eq!(pins_res["assets"], json!(1));
    evidence::verify_pins(root, &pins_dir.join("pins.json")).unwrap();

    // 4. export_baseline (with synthetic repo manifest)
    let fake_repo = tmp.path().join("fake_repo");
    fs::create_dir_all(fake_repo.join("docs/ci-migration")).unwrap();
    fs::write(fake_repo.join("docs/ci-migration/runs.tsv"), "1001 1\n").unwrap();
    fs::write(fake_repo.join("docs/ci-migration/prs.tsv"), "").unwrap();
    let mut gh_base = MockGh(BTreeMap::from([
        (
            "repos/Epiphytic/tixology/actions/runs/1001/timing".to_owned(),
            json!({ "billable": { "UBUNTU": { "total_ms": 12000 } } }),
        ),
        (
            "repos/Epiphytic/tixology/actions/runs/1001/attempts/1".to_owned(),
            json!({
                "id": 1001, "run_attempt": 1, "head_sha": "c".repeat(40),
                "conclusion": "cancelled", "created_at": "2026-12-24T00:00:00Z",
                "run_started_at": "2026-12-24T00:00:01Z", "updated_at": "2026-12-24T00:00:10Z",
            }),
        ),
        (
            "repos/Epiphytic/tixology/actions/runs/1001/attempts/1/jobs?per_page=100".to_owned(),
            json!({
                "total_count": 1,
                "jobs": [{
                    "id": 2002, "run_id": 1001, "run_attempt": 1,
                    "name": "checks / smoke", "labels": ["Linux", "ARM64"],
                    "conclusion": "cancelled", "runner_id": 42, "steps": [{ "number": 1 }],
                    "created_at": "2026-12-24T00:00:00Z",
                    "started_at": "2026-12-24T00:00:02Z",
                    "completed_at": "2026-12-24T00:00:09Z",
                }],
            }),
        ),
    ]));
    let base_out = tmp.path().join("base_out");
    let base_res = evidence::export_baseline(&fake_repo, &base_out, &mut gh_base).unwrap();
    assert_eq!(base_res["attempts"], json!(1));
    assert_eq!(base_res["jobs"], json!(1));
    assert_eq!(base_res["cancellations"], json!(1));
    // Refuses overwrite
    assert!(evidence::export_baseline(&fake_repo, &base_out, &mut gh_base).is_err());
}

#[test]
fn observations_and_claims_freeze_parity() {
    let pin = json!({
        "run": "q", "attempt": 1, "job": "j", "repository": "repo",
        "head": "a".repeat(40), "tree": "b".repeat(40), "plan_sha256": "c".repeat(64),
        "ticket": "issue", "revision": 2, "platform": "linux/arm64",
        "image": format!("sha256:{}", "d".repeat(64)),
    });
    let inv = pin.to_string();
    let rec = shadow_audit::reconcile_observations(&[inv.as_str()], &[], &[]).unwrap();
    assert_eq!(rec["expected"], json!(1));
    assert_eq!(rec["missing"], json!(1));

    // Claims freeze across 2 pages of retries
    let cpin = json!({
        "repository": "example/repo", "head": "a".repeat(40),
        "tree": "b".repeat(40), "policy_sha256": "d".repeat(64),
    });
    let checks_list: Vec<Value> = (0..32)
        .map(|i| json!({ "check_id": format!("job-{i}"), "kind": "command", "argv": ["private"] }))
        .collect();
    let plan = json!({
        "repository": cpin["repository"], "head": cpin["head"],
        "tree": cpin["tree"], "policy_sha256": cpin["policy_sha256"],
        "checks": checks_list,
        "execution": { "image": format!("sha256:{}", "e".repeat(64)), "devcontainer": { "platform": "linux/arm64" } },
    });
    let mut request = json!({
        "repository": cpin["repository"], "head": cpin["head"],
        "tree": cpin["tree"], "policy_sha256": cpin["policy_sha256"],
        "project": "dev", "ticket": "issue", "revision": 1,
        "checks": checks_list, "plan_sha256": canonical_json_sha256(&plan).unwrap(),
    });
    let run_id = canonical_json_sha256(&request).unwrap();
    request["request_id"] = json!(run_id);
    let mut rows = Vec::new();
    let mut disp_checks = Vec::new();
    for (i, chk) in checks_list.iter().enumerate() {
        let op = format!("{run_id}.{i}");
        let mut last = Value::Null;
        for n in 1..=3 {
            let job = sha256_hex(format!("ci-run:\"{op}\":{n}").as_bytes());
            let r = json!({
                "check_id": chk["check_id"], "attempt": n, "run_id": job,
                "state": "timeout", "generation": n, "listener_claimed": 1,
            });
            rows.push(r.clone());
            last = r;
        }
        last["operation_id"] = json!(op);
        disp_checks.push(last);
    }
    let mut calls = 0usize;
    let mut getter = |route: &str| -> CiResult<Value> {
        let base = format!("/tasks/issue/ci/requests/{run_id}");
        if route == base {
            return Ok(request.clone());
        }
        if route == format!("{base}/plan") {
            return Ok(plan.clone());
        }
        if route == format!("{base}/dispatch") {
            calls += 1;
            return Ok(json!({ "checks": disp_checks }));
        }
        if route == format!("{base}/attempts?limit=50") {
            return Ok(json!({ "attempts": rows[..50], "next_cursor": 55 }));
        }
        assert_eq!(route, format!("{base}/attempts?limit=50&after=55"));
        Ok(json!({ "attempts": rows[50..], "next_cursor": Value::Null }))
    };
    let pins = shadow_audit::collect_claims(&mut getter, "dev", "issue", &run_id, 50).unwrap();
    assert_eq!(calls, 2);
    assert_eq!(pins.len(), 96);
    assert!(!pins.iter().any(|b| b.windows(7).any(|w| w == b"private")));

    let tmp = tempfile::tempdir().unwrap();
    fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let out_file = tmp.path().join("inv");
    let digest = shadow_audit::publish_claims(&out_file, &pins).unwrap();
    assert_eq!(digest, sha256_hex(&fs::read(&out_file).unwrap()));
    assert_eq!(
        fs::metadata(&out_file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Refuses overwrite
    assert!(shadow_audit::publish_claims(&out_file, &pins).is_err());

    let seen_ids: BTreeSet<&str> = disp_checks
        .iter()
        .filter_map(|c| c["check_id"].as_str())
        .collect();
    assert_eq!(seen_ids.len(), 32);
}

#[test]
fn observations_validation_edge_cases_and_negative_suite() {
    let pin = json!({
        "run": "q", "attempt": 1, "job": "j", "repository": "repo",
        "head": "a".repeat(40), "tree": "b".repeat(40), "plan_sha256": "c".repeat(64),
        "ticket": "issue", "revision": 2, "platform": "linux/arm64",
        "image": format!("sha256:{}", "d".repeat(64)),
    });
    let mk_event = |name: &str, idx: i64, outcome: &str, utc: &str, parents: Value| -> Value {
        json!({
            "system": "tix", "version": 1, "lane": "shadow",
            "run": "q", "attempt": 1, "job": "j",
            "repository": "repo", "head": "a".repeat(40), "tree": "b".repeat(40),
            "plan_sha256": "c".repeat(64), "ticket": "issue", "revision": 2,
            "platform": "linux/arm64", "image": format!("sha256:{}", "d".repeat(64)),
            "event": name, "event_id": format!("j:{name}"),
            "parents": parents, "outcome": outcome,
            "clock": "mono-0", "utc": utc, "monotonic_ns": idx * 1_000_000_000,
            "pair": "p", "scenario": "s", "row": "r", "receipt": "rc",
            "offset_ms": 0, "error_ms": 0, "pool": "linux-arm64",
            "cache": "warm", "load": 0, "concurrency": 1, "evidence": "ev",
            "gap": "none",
        })
    };
    let mk_cost = |qty: Value, period: Value| -> Value {
        json!({
            "system": "tix", "version": 1, "lane": "shadow",
            "run": "q", "attempt": 1, "job": "j",
            "unit": "slot_second", "resource": "listener", "meter": "mono-0",
            "quantity": qty, "period": period,
            "rate": 0.0, "currency": "USD", "rate_date": "2026-12-24",
            "fx_cad": 1.0, "fx_source": "boc", "estimate": false, "uncertainty": "none",
            "gap": "none",
        })
    };
    let inv = pin.to_string();
    let e0 = mk_event(
        "assigned",
        0,
        "pending",
        "2026-12-24T00:00:00.000000000Z",
        json!([]),
    );
    let e1 = mk_event(
        "started",
        1,
        "pending",
        "2026-12-24T00:00:01.000000000Z",
        json!(["j:assigned"]),
    );
    let e2 = mk_event(
        "finished",
        2,
        "cancelled",
        "2026-12-24T00:00:02.000000000Z",
        json!(["j:started"]),
    );
    let c0 = mk_cost(
        json!(3),
        json!([
            "2026-12-24T00:00:00.000000000Z",
            "2026-12-24T00:00:03.000000000Z"
        ]),
    );

    // Real calendar date validation (Feb 31 and year 0000) must invalidate.
    assert!(shadow_audit::parse_timestamp_ns("2026-02-31T00:00:00.000000000Z").is_err());
    assert!(shadow_audit::parse_timestamp_ns("2025-02-29T00:00:00.000000000Z").is_err());
    assert!(shadow_audit::parse_timestamp_ns("0000-01-01T00:00:00.000000000Z").is_err());
    assert!(shadow_audit::parse_timestamp_ns("2024-02-29T00:00:00.000000000Z").is_ok());

    // Cost row missing quantity or period must invalidate.
    let mut bad_cost = c0.clone();
    bad_cost.as_object_mut().unwrap().remove("quantity");
    bad_cost.as_object_mut().unwrap().remove("period");
    let evs = [e0.to_string(), e1.to_string(), e2.to_string()];
    let ev_refs: Vec<&str> = evs.iter().map(String::as_str).collect();
    let bc_s = bad_cost.to_string();
    let rec_bc =
        shadow_audit::reconcile_observations(&[inv.as_str()], &ev_refs, &[bc_s.as_str()]).unwrap();
    assert_eq!(rec_bc["invalid"], json!(1));
    assert_eq!(rec_bc["complete_chains"], json!(0));

    // Blank line and non-UTF-8 line in byte API must be counted as malformed without aborting.
    let c0_s = c0.to_string();
    let ev_bytes: Vec<&[u8]> = vec![
        e0.to_string().into_bytes().leak(),
        e1.to_string().into_bytes().leak(),
        e2.to_string().into_bytes().leak(),
        b"",
        b"\xff\xfe",
        b"secret",
    ];
    let rec_mal = shadow_audit::reconcile_observations_bytes(
        &[inv.as_bytes()],
        &ev_bytes,
        &[c0_s.as_bytes()],
    )
    .unwrap();
    assert_eq!(rec_mal["malformed"], json!(3));
    assert_eq!(rec_mal["complete_chains"], json!(1));
    assert_eq!(rec_mal["known_slot_seconds"], json!(3.0));

    // Conflicting event invalidates attempt; conflicting inventory errors.
    let mut e2_conflict = e2.clone();
    e2_conflict["outcome"] = json!("success");
    let ev_conflict = [
        e0.to_string(),
        e1.to_string(),
        e2.to_string(),
        e2_conflict.to_string(),
    ];
    let evc_refs: Vec<&str> = ev_conflict.iter().map(String::as_str).collect();
    assert_eq!(
        shadow_audit::reconcile_observations(&[inv.as_str()], &evc_refs, &[c0_s.as_str()]).unwrap()
            ["invalid"],
        json!(1)
    );
    let mut pin_conflict = pin.clone();
    pin_conflict["tree"] = json!("f".repeat(40));
    let inv2 = pin_conflict.to_string();
    assert!(
        shadow_audit::reconcile_observations(&[inv.as_str(), inv2.as_str()], &[], &[]).is_err()
    );

    // Clock step > 100ms invalidates.
    let mut e1_step = e1.clone();
    e1_step["utc"] = json!("2026-12-24T00:00:01.100000001Z");
    let ev_step = [e0.to_string(), e1_step.to_string(), e2.to_string()];
    let evs_refs: Vec<&str> = ev_step.iter().map(String::as_str).collect();
    assert_eq!(
        shadow_audit::reconcile_observations(&[inv.as_str()], &evs_refs, &[c0_s.as_str()]).unwrap()
            ["invalid"],
        json!(1)
    );

    // Missing schema field invalidates.
    for (is_cost, field) in [(false, "pool"), (false, "gap"), (true, "rate")] {
        if is_cost {
            let mut m = c0.clone();
            m.as_object_mut().unwrap().remove(field);
            let ms = m.to_string();
            assert_eq!(
                shadow_audit::reconcile_observations(&[inv.as_str()], &ev_refs, &[ms.as_str()])
                    .unwrap()["invalid"],
                json!(1)
            );
        } else {
            let mut m = e0.clone();
            m.as_object_mut().unwrap().remove(field);
            let ms = m.to_string();
            assert_eq!(
                shadow_audit::reconcile_observations(
                    &[inv.as_str()],
                    &[ms.as_str()],
                    &[c0_s.as_str()]
                )
                .unwrap()["invalid"],
                json!(1)
            );
        }
    }

    // 64 MiB cap constant exists and matches observations.py.
    assert_eq!(shadow_audit::MAX_OBSERVATION_BYTES, 64 * 1024 * 1024);
}

#[test]
fn sample_utc_handles_non_ascii_without_panicking() {
    assert!(evidence::sample_utc(&json!("éééééééééééééééé")).is_err());
    assert!(evidence::sample_utc(&json!("2026-12-24T00:00:00+é0:00")).is_err());
}

#[test]
fn inventory_bare_on_keys_emit_empty_string_like_baseloader() {
    let plan = evidence::source_inventory(repo_root(), evidence::DEFAULT_INVENTORY_BASE).unwrap();
    let wfs = plan["workflows"].as_object().unwrap();
    let mut bare_nulls = Vec::new();
    for (wf_name, wf) in wfs {
        if let Some(on_obj) = wf.get("on").and_then(Value::as_object) {
            for (k, v) in on_obj {
                if v.is_null() {
                    bare_nulls.push(format!("{wf_name}.on.{k}"));
                }
            }
        }
    }
    assert!(
        bare_nulls.is_empty(),
        "expected yaml.BaseLoader empty string for bare on.* keys, got null for: {bare_nulls:?}"
    );
}

#[test]
fn report_and_evidence_report_include_all_restored_summary_fields() {
    let root = repo_root();
    let rep = evidence::historical_report(root).unwrap();
    for lane in ["pr", "release"] {
        let l = &rep["lanes"][lane];
        assert!(
            l.get("billable_ms").is_some(),
            "missing billable_ms for {lane}"
        );
        assert!(
            l.get("outcome_durations").is_some_and(Value::is_object),
            "missing outcome_durations for {lane}"
        );
    }
    let cp = rep
        .get("critical_paths")
        .and_then(Value::as_object)
        .expect("missing critical_paths");
    assert!(cp.contains_key("51494735589"));
    assert!(cp.contains_key("51505053660"));

    let ev = evidence::evidence_report(root).unwrap();
    assert!(ev.get("case_study_deltas").is_some_and(Value::is_object));
    assert!(
        ev.get("live_attempt_pool_totals")
            .is_some_and(Value::is_array)
    );
    assert!(ev.get("live_admissions").is_some_and(Value::is_object));
}
