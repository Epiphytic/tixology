//! Rust port of `docs/ci-migration/test_checks.py` covering the 19-row / 80-checkpoint
//! catalog, 14 gate families, 7 pools, drift detection, admission parity (including
//! fail-closed event fields and `upstream_dependencies`), ontology-linked smoke selection,
//! and log/artifact parity checks.
//! Note: rejected-argv unit cases (`python3 -c`, `$FOO`, `${FOO}`, `$(id)`) are tested
//! inline below; `install` checkpoint environment assertions from the retired Python suite
//! were not all ported individually.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use serde_json::{Value, json};
use tixology_ci_ops::{
    convert::{self, ConvertOptions},
    migration::checks,
    process::sha256_hex,
};

const IMAGE_AMD64: &str = "ghcr.io/epiphytic/tixology-ci@sha256:527942e4c9b958cee5899ec9d60be6bf2d36951b07beae6602449b6bd9403ed8";

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

fn has_unexpanded_var(s: &str) -> bool {
    let b = s.as_bytes();
    for i in 0..b.len() {
        if b[i] == b'$'
            && let Some(&next) = b.get(i + 1)
            && (next.is_ascii_alphabetic() || next == b'_' || next == b'{' || next == b'(')
        {
            return true;
        }
    }
    false
}

#[test]
fn catalog_covers_all_workflows_calls_rows_pools_and_80_checkpoints() {
    let catalog = checks::build_catalog(repo_root()).unwrap();
    assert_eq!(
        catalog["workflows"],
        json!(["phase-checks", "release-checks", "workflow-handoffs"])
    );
    assert_eq!(
        catalog["composite_actions"],
        json!([".github/actions/rust-cache/action.yml"])
    );
    let mut call_ids: Vec<&str> = catalog["reusable_calls"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["id"].as_str().unwrap())
        .collect();
    call_ids.sort();
    assert_eq!(
        call_ids,
        vec![
            "phase-checks/release-checks",
            "phase-checks/workflow-handoffs"
        ]
    );

    let rows = catalog["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 19);
    let total_checkpoints: usize = rows
        .iter()
        .map(|r| r["checkpoints"].as_array().unwrap().len())
        .sum();
    assert_eq!(total_checkpoints, 80);

    let cids: BTreeSet<&str> = rows
        .iter()
        .map(|r| r["check_id"].as_str().unwrap())
        .collect();
    let gh_names: BTreeSet<&str> = rows
        .iter()
        .map(|r| r["github_check_name"].as_str().unwrap())
        .collect();
    let sh_names: BTreeSet<&str> = rows
        .iter()
        .map(|r| r["shadow_check_name"].as_str().unwrap())
        .collect();
    assert_eq!(cids.len(), 19);
    assert_eq!(gh_names.len(), 19);
    assert_eq!(sh_names.len(), 19);
    assert!(sh_names.iter().all(|s| s.starts_with("Tix shadow / ")));
    assert!(sh_names.is_disjoint(&gh_names));

    let gates: BTreeSet<&str> = rows
        .iter()
        .map(|r| r["gate_family"].as_str().unwrap())
        .collect();
    let expected_gates: BTreeSet<&str> = [
        "pr-smoke",
        "lint",
        "unit",
        "lean",
        "conformance-native",
        "conformance-worker",
        "preview-native",
        "preview-worker",
        "parity",
        "profile",
        "handoffs",
        "install",
        "rdf-preflight",
        "codex-native",
    ]
    .into_iter()
    .collect();
    assert_eq!(gates, expected_gates);

    let linux_rows = rows
        .iter()
        .filter(|r| r["platform"].as_str().unwrap().starts_with("linux/"))
        .count();
    let macos_rows = rows
        .iter()
        .filter(|r| r["platform"].as_str() == Some("darwin/arm64"))
        .count();
    assert_eq!(linux_rows, 14);
    assert_eq!(macos_rows, 5);
    assert_eq!(catalog["converted_linux_check_ids"], json!([]));
    let mut deferred: Vec<&str> = catalog["deferred_driver_check_ids"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    deferred.sort();
    assert_eq!(deferred, vec!["handoffs", "install", "smoke"]);
    assert_eq!(
        catalog["macos_native_check_ids"].as_array().unwrap().len(),
        5
    );
    assert_eq!(
        catalog["missing_by_reason"]["missing_macos_native"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        catalog["missing_by_reason"]["missing_driver"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        catalog["missing_by_reason"]["missing_prebuilt_image"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        catalog["missing_by_reason"]["missing_container_options_and_history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        catalog["missing_by_reason"]["missing_workspace_input_snapshot"]
            .as_array()
            .unwrap()
            .len(),
        8
    );

    let pools = catalog["pools"].as_object().unwrap();
    let pool_keys: BTreeSet<&str> = pools.keys().map(String::as_str).collect();
    let expected_pools: BTreeSet<&str> = [
        "pr-smoke-linux-arm64",
        "quality-linux-arm64",
        "quality-unit-tests-linux-arm64-tmpfs",
        "phase-linux-amd64",
        "rdf-ubuntu2204-linux-amd64",
        "rdf-ubuntu2204-linux-arm64",
        "release-darwin-arm64-native",
    ]
    .into_iter()
    .collect();
    assert_eq!(pool_keys, expected_pools);
    for (pid, pool) in pools {
        let len = pool["check_ids"].as_array().unwrap().len();
        assert!((1..=32).contains(&len), "pool {pid} size {len}");
    }

    for row in rows {
        let id = row["check_id"].as_str().unwrap();
        assert_ne!(row["conversion_status"].as_str(), Some("converted"));
        assert!(!row["blocking_reasons"].as_array().unwrap().is_empty());
        assert!(pools.contains_key(row["pool_id"].as_str().unwrap()));
        assert_eq!(
            row["permissions_ceiling"],
            json!({ "contents": "read", "packages": "read" })
        );
        let cps = row["checkpoints"].as_array().unwrap();
        assert!(cps.len() <= 32, "{id} has >32 checkpoints");
        for cp in cps {
            let t = cp["timeout"].as_u64().unwrap();
            assert!((1..=900).contains(&t));
        }
        if id == "quality/unit-tests" {
            assert_eq!(
                row["container_options"],
                json!("--tmpfs /tmp:rw,exec,nosuid,nodev,mode=1777")
            );
            assert_eq!(row["fetch_depth"], json!(0));
            assert!(
                row["host_prerequisites"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == "private_home_root")
            );
            assert_eq!(
                row["conversion_status"],
                json!("missing_container_options_and_history")
            );
        } else if row["job"] == "quality" {
            assert!(row["container_options"].is_null());
            assert_eq!(row["fetch_depth"], json!(1));
            assert_eq!(
                row["conversion_status"],
                json!("missing_workspace_input_snapshot")
            );
        }
        if id == "codex-native/0.179.0" {
            assert_eq!(
                row["step_conditions"]["codex_hook_marketplace_native"],
                json!(true)
            );
        } else if row["job"] == "codex-native" {
            assert_eq!(
                row["step_conditions"]["codex_hook_marketplace_native"],
                json!(false)
            );
        }
        if row["job"] == "codex-native" {
            let ver = row["matrix_variant"]["codex"].as_str().unwrap();
            let reqs = &row["checkpoint_requirements"];
            assert_eq!(
                reqs[format!("codex-upgrade-{ver}")]["env"]["TIX_QA_NATIVE_ASSIGNMENT_UPGRADE"],
                json!("1")
            );
            assert_eq!(
                reqs[format!("codex-launch-{ver}")]["env"]["PYTHONPATH"],
                json!("qa")
            );
            assert_eq!(
                reqs[format!("codex-registry-{ver}")]["env"]["PYTHONPATH"],
                json!("qa")
            );
            assert_eq!(row["conversion_status"], json!("missing_macos_native"));
        }
        if matches!(row["job"].as_str(), Some("smoke" | "install" | "handoffs")) {
            assert_eq!(row["conversion_status"], json!("missing_driver"));
        }
        if id.starts_with("rdf-preflight/")
            && row["platform"].as_str().unwrap().starts_with("linux/")
        {
            assert_eq!(row["conversion_status"], json!("missing_prebuilt_image"));
        }
        if id == "rdf-preflight/x86_64-apple-darwin" {
            assert_eq!(row["step_conditions"]["rosetta_required"], json!(true));
        } else if row["job"] == "rdf-preflight" {
            assert_eq!(row["step_conditions"]["rosetta_required"], json!(false));
        }
        if !row["rust_cache"].is_null() {
            assert_eq!(row["rust_cache"]["sccache_cache_size"], json!("256M"));
            assert_eq!(
                row["rust_cache"]["key_dimensions"],
                json!(["event_name", "ref", "arch", "image", "suite", "cargo_locks"])
            );
            assert_eq!(row["rust_cache"]["image"], row["image"]);
        }
    }
}

#[test]
fn convert_keeps_all_19_mci07_rows_missing_with_zero_unrunnable_locks() {
    let report = checks::verify_conversion(repo_root()).unwrap();
    assert_eq!(report["active"], json!(false));
    assert_eq!(report["rendered_mci07_rows"], json!([]));
    assert_eq!(
        report["missing_by_reason"]["missing_macos_native"]
            .as_array()
            .unwrap()
            .len(),
        5
    );
    assert_eq!(
        report["missing_by_reason"]["missing_driver"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        report["missing_by_reason"]["missing_prebuilt_image"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        report["missing_by_reason"]["missing_container_options_and_history"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        report["missing_by_reason"]["missing_workspace_input_snapshot"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    let mci07_missing: BTreeSet<&str> = report["missing_by_reason"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|v| v.as_array().unwrap().iter().filter_map(Value::as_str))
        .collect();
    assert_eq!(mci07_missing.len(), 19);
    let missing_set: BTreeSet<&str> = report["missing"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(mci07_missing.is_subset(&missing_set));
    assert_eq!(report["digest"].as_str().unwrap().len(), 64);
    assert_eq!(report["verified"], json!(true));
    assert_eq!(report["tamper_rejected"], json!(true));
    assert_eq!(report["waves_valid"], json!(true));
}

#[test]
fn no_python_c_wrappers_or_unexpanded_vars_in_catalog_argv() {
    let catalog = checks::build_catalog(repo_root()).unwrap();
    for row in catalog["rows"].as_array().unwrap() {
        for cp in row["checkpoints"].as_array().unwrap() {
            let argv = cp["argv"].as_array().unwrap();
            let first = argv[0].as_str().unwrap();
            let is_py_c = argv.len() >= 2
                && Path::new(first)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("python"))
                && argv[1..].iter().any(|a| a.as_str() == Some("-c"));
            assert!(!is_py_c, "python -c forbidden in {cp}");
            for arg in argv {
                assert!(!has_unexpanded_var(arg.as_str().unwrap()), "var in {arg}");
            }
        }
    }
    for bad in [
        json!(["python3", "-c", "print(1)"]),
        json!(["echo", "$FOO"]),
        json!(["echo", "${FOO}"]),
        json!(["echo", "$(id)"]),
    ] {
        let lock = json!({ "plan": { "checks": [{ "check_id": "bad", "argv": bad }] } });
        assert!(checks::check_rendered_argv("row/bad", &lock).is_err());
    }
    let preview = convert::convert_workflows(repo_root(), &ConvertOptions::default()).unwrap();
    let built = checks::build_convert_policy(repo_root(), &preview).unwrap();
    assert_eq!(built["policy"]["profiles"], json!({}));
    assert_eq!(built["rendered_mci07_rows"], json!([]));
}

#[test]
fn drift_detection_fails_closed() {
    let root = repo_root();
    let tmp = tempfile::tempdir().unwrap();
    let clone = tmp.path();
    for rel in [
        ".github/workflows/phase-checks.yml",
        ".github/workflows/release-checks.yml",
        ".github/workflows/workflow-handoffs.yml",
        ".github/actions/rust-cache/action.yml",
    ] {
        let dst = clone.join(rel);
        fs::create_dir_all(dst.parent().unwrap()).unwrap();
        fs::write(&dst, fs::read(root.join(rel)).unwrap()).unwrap();
    }
    // 1. Escalated permissions
    let wf = clone.join(".github/workflows/workflow-handoffs.yml");
    let orig = fs::read_to_string(&wf).unwrap();
    fs::write(&wf, orig.replace("contents: read", "contents: write")).unwrap();
    assert!(checks::load_sources(clone).is_err());
    fs::write(&wf, &orig).unwrap();

    // 2. Image digest drift
    let pc = clone.join(".github/workflows/phase-checks.yml");
    let pc_orig = fs::read_to_string(&pc).unwrap();
    let amd_digest = IMAGE_AMD64.split('@').nth(1).unwrap();
    fs::write(
        &pc,
        pc_orig.replace(amd_digest, &format!("sha256:{}", "0".repeat(64))),
    )
    .unwrap();
    assert!(checks::load_sources(clone).is_err());
    fs::write(&pc, &pc_orig).unwrap();

    // 3. Unexpected extra job
    let rc = clone.join(".github/workflows/release-checks.yml");
    let rc_orig = fs::read_to_string(&rc).unwrap();
    fs::write(
        &rc,
        format!(
            "{rc_orig}\n  extra:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo x\n"
        ),
    )
    .unwrap();
    assert!(checks::build_catalog(clone).is_err());
    fs::write(&rc, &rc_orig).unwrap();

    // 4. Step command mutation
    fs::write(&pc, pc_orig.replace("make \"$SUITE\"", "true")).unwrap();
    assert!(checks::build_catalog(clone).is_err());
    fs::write(&pc, &pc_orig).unwrap();

    // 5. Concurrency mutation
    fs::write(
        &wf,
        orig.replace("cancel-in-progress: false", "cancel-in-progress: true"),
    )
    .unwrap();
    assert!(checks::build_catalog(clone).is_err());
    fs::write(&wf, &orig).unwrap();

    // 6. Deleting ordinary-handoff.sh
    let pruned: String = orig
        .lines()
        .filter(|l| !l.contains("ordinary-handoff.sh"))
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&wf, pruned).unwrap();
    assert!(checks::build_catalog(clone).is_err());
}

#[test]
fn no_silently_dropped_workflow_commands_and_complete_requirements() {
    let catalog = checks::build_catalog(repo_root()).unwrap();
    let by_id: BTreeMap<&str, &Value> = catalog["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["check_id"].as_str().unwrap(), r))
        .collect();
    let all_text = |cid: &str| -> String {
        by_id[cid]["checkpoints"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cp| {
                cp["argv"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|a| a.as_str().unwrap())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let smoke_text = all_text("smoke");
    for tok in [
        "test_workflows",
        "test_apple_release",
        "qa/plugin_discovery.py",
        "test_phased_worker.py",
        "qa/test_stop_supervisor.py",
        "qa/test_host_lifecycle.py",
        "qa/test_other_host_lifecycle.py",
        "qa/agent_turn.py",
        ".github/scripts/pr_smoke.py check-rust",
    ] {
        assert!(smoke_text.contains(tok), "smoke missing {tok}");
    }
    let install_text = all_text("install");
    for tok in [
        "test_phased_worker.py",
        "qa/agent_turn.py",
        "qa/agent_activity.py",
        "qa/test_command_activity.py",
        "qa/installer.sh",
        "cargo install --locked --path crates/cli",
        "cargo build --locked --release --manifest-path crates/cli/Cargo.toml --bin tix",
        "--verify-dep-info",
        "tixology",
        "qa/secret-service.sh",
        "dbus-run-session",
    ] {
        assert!(install_text.contains(tok), "install missing {tok}");
    }
    let handoffs_text = all_text("handoffs");
    for tok in [
        "qa/ordinary-handoff.sh",
        "qa/test_native_pool_observer_restartability.py native",
        "qa/test_native_pool_observer_restartability.py workerd",
    ] {
        assert!(handoffs_text.contains(tok), "handoffs missing {tok}");
    }
    assert_eq!(by_id["smoke"]["checkpoints"].as_array().unwrap().len(), 17);
    assert_eq!(
        by_id["install"]["checkpoints"].as_array().unwrap().len(),
        20
    );
    assert_eq!(
        by_id["handoffs"]["checkpoints"].as_array().unwrap().len(),
        14
    );

    let smoke_reqs = &by_id["smoke"]["checkpoint_requirements"];
    for cp in by_id["smoke"]["checkpoints"].as_array().unwrap() {
        let id = cp["check_id"].as_str().unwrap();
        assert_eq!(smoke_reqs[id]["env"]["CARGO_BUILD_JOBS"], json!("2"));
        assert_eq!(smoke_reqs[id]["env"]["PYTHONDONTWRITEBYTECODE"], json!("1"));
    }
    assert_eq!(
        smoke_reqs["smoke-release-scripts"]["env"]["PYTHONPATH"],
        json!(".github/scripts")
    );
    assert_eq!(smoke_reqs["smoke-release-scripts"]["umask"], json!("0002"));
    assert_eq!(
        smoke_reqs["smoke-check-rust"]["env"]["RUST_MANIFESTS"],
        json!("steps.changed.outputs.rust")
    );
    let handoffs_reqs = &by_id["handoffs"]["checkpoint_requirements"];
    for cp in by_id["handoffs"]["checkpoints"].as_array().unwrap() {
        let id = cp["check_id"].as_str().unwrap();
        assert_eq!(
            handoffs_reqs[id]["env"]["CARGO_TARGET_DIR"],
            json!("<RUNNER_TEMP>/handoff-target")
        );
    }
}

#[test]
fn matched_revision_admission_parity_and_upstream_blocking() {
    let root = repo_root();
    let base_event = json!({
        "event_name": "pull_request",
        "ref": "refs/pull/42/merge",
        "base_sha": "b".repeat(40),
        "head_sha": "a".repeat(40),
        "tree_sha": "c".repeat(40),
        "head_repo_id": 123,
        "base_repo_id": 123,
        "pr_number": 42,
        "run_id": 9001,
        "run_attempt": 1,
        "changed_paths": [".github/workflows/phase-checks.yml", "crates/cli/src/main.rs"],
        "upstream_dependencies": { "release/select": "passed" },
    });

    // PR attempt 1
    let gh = checks::evaluate_admission("github", root, &base_event).unwrap();
    let tx = checks::evaluate_admission("tix", root, &base_event).unwrap();
    assert_eq!(gh["admitted_checks"], json!(["smoke"]));
    assert_eq!(gh["concurrency_group"], json!("phase-trial-42"));
    assert_eq!(gh["cancel_in_progress"], json!(true));
    assert_eq!(gh["selected_smoke_checks"], tx["selected_smoke_checks"]);
    assert_eq!(tx["selected_smoke_checks"]["release"], json!("true"));
    assert_eq!(tx["selected_smoke_checks"]["plugin"], json!("false"));
    assert!(
        tx["selected_smoke_checks"]["rust"]
            .as_str()
            .unwrap()
            .contains("crates/cli/Cargo.toml")
    );
    let mut row_res = BTreeMap::new();
    row_res.insert("smoke".to_owned(), "passed".to_owned());
    assert_eq!(
        checks::compare_outcomes(&gh, &tx, &row_res).unwrap()["verdict"],
        json!("passed")
    );

    // PR attempt 2 disables cancellation
    let mut att2 = base_event.clone();
    att2["run_attempt"] = json!(2);
    let gh2 = checks::evaluate_admission("github", root, &att2).unwrap();
    let tx2 = checks::evaluate_admission("tix", root, &att2).unwrap();
    assert_eq!(gh2["concurrency_group"], json!("phase-suite-9001-2"));
    assert_eq!(gh2["cancel_in_progress"], json!(false));
    assert_eq!(tx2["cancel_in_progress"], json!(false));

    // Non-matching paths, fork PR, non-main push skip
    for mut ev in [base_event.clone(), base_event.clone(), base_event.clone()] {
        let _ = &mut ev;
    }
    let mut docs_ev = base_event.clone();
    docs_ev["changed_paths"] = json!(["README.md", "releases/v1.51.0.md"]);
    let mut fork_ev = base_event.clone();
    fork_ev["head_repo_id"] = json!(999);
    let mut feat_ev = base_event.clone();
    feat_ev["event_name"] = json!("push");
    feat_ev["ref"] = json!("refs/heads/feature");
    feat_ev["changed_paths"] = json!(["src/lib.rs"]);
    for ev in [docs_ev, fork_ev, feat_ev] {
        let g = checks::evaluate_admission("github", root, &ev).unwrap();
        let t = checks::evaluate_admission("tix", root, &ev).unwrap();
        assert_eq!(g["admitted_checks"], json!([]));
        assert_eq!(t["admitted_checks"], json!([]));
        assert_eq!(
            checks::compare_outcomes(&g, &t, &BTreeMap::new()).unwrap()["verdict"],
            json!("skipped")
        );
    }

    // Main push expands 18 checks without fail-fast
    let mut main_ev = base_event.clone();
    main_ev["event_name"] = json!("push");
    main_ev["ref"] = json!("refs/heads/main");
    main_ev["changed_paths"] = json!(["releases/v1.51.0.md"]);
    let ghm = checks::evaluate_admission("github", root, &main_ev).unwrap();
    let txm = checks::evaluate_admission("tix", root, &main_ev).unwrap();
    let admitted = ghm["admitted_checks"].as_array().unwrap();
    assert_eq!(admitted.len(), 18);
    assert_eq!(ghm["admitted_checks"], txm["admitted_checks"]);
    assert!(!admitted.iter().any(|v| v == "smoke"));
    let mut results: BTreeMap<String, String> = admitted
        .iter()
        .map(|v| (v.as_str().unwrap().to_owned(), "passed".to_owned()))
        .collect();
    results.insert("quality/lean".to_owned(), "failed".to_owned());
    let cmp = checks::compare_outcomes(&ghm, &txm, &results).unwrap();
    assert_eq!(cmp["verdict"], json!("failed"));
    assert_eq!(cmp["cancelled_siblings"], json!([]));
    assert_eq!(cmp["failed_checks"], json!(["quality/lean"]));

    // Upstream failure/cancel/skip blocks downstream
    for dep_state in ["failed", "cancelled", "skipped"] {
        let mut bev = main_ev.clone();
        bev["upstream_dependencies"] = json!({ "release/select": dep_state });
        let g = checks::evaluate_admission("github", root, &bev).unwrap();
        let t = checks::evaluate_admission("tix", root, &bev).unwrap();
        assert_eq!(g["admitted_checks"], json!([]));
        assert_eq!(
            g["blocked_reason"],
            json!(format!("upstream release/select {dep_state}"))
        );
        assert_eq!(
            checks::compare_outcomes(&g, &t, &BTreeMap::new()).unwrap()["verdict"],
            json!("blocked")
        );
    }

    // Mismatch rejected
    let mut bad_tx = tx.clone();
    bad_tx["cancel_in_progress"] = json!(false);
    assert!(checks::compare_outcomes(&gh, &bad_tx, &row_res).is_err());
}

#[test]
fn evaluate_admission_fails_closed_on_missing_or_mistyped_event_fields() {
    let root = repo_root();
    let base_pr = json!({
        "event_name": "pull_request",
        "ref": "refs/pull/42/merge",
        "head_repo_id": 123,
        "base_repo_id": 123,
        "pr_number": 42,
        "run_id": 9001,
        "run_attempt": 1,
        "changed_paths": [".github/workflows/phase-checks.yml"],
    });
    let base_push = json!({
        "event_name": "push",
        "ref": "refs/heads/main",
        "run_id": 9001,
        "run_attempt": 1,
        "changed_paths": ["README.md"],
    });

    // Missing or mistyped pr_number on PR attempt 1
    let mut no_pr = base_pr.clone();
    no_pr.as_object_mut().unwrap().remove("pr_number");
    assert!(checks::evaluate_admission("github", root, &no_pr).is_err());
    let mut bool_pr = base_pr.clone();
    bool_pr["pr_number"] = json!(true);
    assert!(checks::evaluate_admission("github", root, &bool_pr).is_err());

    // String pr_number must not silently become phase-trial-0
    let mut str_pr = base_pr.clone();
    str_pr["pr_number"] = json!("x");
    assert!(checks::evaluate_admission("github", root, &str_pr).is_err());

    // Missing/mistyped run_attempt on PR or push
    let mut no_att = base_pr.clone();
    no_att.as_object_mut().unwrap().remove("run_attempt");
    assert!(checks::evaluate_admission("github", root, &no_att).is_err());
    let mut str_att = base_pr.clone();
    str_att["run_attempt"] = json!("1");
    assert!(checks::evaluate_admission("github", root, &str_att).is_err());

    // Missing/mistyped run_id or ref on main push
    let mut no_run = base_push.clone();
    no_run.as_object_mut().unwrap().remove("run_id");
    assert!(checks::evaluate_admission("github", root, &no_run).is_err());
    let mut no_run_att = base_push.clone();
    no_run_att.as_object_mut().unwrap().remove("run_attempt");
    assert!(checks::evaluate_admission("github", root, &no_run_att).is_err());
    let mut no_ref = base_push.clone();
    no_ref.as_object_mut().unwrap().remove("ref");
    assert!(checks::evaluate_admission("github", root, &no_ref).is_err());

    // Missing event_name
    let mut no_ev = base_push.clone();
    no_ev.as_object_mut().unwrap().remove("event_name");
    assert!(checks::evaluate_admission("github", root, &no_ev).is_err());

    // Non-string changed_paths entry
    let mut bad_paths = base_pr.clone();
    bad_paths["changed_paths"] = json!([123]);
    assert!(checks::evaluate_admission("github", root, &bad_paths).is_err());
    let mut non_arr_paths = base_pr.clone();
    non_arr_paths["changed_paths"] = json!("README.md");
    assert!(checks::evaluate_admission("github", root, &non_arr_paths).is_err());
}

#[test]
fn smoke_select_includes_ontology_linked_workflow_lean_gate() {
    let root = repo_root();
    for path in ["crates/cli/src/agent.rs", "crates/domain/src/tasks.rs"] {
        let sel = checks::pr_smoke_select(root, &[path]).unwrap();
        let rust = sel["rust"].as_str().unwrap_or("");
        assert!(
            rust.split_whitespace()
                .any(|m| m == "crates/workflow-lean/Cargo.toml"),
            "expected {path} to select crates/workflow-lean/Cargo.toml, got: {rust}"
        );
    }
}

#[test]
fn logs_and_artifacts_parity_and_tamper_rejection() {
    let log = b"Tree deadbeef, image ghcr.io/epiphytic/tixology-ci@sha256:00, suite profile\nnative signed read n=100 p95=2 ms\nworker signed read n=100 p95=9 ms\n";
    let md = format!(
        "### profile at `{}` \u{2014} success\n\n    native signed read n=100 p95=2 ms\n    worker signed read n=100 p95=9 ms\n",
        "a".repeat(40)
    );
    let ok = checks::compare_logs_and_artifacts(
        "profile",
        &"a".repeat(40),
        1,
        "success",
        log,
        md.as_bytes(),
        "phase-profile-1",
        30,
        log,
        md.as_bytes(),
        true,
        &sha256_hex(log),
        log,
        None,
    )
    .unwrap();
    assert_eq!(ok["matched"], json!(true));
    assert_eq!(ok["measurements"].as_array().unwrap().len(), 2);

    let fail_log = b"error: assertion failed\n";
    let fail_md = format!("### lint at `{}` \u{2014} failure\n\n", "a".repeat(40));
    let tail = vec!["error: assertion failed".to_owned()];
    let fail_ok = checks::compare_logs_and_artifacts(
        "lint",
        &"a".repeat(40),
        1,
        "failure",
        fail_log,
        fail_md.as_bytes(),
        "phase-lint-1",
        30,
        fail_log,
        fail_md.as_bytes(),
        true,
        &sha256_hex(fail_log),
        fail_log,
        Some(&tail),
    )
    .unwrap();
    assert_eq!(fail_ok["matched"], json!(true));

    // Incomplete archive rejected
    assert!(
        checks::compare_logs_and_artifacts(
            "lint",
            &"a".repeat(40),
            1,
            "failure",
            fail_log,
            fail_md.as_bytes(),
            "phase-lint-1",
            30,
            fail_log,
            fail_md.as_bytes(),
            false,
            &sha256_hex(fail_log),
            fail_log,
            Some(&tail),
        )
        .is_err()
    );
    // Artifact bytes mismatch rejected
    assert!(
        checks::compare_logs_and_artifacts(
            "lint",
            &"a".repeat(40),
            1,
            "failure",
            fail_log,
            fail_md.as_bytes(),
            "phase-lint-1",
            30,
            b"wrong",
            fail_md.as_bytes(),
            true,
            &sha256_hex(fail_log),
            fail_log,
            Some(&tail),
        )
        .is_err()
    );
    // Digest mismatch rejected
    assert!(
        checks::compare_logs_and_artifacts(
            "lint",
            &"a".repeat(40),
            1,
            "failure",
            fail_log,
            fail_md.as_bytes(),
            "phase-lint-1",
            30,
            fail_log,
            fail_md.as_bytes(),
            true,
            &"0".repeat(64),
            fail_log,
            Some(&tail),
        )
        .is_err()
    );
}
