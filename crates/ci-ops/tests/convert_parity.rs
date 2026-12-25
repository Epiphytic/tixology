//! Differential and contract tests for `tixology_ci_ops::convert` matching
//! `.agents/skills/actions-to-tix/scripts/convert.py`.

use std::{fs, os::unix::fs::symlink, path::Path};

use serde_json::{Value, json};
use tixology_ci_ops::convert::{ConvertOptions, convert_workflows};

const SAMPLE: &str = "on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test --frozen\n";

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn sample_container_profile() -> Value {
    json!({
        "version": 1,
        "platform": "linux/amd64",
        "tools": {"cargo": "1.92.0"},
        "image": format!("example/ci@sha256:{}", "a".repeat(64)),
        "inputs": ["Cargo.lock"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [{
            "check_id": "unit",
            "version": "1",
            "argv": ["cargo", "test", "--frozen"],
            "timeout": 800,
            "cwd": "."
        }]
    })
}

fn assert_no_canary_in_dir(dir: &Path) {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(cur).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                stack.push(path);
            } else if path.is_file() {
                let bytes = fs::read(&path).unwrap();
                assert!(
                    !bytes.windows(6).any(|w| w == b"CANARY"),
                    "CANARY leaked into {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn full_repository_conversion_matches_convert_py_counts_digest_and_waves() {
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let plan = convert_workflows(&repo_root, &ConvertOptions::default()).unwrap();
    assert_eq!(plan["active"], false);
    assert_eq!(plan["files"].as_array().unwrap().len(), 10);
    assert_eq!(plan["jobs"].as_array().unwrap().len(), 17);
    assert_eq!(plan["rows"].as_object().unwrap().len(), 36);
    assert_eq!(plan["missing"].as_array().unwrap().len(), 33);
    assert_eq!(
        plan["source"],
        "4fd9a8ea6c6b1975e61440b1dfe70eaab9cd0c2ceb563722413152bd0f92dded"
    );
    assert_eq!(
        plan["waves"],
        json!([
            [0, 1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16],
            [2, 3],
            [12],
            [13],
            [14]
        ])
    );
    assert_eq!(plan["profiles"], json!({}));
    assert!(plan.get("selected").is_none());
    assert_eq!(plan["digest"].as_str().unwrap().len(), 64);
}

#[test]
fn matrix_expansion_exclude_include_and_limits() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    write_file(
        &repo.join(".github/workflows/check.yml"),
        &format!(
            "{SAMPLE}    strategy:\n      matrix:\n        os: [a, b]\n        v: [1, 2]\n        exclude: [{{os: a, v: 2}}]\n        include:\n          - {{os: a, v: 1, extra: yes}}\n          - {{os: c, v: 3}}\n"
        ),
    );
    let plan = convert_workflows(&repo, &ConvertOptions::default()).unwrap();
    let rows = plan["jobs"][0]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0], "j0r0");
    assert_eq!(rows[3], "j0r3");

    // Verify exact row digest for merged include row (a, 1, extra=yes) and Cartesian order.
    let expected_r0 =
        tixology_ci_ops::ci_lock::digest(&json!({"os": "a", "v": "1", "extra": "yes"})).unwrap();
    let expected_r1 = tixology_ci_ops::ci_lock::digest(&json!({"os": "b", "v": "1"})).unwrap();
    let expected_r2 = tixology_ci_ops::ci_lock::digest(&json!({"os": "b", "v": "2"})).unwrap();
    let expected_r3 = tixology_ci_ops::ci_lock::digest(&json!({"os": "c", "v": "3"})).unwrap();
    assert_eq!(plan["rows"]["j0r0"], expected_r0);
    assert_eq!(plan["rows"]["j0r1"], expected_r1);
    assert_eq!(plan["rows"]["j0r2"], expected_r2);
    assert_eq!(plan["rows"]["j0r3"], expected_r3);

    // Include-only matrix.
    write_file(
        &repo.join(".github/workflows/check.yml"),
        &format!(
            "{SAMPLE}    strategy:\n      matrix:\n        include:\n          - {{arch: amd64}}\n          - {{arch: arm64}}\n"
        ),
    );
    let inc_only = convert_workflows(&repo, &ConvertOptions::default()).unwrap();
    assert_eq!(inc_only["jobs"][0]["rows"].as_array().unwrap().len(), 2);

    // Expression matrix -> unsupported-matrix, empty rows.
    write_file(
        &repo.join(".github/workflows/check.yml"),
        &format!("{SAMPLE}    strategy:\n      matrix: '${{{{ fromJSON(inputs.data) }}}}'\n"),
    );
    let expr_plan = convert_workflows(&repo, &ConvertOptions::default()).unwrap();
    assert_eq!(expr_plan["jobs"][0]["rows"], json!([]));
    assert!(
        expr_plan["jobs"][0]["review"]
            .as_array()
            .unwrap()
            .contains(&json!("unsupported-matrix"))
    );

    // Matrix > 256 rows -> unsupported-matrix.
    let vals: Vec<String> = (0..17).map(|i| i.to_string()).collect();
    write_file(
        &repo.join(".github/workflows/check.yml"),
        &format!(
            "{SAMPLE}    strategy:\n      matrix:\n        a: [{}]\n        b: [{}]\n",
            vals.join(","),
            vals.join(",")
        ),
    );
    let huge = convert_workflows(&repo, &ConvertOptions::default()).unwrap();
    assert_eq!(huge["jobs"][0]["rows"], json!([]));
    assert!(
        huge["jobs"][0]["review"]
            .as_array()
            .unwrap()
            .contains(&json!("unsupported-matrix"))
    );
}

#[test]
fn transitive_reusable_composite_cycles_and_non_composite_refusal() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let out = tmp.path().join("out");
    write_file(
        &repo.join(".github/workflows/check.yml"),
        "on: workflow_dispatch\njobs:\n  reuse:\n    uses: ./.github/workflows/reuse.yaml\n  next:\n    needs: reuse\n    runs-on: macos-latest\n    timeout-minutes: 90\n    unknown-gate: CANARY\n    steps:\n      - uses: ./.github/actions/example\n      - uses: actions/upload-artifact@v4\n",
    );
    write_file(
        &repo.join(".github/workflows/reuse.yaml"),
        &SAMPLE.replace("push", "workflow_call"),
    );
    write_file(
        &repo.join(".github/actions/example/action.yaml"),
        "runs: {using: composite, steps: [{run: 'echo CANARY'}]}\n",
    );
    let plan = convert_workflows(
        &repo,
        &ConvertOptions {
            out: Some(&out),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(plan["files"].as_array().unwrap().len(), 3);
    assert_eq!(plan["jobs"][0]["calls"], json!({"0": 2}));
    assert_eq!(plan["jobs"][0]["callee_jobs"], json!([2]));
    assert_eq!(plan["waves"], json!([[2], [0], [1]]));
    assert_eq!(plan["missing"], json!(["j1r0", "j2r0"]));
    assert_eq!(plan["jobs"][1]["calls"], json!({"1": 0}));
    let composite = &plan["files"][0];
    assert!(
        composite["review"]
            .as_array()
            .unwrap()
            .contains(&json!("unsupported-command"))
    );
    assert_no_canary_in_dir(&out);

    // Non-composite (node20 / docker) local action refused.
    write_file(
        &repo.join(".github/actions/example/action.yaml"),
        "runs: {using: node20, main: index.js}\n",
    );
    let err = convert_workflows(&repo, &ConvertOptions::default()).unwrap_err();
    assert_eq!(err.exit_code(), 2);

    write_file(
        &repo.join(".github/actions/example/action.yaml"),
        "runs: {using: docker, image: Dockerfile}\n",
    );
    assert!(convert_workflows(&repo, &ConvertOptions::default()).is_err());

    // Cycle refused.
    write_file(
        &repo.join(".github/actions/example/action.yaml"),
        "runs: {using: composite, steps: [{run: 'echo ok'}]}\n",
    );
    write_file(
        &repo.join(".github/workflows/reuse.yaml"),
        "on: workflow_call\njobs:\n  back:\n    uses: ./.github/workflows/check.yml\n",
    );
    assert!(convert_workflows(&repo, &ConvertOptions::default()).is_err());

    // Path escape refused.
    write_file(
        &repo.join(".github/workflows/check.yml"),
        "on: push\njobs:\n  a:\n    uses: ./../../CANARY\n",
    );
    let err = convert_workflows(&repo, &ConvertOptions::default()).unwrap_err();
    assert!(!err.to_string().contains("CANARY"));
}

#[test]
fn fixed_review_diagnostics_omit_source_scalars() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let out = tmp.path().join("out");
    write_file(
        &repo.join(".github/workflows/check.yml"),
        "on:\n  workflow_dispatch:\n  push:\n    branches: [main]\nconcurrency:\n  group: CANARY-group\n  cancel-in-progress: false\njobs:\n  build:\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n          - arch: amd64\n            labels: [self-hosted, Linux, X64, CANARY]\n    runs-on:\n      group: CANARY-runner-group\n      labels: ${{ matrix.labels }}\n    concurrency:\n      group: CANARY-dyn\n      cancel-in-progress: ${{ github.event_name == 'pull_request' }}\n    timeout-minutes: 90\n    unknown-field: CANARY\n    steps:\n      - uses: actions/cache@v4\n      - uses: actions/download-artifact@v4\n      - uses: some/ext@v1\n      - if: always() && steps.build.outputs.image != ''\n        run: echo CANARY\n  mac:\n    runs-on: [self-hosted, macOS, ARM64, CANARY]\n    concurrency:\n      group: CANARY-mac\n      cancel-in-progress: true\n    steps:\n      - run: cargo test --frozen\n  remote:\n    uses: org/repo/.github/workflows/r.yml@main\n  custom:\n    runs-on: custom-label\n    steps:\n      - uses: actions/upload-artifact@v4\n",
    );
    let plan = convert_workflows(
        &repo,
        &ConvertOptions {
            out: Some(&out),
            ..Default::default()
        },
    )
    .unwrap();
    let file_rev: Vec<&str> = plan["files"][0]["review"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(file_rev.contains(&"serialize-concurrency"));

    let b_rev: Vec<&str> = plan["jobs"][0]["review"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected in [
        "self-hosted-runner",
        "fail-fast-false",
        "always-cleanup",
        "dynamic-concurrency",
        "lease-limit",
        "unknown",
        "actions/cache",
        "actions/download-artifact",
        "external-action",
        "unsupported-command",
        "resolve-platform",
    ] {
        assert!(b_rev.contains(&expected), "missing {expected} in {b_rev:?}");
    }
    let m_rev: Vec<&str> = plan["jobs"][1]["review"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    for expected in [
        "self-hosted-runner",
        "native-macos",
        "unsupported-platform",
        "cancel-in-progress",
    ] {
        assert!(m_rev.contains(&expected), "missing {expected} in {m_rev:?}");
    }
    let r_rev: Vec<&str> = plan["jobs"][2]["review"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(r_rev.contains(&"unsupported-remote-workflow"));
    let c_rev: Vec<&str> = plan["jobs"][3]["review"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(c_rev.contains(&"actions/upload-artifact"));
    assert!(c_rev.contains(&"resolve-platform"));
    assert_no_canary_in_dir(&out);
}

#[test]
fn profiles_admission_verify_tamper_and_selection_rules() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let out = tmp.path().join("candidate");
    let policy_path = tmp.path().join("policy.json");

    write_file(&repo.join("Cargo.lock"), "input");
    write_file(&repo.join("Dockerfile"), "FROM scratch\n");
    write_file(&repo.join("probe.py"), "print('ok')\n");
    write_file(&repo.join(".github/workflows/check.yml"), SAMPLE);
    write_file(
        &repo.join(".github/workflows/img.yml"),
        "on:\n  workflow_dispatch:\n  push:\n    branches: [main]\n    paths: [Dockerfile]\n  pull_request:\n    branches: [main]\n    paths: ['src/**']\n    types: [opened, synchronize]\nconcurrency:\n  group: phase-images-${{ github.ref }}\n  cancel-in-progress: false\njobs:\n  build:\n    permissions:\n      contents: read\n      packages: write\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo build\n",
    );
    write_file(
        &repo.join(".github/workflows/mac.yml"),
        "on: workflow_dispatch\njobs:\n  qualify:\n    runs-on: [self-hosted, macOS, ARM64]\n    steps:\n      - run: python3 -B probe.py\n",
    );
    // Unselected workflow should be excluded when --workflow is passed.
    write_file(
        &repo.join(".github/workflows/other.yml"),
        "on: push\njobs:\n  ign:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo CANARY\n",
    );

    let selected = vec![
        ".github/workflows/check.yml".to_string(),
        ".github/workflows/img.yml".to_string(),
        ".github/workflows/mac.yml".to_string(),
    ];
    let preview = convert_workflows(
        &repo,
        &ConvertOptions {
            workflows: Some(&selected),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(preview["selected"], json!(selected));
    assert_eq!(preview["files"].as_array().unwrap().len(), 3);

    // Duplicate, outside, wrong suffix, and symlink workflow selections refused.
    let dup = vec![
        ".github/workflows/check.yml".to_string(),
        ".github/workflows/check.yml".to_string(),
    ];
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&dup),
                ..Default::default()
            }
        )
        .is_err()
    );
    for bad in [
        "docs/not.yml",
        ".github/workflows/check.txt",
        ".github/workflows/../workflows/check.yml",
    ] {
        let sel = vec![bad.to_string()];
        assert!(
            convert_workflows(
                &repo,
                &ConvertOptions {
                    workflows: Some(&sel),
                    ..Default::default()
                }
            )
            .is_err(),
            "should reject {bad}"
        );
    }

    let container = sample_container_profile();
    let builder = json!({
        "kind": "image-builder",
        "version": 1,
        "platform": "linux/amd64",
        "runner_group": "epiphytic-ci",
        "runner_labels": ["self-hosted", "Linux", "X64"],
        "recipe": "Dockerfile",
        "context": "none",
        "offline_verify": true,
        "cleanup_always": true,
        "registry": {
            "mode": "shadow",
            "target": "127.0.0.1:5000/shadow/tixology-ci",
            "forbidden_targets": [
                "ghcr.io/epiphytic/tixology-ci",
                "ghcr.io/",
                "docker.io/",
                "gcr.io/",
                "registry-1.docker.io/"
            ],
            "credential_broker": "shadow-registry-broker"
        },
        "tools": {"python3": "3.11.0"},
        "inputs": ["Dockerfile"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [{"check_id": "build", "version": "1", "argv": ["python3", "probe.py"], "cwd": ".", "timeout": 900}]
    });
    let host = json!({
        "kind": "host",
        "version": 1,
        "platform": "darwin/arm64",
        "runner_group": "epiphytic-ci",
        "runner_labels": ["self-hosted", "macOS", "ARM64"],
        "volume": "checkout",
        "tools": {"python3": "3.11.0"},
        "inputs": ["probe.py"],
        "fixtures": [],
        "fetch_refs": [],
        "checks": [{"check_id": "qualify", "version": "1", "argv": ["python3", "-B", "probe.py"], "cwd": ".", "timeout": 900}]
    });
    let admission = json!({
        "1": {
            "events": ["push", "pull_request", "workflow_dispatch"],
            "push": {"branches": ["main"]},
            "pull_request": {
                "branches": ["main"],
                "paths": ["src/**"],
                "types": ["opened", "synchronize"],
                "same_repo_only": true
            },
            "workflow_dispatch": true,
            "ref_guard": null,
            "concurrency": {
                "group": "phase-images-${{ github.ref }}",
                "cancel_in_progress": "pull_request_attempt_1"
            },
            "fail_fast": false,
            "permissions": {"contents": "read", "packages": "write"},
            "shadow_isolation": true
        },
        "2": {
            "events": ["workflow_dispatch"],
            "workflow_dispatch": true,
            "ref_guard": "refs/heads/main",
            "concurrency": {
                "group": "mac",
                "cancel_in_progress": "pull_request"
            },
            "fail_fast": true,
            "permissions": {"contents": "read"},
            "shadow_isolation": false
        }
    });
    let policy = json!({
        "source": preview["source"],
        "profiles": {
            "j0r0": container,
            "j1r0": builder,
            "j2r0": host
        },
        "admission": admission
    });
    write_file(&policy_path, &serde_json::to_string(&policy).unwrap());

    let plan = convert_workflows(
        &repo,
        &ConvertOptions {
            workflows: Some(&selected),
            policy: Some(&policy_path),
            out: Some(&out),
            verify: None,
        },
    )
    .unwrap();
    assert_eq!(plan["missing"], json!([]));
    assert!(out.join("j0r0/ci.lock.json").is_file());
    assert!(out.join("j0r0/devcontainer.json").is_file());
    assert!(out.join("j1r0/builder.lock.json").is_file());
    assert!(out.join("j2r0/host.lock.json").is_file());
    assert!(out.join("admission.json").is_file());
    assert_no_canary_in_dir(&out);

    // Idempotent rerun + --verify success and mismatch.
    let rerun = convert_workflows(
        &repo,
        &ConvertOptions {
            workflows: Some(&selected),
            policy: Some(&policy_path),
            out: Some(&out),
            verify: Some(plan["digest"].as_str().unwrap()),
        },
    )
    .unwrap();
    assert_eq!(plan, rerun);
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: Some(&out),
                verify: Some(&"0".repeat(64)),
            },
        )
        .is_err()
    );

    // Extra file, tamper, and symlink refused.
    fs::write(out.join("extra"), "x").unwrap();
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: Some(&out),
                verify: None,
            },
        )
        .is_err()
    );
    fs::remove_file(out.join("extra")).unwrap();

    let saved = fs::read(out.join("admission.json")).unwrap();
    fs::write(out.join("admission.json"), "{}").unwrap();
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: Some(&out),
                verify: Some(plan["digest"].as_str().unwrap()),
            },
        )
        .is_err()
    );
    fs::write(out.join("admission.json"), saved).unwrap();

    let copy = tmp.path().join("map-copy.json");
    fs::rename(out.join("map.json"), &copy).unwrap();
    symlink(&copy, out.join("map.json")).unwrap();
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: Some(&out),
                verify: Some(plan["digest"].as_str().unwrap()),
            },
        )
        .is_err()
    );

    // Policy and out inside repo root refused.
    let inside_policy = repo.join("policy.json");
    fs::write(&inside_policy, serde_json::to_string(&policy).unwrap()).unwrap();
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&inside_policy),
                out: None,
                verify: None,
            },
        )
        .is_err()
    );
    let inside_out = repo.join("out-inside");
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: Some(&inside_out),
                verify: None,
            },
        )
        .is_err()
    );

    // Reject banned tool, secret input, credential arg, shadow_isolation=false, direct command mismatch.
    write_file(&repo.join(".env"), "SECRET=1\n");
    let mut bad_host = host.clone();
    bad_host["tools"] = json!({"bash": "5.2.0"});
    bad_host["checks"][0]["argv"] = json!(["bash", "-c", "true"]);
    write_file(
        &policy_path,
        &serde_json::to_string(&json!({
            "source": preview["source"],
            "profiles": {"j0r0": container, "j1r0": builder, "j2r0": bad_host},
            "admission": admission
        }))
        .unwrap(),
    );
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: None,
                verify: None,
            },
        )
        .is_err()
    );

    let mut bad_secret = host.clone();
    bad_secret["inputs"] = json!([".env"]);
    write_file(
        &policy_path,
        &serde_json::to_string(&json!({
            "source": preview["source"],
            "profiles": {"j0r0": container, "j1r0": builder, "j2r0": bad_secret},
            "admission": admission
        }))
        .unwrap(),
    );
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: None,
                verify: None,
            },
        )
        .is_err()
    );

    let mut bad_cred = builder.clone();
    bad_cred["checks"][0]["argv"] = json!(["python3", "--token=secret"]);
    write_file(
        &policy_path,
        &serde_json::to_string(&json!({
            "source": preview["source"],
            "profiles": {"j0r0": container, "j1r0": bad_cred, "j2r0": host},
            "admission": admission
        }))
        .unwrap(),
    );
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: None,
                verify: None,
            },
        )
        .is_err()
    );

    let mut bad_adm = admission.clone();
    bad_adm["1"]["shadow_isolation"] = json!(false);
    write_file(
        &policy_path,
        &serde_json::to_string(&json!({
            "source": preview["source"],
            "profiles": {"j0r0": container, "j1r0": builder, "j2r0": host},
            "admission": bad_adm
        }))
        .unwrap(),
    );
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: None,
                verify: None,
            },
        )
        .is_err()
    );

    let mut bad_cmd = container.clone();
    bad_cmd["checks"][0]["argv"] = json!(["cargo", "check", "--frozen"]);
    write_file(
        &policy_path,
        &serde_json::to_string(&json!({
            "source": preview["source"],
            "profiles": {"j0r0": bad_cmd, "j1r0": builder, "j2r0": host},
            "admission": admission
        }))
        .unwrap(),
    );
    assert!(
        convert_workflows(
            &repo,
            &ConvertOptions {
                workflows: Some(&selected),
                policy: Some(&policy_path),
                out: None,
                verify: None,
            },
        )
        .is_err()
    );
}
