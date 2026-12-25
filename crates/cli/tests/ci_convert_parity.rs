//! End-to-end contract and safety tests for `tix ci convert`.

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use serde_json::{Value, json};

const SAMPLE: &str = "on: push\njobs:\n  check:\n    runs-on: ubuntu-latest\n    steps:\n      - run: cargo test --frozen\n";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn run_tix(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(["ci", "convert"])
        .args(args)
        .output()
        .expect("tix ci convert must execute")
}

fn assert_no_canary(output: &Output) {
    let out = String::from_utf8_lossy(&output.stdout);
    let err = String::from_utf8_lossy(&output.stderr);
    assert!(!out.contains("CANARY"), "CANARY leaked to stdout: {out}");
    assert!(!err.contains("CANARY"), "CANARY leaked to stderr: {err}");
}

fn parse_ok_json(output: &Output, label: &str) -> Value {
    assert_no_canary(output);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{label} failed ({:?}): {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("stdout must be valid JSON")
}

fn assert_plan_metadata(rs: &Value, label: &str) {
    assert_eq!(rs["active"], false, "{label}: active must be false");
    assert_eq!(
        rs["digest"].as_str().unwrap().len(),
        64,
        "{label}: digest length"
    );
    assert_eq!(
        rs["converter"].as_str().unwrap().len(),
        64,
        "{label}: converter length"
    );
    assert_eq!(
        rs["renderer"].as_str().unwrap().len(),
        64,
        "{label}: renderer length"
    );
    assert_eq!(
        rs["source"].as_str().unwrap().len(),
        64,
        "{label}: source length"
    );
    assert_eq!(rs["parser"], "unsafe-libyaml-0.2.11", "{label}: parser");
}

fn assert_plans_match(a: &Value, b: &Value, label: &str) {
    for key in [
        "active", "source", "files", "jobs", "rows", "missing", "waves", "profiles", "selected",
    ] {
        assert_eq!(b.get(key), a.get(key), "{label}: mismatch on field '{key}'");
    }
    assert_plan_metadata(a, label);
    assert_plan_metadata(b, label);
}

fn collect_relative_files(dir: &Path) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        for entry in fs::read_dir(cur).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else {
                files.insert(
                    p.strip_prefix(dir)
                        .unwrap()
                        .to_string_lossy()
                        .replace('\\', "/"),
                );
            }
        }
    }
    files
}

fn write_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

#[test]
fn full_repository_preview_matches_expected_contract() {
    let root = repo_root();
    let root_str = root.to_str().unwrap();

    let rs_direct = parse_ok_json(&run_tix(&[root_str]), "tix ci convert ROOT");
    let rs_preview = parse_ok_json(
        &run_tix(&["preview", "--repo", root_str]),
        "tix ci convert preview --repo ROOT",
    );

    assert_plans_match(&rs_direct, &rs_preview, "full repo direct vs preview");
    assert_eq!(rs_direct["files"].as_array().unwrap().len(), 10);
    assert_eq!(rs_direct["jobs"].as_array().unwrap().len(), 17);
    assert_eq!(rs_direct["rows"].as_object().unwrap().len(), 36);
    assert_eq!(rs_direct["missing"].as_array().unwrap().len(), 33);
    assert_eq!(
        rs_direct["waves"],
        json!([
            [0, 1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16],
            [2, 3],
            [12],
            [13],
            [14]
        ])
    );
}

#[test]
fn repeated_workflow_selection_is_deterministic() {
    let root = repo_root();
    let root_str = root.to_str().unwrap();

    for (workflows, expected_files, expected_jobs) in [
        (
            vec![
                ".github/workflows/ci-images.yml",
                ".github/workflows/macos-file-events.yml",
            ],
            2usize,
            2usize,
        ),
        (vec![".github/workflows/phase-checks.yml"], 4usize, 8usize),
    ] {
        let mut args = vec![root_str];
        for wf in &workflows {
            args.push("--workflow");
            args.push(wf);
        }
        let rs = parse_ok_json(&run_tix(&args), "tix ci convert --workflow");

        let mut preview_args = vec!["preview", "--repo", root_str];
        for wf in &workflows {
            preview_args.push("--workflow");
            preview_args.push(wf);
        }
        let rs_prev = parse_ok_json(&run_tix(&preview_args), "tix ci convert preview --workflow");
        assert_plans_match(&rs, &rs_prev, "repeated --workflow");
        assert_eq!(rs["files"].as_array().unwrap().len(), expected_files);
        assert_eq!(rs["jobs"].as_array().unwrap().len(), expected_jobs);
        assert_eq!(rs["selected"].as_array().unwrap().len(), workflows.len());
    }
}

#[test]
fn policy_out_verify_is_deterministic_byte_for_byte() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let out_one = tmp.path().join("out-one");
    let out_two = tmp.path().join("out-two");
    let policy_path = tmp.path().join("policy.json");

    write_file(&repo.join("Cargo.lock"), "lock-bytes\n");
    write_file(&repo.join("Dockerfile"), "FROM scratch\n");
    write_file(&repo.join("probe.py"), "print('ok')\n");
    write_file(
        &repo.join(".github/workflows/check.yml"),
        &format!(
            "{SAMPLE}    strategy:\n      matrix:\n        os: [a, b]\n        v: [1, 2]\n        exclude: [{{os: a, v: 2}}]\n        include: [{{os: c, v: 3}}]\n"
        ),
    );
    write_file(
        &repo.join(".github/workflows/img.yml"),
        "on:\n  workflow_dispatch:\n  push:\n    branches: [main]\n    paths: [Dockerfile]\n  pull_request:\n    branches: [main]\n    paths: ['src/**']\n    types: [opened, synchronize]\nconcurrency:\n  group: phase-images-${{ github.ref }}\n  cancel-in-progress: ${{ github.event_name == 'pull_request' }}\njobs:\n  build:\n    permissions:\n      contents: read\n      packages: write\n    runs-on:\n      group: epiphytic-ci\n      labels: [self-hosted, Linux, X64]\n    timeout-minutes: 60\n    steps:\n      - run: echo CANARY\n",
    );
    write_file(
        &repo.join(".github/workflows/mac.yml"),
        "on: workflow_dispatch\npermissions:\n  contents: read\njobs:\n  qualify:\n    runs-on:\n      group: epiphytic-ci\n      labels: [self-hosted, macOS, ARM64]\n    timeout-minutes: 20\n    steps:\n      - run: python3 -B probe.py\n",
    );

    let repo_s = repo.to_str().unwrap();
    let preview = parse_ok_json(
        &run_tix(&[
            repo_s,
            "--workflow",
            ".github/workflows/check.yml",
            "--workflow",
            ".github/workflows/img.yml",
            "--workflow",
            ".github/workflows/mac.yml",
        ]),
        "preview",
    );

    let container = json!({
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
    });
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
    let policy = json!({
        "source": preview["source"],
        "profiles": {
            "j0r0": container,
            "j0r1": container,
            "j0r2": container,
            "j0r3": container,
            "j1r0": builder,
            "j2r0": host
        },
        "admission": {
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
                "fail_fast": true,
                "permissions": {"contents": "read", "packages": "write"},
                "shadow_isolation": true
            },
            "2": {
                "events": ["workflow_dispatch"],
                "workflow_dispatch": true,
                "ref_guard": "refs/heads/main",
                "concurrency": null,
                "fail_fast": true,
                "permissions": {"contents": "read"},
                "shadow_isolation": false
            }
        }
    });
    write_file(&policy_path, &serde_json::to_string(&policy).unwrap());
    let policy_s = policy_path.to_str().unwrap();

    let first_plan = parse_ok_json(
        &run_tix(&[
            repo_s,
            "--workflow",
            ".github/workflows/check.yml",
            "--workflow",
            ".github/workflows/img.yml",
            "--workflow",
            ".github/workflows/mac.yml",
            "--policy",
            policy_s,
            "--out",
            out_one.to_str().unwrap(),
        ]),
        "tix ci convert render 1",
    );
    let second_plan = parse_ok_json(
        &run_tix(&[
            repo_s,
            "--workflow",
            ".github/workflows/check.yml",
            "--workflow",
            ".github/workflows/img.yml",
            "--workflow",
            ".github/workflows/mac.yml",
            "--policy",
            policy_s,
            "--out",
            out_two.to_str().unwrap(),
        ]),
        "tix ci convert render 2",
    );
    assert_plans_match(&first_plan, &second_plan, "rendered profiles determinism");
    assert_eq!(first_plan["digest"], second_plan["digest"]);
    assert_eq!(second_plan["missing"], json!([]));

    // Every generated file must be byte-for-byte identical across independent runs.
    let files_one = collect_relative_files(&out_one);
    let files_two = collect_relative_files(&out_two);
    assert_eq!(files_one, files_two);
    for rel in [
        "admission.json",
        "map.json",
        "workflow.ttl",
        "j0r0/ci.lock.json",
        "j1r0/builder.lock.json",
        "j2r0/host.lock.json",
    ] {
        assert!(files_one.contains(rel), "expected generated file {rel}");
    }
    for rel in &files_one {
        assert_eq!(
            fs::read(out_two.join(rel)).unwrap(),
            fs::read(out_one.join(rel)).unwrap(),
            "byte mismatch on {rel}"
        );
    }

    // --verify succeeds with exact digest, fails with wrong digest, extra file, and tampered file.
    let rs_digest = second_plan["digest"].as_str().unwrap();
    let rs_out_s = out_two.to_str().unwrap();
    let verify_ok = run_tix(&[
        repo_s,
        "--workflow",
        ".github/workflows/check.yml",
        "--workflow",
        ".github/workflows/img.yml",
        "--workflow",
        ".github/workflows/mac.yml",
        "--policy",
        policy_s,
        "--out",
        rs_out_s,
        "--verify",
        rs_digest,
    ]);
    assert_eq!(parse_ok_json(&verify_ok, "verify ok"), second_plan);

    let bad_digest = "0".repeat(64);
    let verify_bad = run_tix(&[
        repo_s,
        "--workflow",
        ".github/workflows/check.yml",
        "--workflow",
        ".github/workflows/img.yml",
        "--workflow",
        ".github/workflows/mac.yml",
        "--policy",
        policy_s,
        "--out",
        rs_out_s,
        "--verify",
        &bad_digest,
    ]);
    assert_no_canary(&verify_bad);
    assert_eq!(verify_bad.status.code(), Some(2));

    let extra_path = out_two.join("unexpected.txt");
    fs::write(&extra_path, "extra\n").unwrap();
    let verify_extra = run_tix(&[
        repo_s,
        "--workflow",
        ".github/workflows/check.yml",
        "--workflow",
        ".github/workflows/img.yml",
        "--workflow",
        ".github/workflows/mac.yml",
        "--policy",
        policy_s,
        "--out",
        rs_out_s,
        "--verify",
        rs_digest,
    ]);
    assert_no_canary(&verify_extra);
    assert_eq!(verify_extra.status.code(), Some(2));
    fs::remove_file(&extra_path).unwrap();

    let adm_path = out_two.join("admission.json");
    let adm_orig = fs::read(&adm_path).unwrap();
    fs::write(&adm_path, "{}\n").unwrap();
    let verify_tamper = run_tix(&[
        repo_s,
        "--workflow",
        ".github/workflows/check.yml",
        "--workflow",
        ".github/workflows/img.yml",
        "--workflow",
        ".github/workflows/mac.yml",
        "--policy",
        policy_s,
        "--out",
        rs_out_s,
        "--verify",
        rs_digest,
    ]);
    assert_no_canary(&verify_tamper);
    assert_eq!(verify_tamper.status.code(), Some(2));
    fs::write(&adm_path, adm_orig).unwrap();
}

#[test]
fn malformed_inputs_exit_2_without_canary() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let flow = repo.join(".github/workflows/check.yml");
    fs::create_dir_all(flow.parent().unwrap()).unwrap();
    let repo_s = repo.to_str().unwrap();

    for bad in [
        "jobs: !!python/object:CANARY {}",
        "jobs: &x [*x]",
        "jobs: {}\njobs: {}",
        "jobs: {a: {needs: a, steps: []}}",
        "jobs: {a: {uses: ./../../CANARY}}",
        "jobs: {a: {<<: {steps: []}}}",
    ] {
        fs::write(&flow, format!("on: push\n{bad}\n")).unwrap();
        let rs = run_tix(&[repo_s]);
        assert_no_canary(&rs);
        assert_eq!(rs.status.code(), Some(2), "rs should exit 2 for {bad}");
    }

    // Symlinked workflow refused.
    let target = tmp.path().join("outside.yml");
    fs::write(&target, SAMPLE).unwrap();
    fs::remove_file(&flow).unwrap();
    symlink(&target, &flow).unwrap();
    let rs = run_tix(&[repo_s]);
    assert_no_canary(&rs);
    assert_eq!(rs.status.code(), Some(2));
}

#[test]
fn cli_refuses_symlink_out_with_trailing_slash_or_dot() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let flow = repo.join(".github/workflows/check.yml");
    fs::create_dir_all(flow.parent().unwrap()).unwrap();
    fs::write(&flow, SAMPLE).unwrap();
    fs::write(repo.join("Cargo.lock"), "version = 4\n").unwrap();
    let repo_s = repo.to_str().unwrap();

    let real_out = tmp.path().join("real-out");
    let plan = parse_ok_json(
        &run_tix(&[repo_s, "--out", real_out.to_str().unwrap()]),
        "initial out",
    );
    let digest = plan["digest"].as_str().unwrap();

    let live_link = tmp.path().join("live-link");
    symlink(&real_out, &live_link).unwrap();
    let dangling_link = tmp.path().join("dangling-link");
    symlink(tmp.path().join("missing-target"), &dangling_link).unwrap();

    for (label, link) in [("live", &live_link), ("dangling", &dangling_link)] {
        for suffix in ["/", "/."] {
            let candidate = format!("{}{suffix}", link.display());
            let write_out = run_tix(&[repo_s, "--out", &candidate]);
            assert_eq!(
                write_out.status.code(),
                Some(2),
                "{label} {candidate} should exit 2 on write"
            );
            let verify_out = run_tix(&[repo_s, "--out", &candidate, "--verify", digest]);
            assert_eq!(
                verify_out.status.code(),
                Some(2),
                "{label} {candidate} should exit 2 on verify"
            );
        }
    }
}

#[test]
fn cli_non_scalar_nodes_and_matrix_key_expr_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let flow = repo.join(".github/workflows/check.yml");
    fs::create_dir_all(flow.parent().unwrap()).unwrap();
    let repo_s = repo.to_str().unwrap();

    for bad in [
        "on: push\njobs:\n  a:\n    uses: [a]\n",
        "on: push\njobs:\n  a:\n    uses: {a: b}\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: [a]\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: {a: b}\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: [5]\n    steps:\n      - run: cargo test --frozen\n",
        "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    timeout-minutes: {a: 1}\n    steps:\n      - run: cargo test --frozen\n",
    ] {
        fs::write(&flow, bad).unwrap();
        let rs = run_tix(&[repo_s]);
        assert_eq!(rs.status.code(), Some(2), "rs exit 2 for {bad}");
    }

    fs::write(
        &flow,
        format!("{SAMPLE}    strategy:\n      matrix:\n        '${{{{ x }}}}': [1]\n"),
    )
    .unwrap();
    let rs_plan = parse_ok_json(&run_tix(&[repo_s]), "rs matrix key expr");
    assert_plan_metadata(&rs_plan, "matrix key expr");
    assert_eq!(rs_plan["rows"].as_object().unwrap().len(), 0);
    assert_eq!(rs_plan["missing"].as_array().unwrap().len(), 0);
    assert!(!rs_plan["jobs"][0]["review"].as_array().unwrap().is_empty());
}
