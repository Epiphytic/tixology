use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(prefix: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = env::temp_dir().join(format!(
            "tix-ontology-drift-{prefix}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(full, content).unwrap();
    }

    fn minimal_repo(prefix: &str) -> Self {
        let repo = Self::new(prefix);
        repo.write(
            "schemas/central-config/v1/schema.json",
            include_str!("../../../schemas/central-config/v1/schema.json"),
        );
        repo.write(
            "schemas/plugin-manifest/v1/schema.json",
            include_str!("../../../schemas/plugin-manifest/v1/schema.json"),
        );
        repo.write(
            ".tixology/config.toml",
            include_str!("../../../.tixology/config.toml"),
        );
        repo.write(
            "schemas/profiles/v1/runtime-profiles.json",
            include_str!("../../../schemas/profiles/v1/runtime-profiles.json"),
        );
        repo.write(
            "docs/ontology/vocabulary.ttl",
            r#"@prefix tx: <urn:tixology:repo:> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
tx:Specification a rdfs:Class .
tx:Capability a rdfs:Class .
tx:PullRequest a rdfs:Class .
tx:Decision a rdfs:Class .
tx:partOf a rdfs:Property .
tx:implementedBy a rdfs:Property .
tx:verifiedBy a rdfs:Property .
tx:affects a rdfs:Property .
"#,
        );
        repo.write(
            "docs/ontology/specification.ttl",
            r#"@prefix tx: <urn:tixology:repo:> .
tx:specification a tx:Specification .
tx:demoCap a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/plugin.toml>,
        <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/hooks/hooks.json> ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
"#,
        );
        repo.write(
            "docs/ontology/history.ttl",
            "@prefix tx: <urn:tixology:repo:> .\ntx:history a <http://www.w3.org/2000/01/rdf-schema#Resource> .\n",
        );
        repo.write(
            "crates/demo/Cargo.toml",
            "[package]\nname = \"tixology-plugin-demo\"\nversion = \"0.1.0\"\n",
        );
        repo.write("crates/demo/src/lib.rs", "pub fn register_demo() {}\n");
        repo.write(
            "plugins/harness/demo/plugin.toml",
            r#"schema_version = 1
id = "demo"
kind = "harness"
version = "0.1.0"
display_name = "Demo Harness"
description = "Fixture harness plugin."
platforms = ["macos", "linux"]
capabilities = ["harness.execute"]
skill_path = "SKILL.md"
ontology_capabilities = ["tx:demoCap"]

[entrypoint]
crate = "tixology-plugin-demo"
symbol = "register_demo"
execution_mode = "in_process"

[permissions]
filesystem = "workspace_read"
network = "none"
process_exec = false
env_read = []
secret_scopes = []

[config]
section = "plugins.settings.demo"
required_keys = ["mode"]
optional_keys = []
secret_refs = []
schema_path = "schema.json"

[lifecycle]
preflight_timeout_seconds = 10
shutdown_timeout_seconds = 5
supports_replay_idempotency = true
supports_health_check = true
"#,
        );
        repo.write(
            "plugins/harness/demo/schema.json",
            r#"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["mode"],
  "properties": { "mode": { "type": "string" } }
}
"#,
        );
        repo.write("plugins/harness/demo/SKILL.md", "# Demo Skill\n");
        repo.write("integrations/agent-turn/scripts/hook.py", "# hook\n");
        repo.write(
            "integrations/agent-turn/hooks/hooks.json",
            r#"{
  "hooks": {
    "SessionStart": [{ "hooks": [{ "type": "command", "command": "python3 \"${CLAUDE_PLUGIN_ROOT}/scripts/hook.py\"" }] }],
    "Stop": [{ "hooks": [{ "type": "command", "command": "python3 \"${CLAUDE_PLUGIN_ROOT}/scripts/hook.py\"" }] }]
  }
}
"#,
        );
        repo.write(
            "integrations/agent-turn/hooks.json",
            r#"{
  "tixology-turn": {
    "SessionStart": [{ "type": "command", "command": "./scripts/hook.py" }],
    "Stop": [{ "type": "command", "command": "./scripts/hook.py" }]
  }
}
"#,
        );
        repo.write(
            "integrations/agent-turn/skills/demo/SKILL.md",
            "# Agent Skill\n",
        );
        for (hid, env_fmt) in [
            ("agy", "agy"),
            ("claude", "claude"),
            ("codex", "codex"),
            ("opencode", "opencode-v2"),
        ] {
            repo.write(
                &format!("schemas/harness-mappings/v1/{hid}.json"),
                &format!(
                    r#"{{
  "schema_version": 1,
  "harness_id": "{hid}",
  "display_name": "{hid}",
  "executable": "{hid}",
  "hook_envelope_format": "{env_fmt}",
  "event_field": "hook_event_name",
  "events": {{
    "SessionStart": {{ "host_event": "SessionStart", "timeout_seconds": 8, "supported": true }},
    "Stop": {{ "host_event": "Stop", "timeout_seconds": 8, "supported": true }}
  }},
  "tools": {{
    "shell_tools": ["sh"],
    "patch_tools": [],
    "exact_read_keys": {{}},
    "exact_edit_keys": {{}},
    "search_read_keys": {{}},
    "no_repository_access": []
  }},
  "default_args": [],
  "model_presets": {{}}
}}
"#
                ),
            );
        }
        repo.write(
            "docs/ontology/code-links.json",
            r#"{
  "version": 1,
  "mappings": [
    { "capability": "urn:tixology:repo:demoCap", "path": "crates/demo/src/lib.rs" }
  ]
}
"#,
        );
        repo
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

fn lean_path() -> PathBuf {
    if let Some(binary) = env::var_os("TIX_WORKFLOW_LEAN") {
        return fs::canonicalize(binary).unwrap();
    }
    let output = Command::new("elan")
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("lean"))
        .args(["which", "lean"])
        .output()
        .expect("install the pinned elan toolchain or set TIX_WORKFLOW_LEAN");
    assert!(output.status.success(), "{output:?}");
    fs::canonicalize(String::from_utf8(output.stdout).unwrap().trim()).unwrap()
}

fn run_bin(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_workflow-lean"))
        .args(args)
        .env("LEAN_PATH", "/tix-drift-test/invalid-lean-path")
        .env("LEAN_SYSROOT", "/tix-drift-test/invalid-lean-sysroot")
        .env("ELAN_TOOLCHAIN", "invalid-drift-toolchain")
        .output()
        .unwrap()
}

fn assert_success(output: Output) -> String {
    assert!(
        output.status.success(),
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn assert_drift_failure(output: Output, expected_code: &str) {
    assert!(
        !output.status.success(),
        "expected failure with [{expected_code}], got success:\n{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains(&format!("[{expected_code}]")),
        "expected Rust diagnostic [{expected_code}] in stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Lean kernel:"),
        "expected Lean kernel rejection alongside Rust diagnostic in stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("Tactic `decide` proved that the proposition")
            && stderr.contains("is false"),
        "expected exact Lean decide refutation in stderr:\n{stderr}"
    );
}

#[test]
fn live_repository_ontology_drift_proofs_and_snapshot_replay_in_lean_kernel() {
    let root = repo_root();
    let lean = lean_path();
    let scratch = Scratch::new("export");
    let out1 = scratch.0.join("first");
    let out2 = scratch.0.join("second");

    let verify_output = run_bin(&[
        "verify-ontology-drift",
        "--repo",
        root.to_str().unwrap(),
        "--require-plugin-skills",
        "--require-enabled-registered",
        "--lean",
        lean.to_str().unwrap(),
    ]);
    let verify_stderr = String::from_utf8_lossy(&verify_output.stderr).into_owned();
    let stdout = assert_success(verify_output);
    assert!(
        !verify_stderr.contains("phased SKILL.md check"),
        "unexpected phased SKILL.md warning in stderr:\n{verify_stderr}"
    );
    assert!(
        stdout.starts_with("Ontology drift proofs (10 theorems) and repository snapshot verified"),
        "{stdout}"
    );

    assert_success(run_bin(&[
        "export-ontology-drift",
        "--repo",
        root.to_str().unwrap(),
        "--require-plugin-skills",
        "--require-enabled-registered",
        "--out",
        out1.to_str().unwrap(),
    ]));
    assert_success(run_bin(&[
        "export-ontology-drift",
        "--repo",
        root.to_str().unwrap(),
        "--require-plugin-skills",
        "--require-enabled-registered",
        "--out",
        out2.to_str().unwrap(),
    ]));
    for name in ["GeneratedDrift.lean", "drift-manifest.json"] {
        assert_eq!(
            fs::read(out1.join(name)).unwrap(),
            fs::read(out2.join(name)).unwrap(),
            "{name} must be byte-for-byte deterministic"
        );
    }

    let manifest_json: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(out1.join("drift-manifest.json")).unwrap())
            .unwrap();
    let input_hashes = manifest_json["input_hashes"]
        .as_object()
        .expect("drift-manifest.json must record input_hashes");
    assert!(
        input_hashes.contains_key("schemas/central-config/v1/schema.json")
            && input_hashes.contains_key("schemas/plugin-manifest/v1/schema.json")
            && input_hashes.contains_key(".tixology/config.toml")
            && input_hashes.contains_key("docs/ontology/code-links.json"),
        "missing expected input hashes: {:?}",
        input_hashes.keys().collect::<Vec<_>>()
    );

    assert_success(run_bin(&[
        "verify-ontology-drift",
        "--repo",
        root.to_str().unwrap(),
        "--require-plugin-skills",
        "--require-enabled-registered",
        "--bundle",
        out1.to_str().unwrap(),
        "--lean",
        lean.to_str().unwrap(),
    ]));

    let tampered_path = out2.join("GeneratedDrift.lean");
    fs::write(
        &tampered_path,
        format!(
            "{}-- tampered\n",
            fs::read_to_string(&tampered_path).unwrap()
        ),
    )
    .unwrap();
    let tampered = run_bin(&[
        "verify-ontology-drift",
        "--repo",
        root.to_str().unwrap(),
        "--require-plugin-skills",
        "--require-enabled-registered",
        "--bundle",
        out2.to_str().unwrap(),
        "--lean",
        lean.to_str().unwrap(),
    ]);
    assert!(!tampered.status.success(), "tampered bundle must fail");
    assert!(
        String::from_utf8_lossy(&tampered.stderr).contains("tampered or stale"),
        "unexpected stderr: {}",
        String::from_utf8_lossy(&tampered.stderr)
    );
}

#[test]
fn phased_plugin_skill_policy_warns_by_default_and_fails_when_enforced_in_lean() {
    let lean = lean_path();
    let repo = Scratch::minimal_repo("phased-skill");
    let manifest = fs::read_to_string(repo.0.join("plugins/harness/demo/plugin.toml"))
        .unwrap()
        .replace("skill_path = \"SKILL.md\"\n", "");
    repo.write("plugins/harness/demo/plugin.toml", &manifest);
    fs::remove_file(repo.0.join("plugins/harness/demo/SKILL.md")).unwrap();

    let phased = run_bin(&[
        "verify-ontology-drift",
        "--repo",
        repo.0.to_str().unwrap(),
        "--lean",
        lean.to_str().unwrap(),
    ]);
    let phased_stderr = String::from_utf8_lossy(&phased.stderr).into_owned();
    let _ = assert_success(phased);
    assert!(
        phased_stderr.contains("phased SKILL.md check"),
        "expected phased warning in stderr:\n{phased_stderr}"
    );

    let enforced = run_bin(&[
        "verify-ontology-drift",
        "--repo",
        repo.0.to_str().unwrap(),
        "--require-plugin-skills",
        "--lean",
        lean.to_str().unwrap(),
    ]);
    assert_drift_failure(enforced, "missing_plugin_skill");

    let empty_skill = Scratch::minimal_repo("empty-skill");
    empty_skill.write("plugins/harness/demo/SKILL.md", "");
    let headingless_skill = Scratch::minimal_repo("headingless-skill");
    headingless_skill.write(
        "plugins/harness/demo/SKILL.md",
        "Plain prose without Markdown headings.\n",
    );
    std::thread::scope(|scope| {
        let handles: Vec<_> = [&empty_skill.0, &headingless_skill.0]
            .into_iter()
            .map(|dir| {
                let lean = &lean;
                scope.spawn(move || {
                    let output = run_bin(&[
                        "verify-ontology-drift",
                        "--repo",
                        dir.to_str().unwrap(),
                        "--require-plugin-skills",
                        "--lean",
                        lean.to_str().unwrap(),
                    ]);
                    assert_drift_failure(output, "missing_plugin_skill");
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    });
}

#[test]
fn simulated_drifts_fail_deterministically_in_lean_kernel() {
    let lean = lean_path();

    let missing_skill = Scratch::minimal_repo("missing-skill");
    fs::remove_file(missing_skill.0.join("plugins/harness/demo/SKILL.md")).unwrap();

    let bad_config = Scratch::minimal_repo("bad-config");
    let manifest = fs::read_to_string(bad_config.0.join("plugins/harness/demo/plugin.toml"))
        .unwrap()
        .replace(
            "section = \"plugins.settings.demo\"",
            "section = \"clouds.gcp\"",
        )
        .replace(
            "required_keys = [\"mode\"]",
            "required_keys = [\"nonexistent_key\"]",
        );
    bad_config.write("plugins/harness/demo/plugin.toml", &manifest);

    let bad_hook = Scratch::minimal_repo("bad-hook");
    let mapping = fs::read_to_string(bad_hook.0.join("schemas/harness-mappings/v1/codex.json"))
        .unwrap()
        .replace(
            "\"Stop\":",
            "\"GhostEvent\": { \"host_event\": \"GhostEvent\", \"timeout_seconds\": 8, \"supported\": true },\n    \"Stop\":",
        );
    bad_hook.write("schemas/harness-mappings/v1/codex.json", &mapping);

    let bad_cap = Scratch::minimal_repo("bad-cap");
    let manifest = fs::read_to_string(bad_cap.0.join("plugins/harness/demo/plugin.toml"))
        .unwrap()
        .replace("tx:demoCap", "tx:doesNotExist");
    bad_cap.write("plugins/harness/demo/plugin.toml", &manifest);

    let bad_symbol = Scratch::minimal_repo("bad-symbol");
    bad_symbol.write("crates/demo/src/lib.rs", "pub fn renamed_demo() {}\n");

    let bad_central_schema = Scratch::minimal_repo("bad-central-schema");
    let schema = fs::read_to_string(
        bad_central_schema
            .0
            .join("schemas/central-config/v1/schema.json"),
    )
    .unwrap()
    .replace("\"pids_limit\"", "\"pid_limit\"");
    bad_central_schema.write("schemas/central-config/v1/schema.json", &schema);

    let bad_plugin_schema = Scratch::minimal_repo("bad-plugin-schema");
    let p_schema = fs::read_to_string(
        bad_plugin_schema
            .0
            .join("schemas/plugin-manifest/v1/schema.json"),
    )
    .unwrap()
    .replace("\"supports_health_check\"", "\"health_check\"");
    bad_plugin_schema.write("schemas/plugin-manifest/v1/schema.json", &p_schema);

    let missing_agy_hook = Scratch::minimal_repo("missing-agy-hook");
    missing_agy_hook.write(
        "integrations/agent-turn/hooks.json",
        r#"{
  "tixology-turn": {
    "SessionStart": [{ "type": "command", "command": "./scripts/hook.py" }]
  }
}
"#,
    );

    let unknown_kind = Scratch::minimal_repo("unknown-kind");
    unknown_kind.write("plugins/widgets/foo/plugin.toml", "broken = true\n");

    let stripped_cap = Scratch::minimal_repo("stripped-cap");
    stripped_cap.write(
        "docs/ontology/specification.ttl",
        r#"@prefix tx: <urn:tixology:repo:> .
tx:specification a tx:Specification .
tx:demoCap a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/plugin.toml>,
        <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/hooks/hooks.json> ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
tx:leanOntologyDriftGate a tx:Capability ;
    tx:partOf tx:specification ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
"#,
    );

    let cases = [
        (&missing_skill.0, "missing_plugin_skill"),
        (&bad_config.0, "mismatched_config_field"),
        (&bad_hook.0, "unregistered_hook_event"),
        (&bad_cap.0, "unregistered_capability"),
        (&bad_symbol.0, "unregistered_implementation_symbol"),
        (&bad_central_schema.0, "schema_parity_mismatch"),
        (&bad_plugin_schema.0, "schema_parity_mismatch"),
        (&missing_agy_hook.0, "unregistered_hook_event"),
        (&unknown_kind.0, "unsupported_plugin_kind"),
        (&stripped_cap.0, "incomplete_capability"),
    ];

    std::thread::scope(|scope| {
        let handles: Vec<_> = cases
            .iter()
            .map(|(dir, code)| {
                let lean = &lean;
                scope.spawn(move || {
                    let output = run_bin(&[
                        "verify-ontology-drift",
                        "--repo",
                        dir.to_str().unwrap(),
                        "--lean",
                        lean.to_str().unwrap(),
                    ]);
                    assert_drift_failure(output, code);
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
    });
}

#[test]
fn verify_ontology_drift_requires_absolute_lean_path() {
    let root = repo_root();
    let output = run_bin(&[
        "verify-ontology-drift",
        "--repo",
        root.to_str().unwrap(),
        "--lean",
        "relative/bin/lean",
    ]);
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("absolute"), "{stderr}");
}
