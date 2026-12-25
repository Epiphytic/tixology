//! End-to-end dummy plugin scaffold test on `plugins/_template/` plus dynamic
//! plugin discovery, skill inventory, config-key coverage, authoring-guide
//! links, and ASD-STE100 checks across every built-in plugin and the template.

use std::{collections::BTreeSet, fs, path::Path};

use tixology_plugin_sdk::manifest::{PluginManifest, parse_manifest_toml};

const PLUGIN_KIND_DIRS: [&str; 4] = ["harness", "cloud", "sandbox", "bridge"];

const ALL_BUILTIN_PLUGINS: [(&str, &str); 12] = [
    ("harness", "agy"),
    ("harness", "claude"),
    ("harness", "codex"),
    ("harness", "opencode"),
    ("cloud", "gcp"),
    ("cloud", "cloudflare"),
    ("sandbox", "devcontainer"),
    ("sandbox", "localvm"),
    ("sandbox", "kubernetes"),
    ("bridge", "github-events"),
    ("bridge", "beads-sync"),
    ("bridge", "queue-watcher"),
];

const REQUIRED_SKILL_HEADINGS: [&str; 5] = [
    "## Purpose",
    "## Common usage",
    "## Configuration keys",
    "## Preflight checks",
    "## Troubleshooting",
];

const FORBIDDEN_CONTRACTIONS: [&str; 11] = [
    "don't", "can't", "won't", "isn't", "aren't", "doesn't", "didn't", "it's", "that's", "you'll",
    "we'll",
];

const FORBIDDEN_STE_WORDS: [&str; 12] = [
    "simply",
    "just",
    "easily",
    "utilize",
    "utilizes",
    "utilizing",
    "in order to",
    "via",
    "leverage",
    "seamlessly",
    "effortlessly",
    "trivially",
];

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
}

/// Remove fenced code blocks and inline code spans so ASD-STE100 checks apply
/// only to prose text.
fn strip_markdown_code(input: &str) -> String {
    let mut prose = String::with_capacity(input.len());
    let mut in_fence = false;
    for line in input.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            prose.push('\n');
            continue;
        }
        if in_fence {
            prose.push('\n');
            continue;
        }
        let mut in_inline = false;
        for ch in line.chars() {
            if ch == '`' {
                in_inline = !in_inline;
                prose.push(' ');
            } else if in_inline {
                prose.push(' ');
            } else {
                prose.push(ch);
            }
        }
        prose.push('\n');
    }
    prose
}

fn contains_whole_phrase(haystack_lower: &str, phrase: &str) -> bool {
    let bytes = haystack_lower.as_bytes();
    let needle = phrase.as_bytes();
    let mut start = 0;
    while let Some(rel) = haystack_lower[start..].find(phrase) {
        let idx = start + rel;
        let end = idx + needle.len();
        let before_ok = idx == 0 || !bytes[idx - 1].is_ascii_alphanumeric();
        let after_ok = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
        let before_no_apos = idx == 0 || bytes[idx - 1] != b'\'';
        let after_no_apos = end == bytes.len() || bytes[end] != b'\'';
        if before_ok && after_ok && before_no_apos && after_no_apos {
            return true;
        }
        start = idx + 1;
    }
    false
}

fn check_ste_prose(label: &str, markdown: &str, failures: &mut Vec<String>) {
    let prose = strip_markdown_code(markdown).to_ascii_lowercase();
    for term in FORBIDDEN_CONTRACTIONS {
        if contains_whole_phrase(&prose, term) {
            failures.push(format!("{label}: forbidden contraction '{term}'"));
        }
    }
    for term in FORBIDDEN_STE_WORDS {
        if contains_whole_phrase(&prose, term) {
            failures.push(format!("{label}: forbidden non-STE word '{term}'"));
        }
    }
}

fn check_skill_headings_in_order(label: &str, markdown: &str, failures: &mut Vec<String>) {
    if !markdown.starts_with("# ") {
        failures.push(format!("{label}: must start with an H1 '# ' heading"));
    }
    let h2_lines: Vec<&str> = markdown
        .lines()
        .filter(|line| line.starts_with("## "))
        .collect();
    if h2_lines != REQUIRED_SKILL_HEADINGS {
        failures.push(format!(
            "{label}: expected H2 headings {REQUIRED_SKILL_HEADINGS:?}, got {h2_lines:?}"
        ));
    }
}

fn discover_plugins(root: &Path) -> Vec<(String, String)> {
    let mut plugins = BTreeSet::new();
    for kind in PLUGIN_KIND_DIRS {
        let kind_dir = root.join("plugins").join(kind);
        let Ok(entries) = fs::read_dir(&kind_dir) else {
            continue;
        };
        for entry in entries {
            let entry =
                entry.unwrap_or_else(|err| panic!("failed to read {}: {err}", kind_dir.display()));
            let path = entry.path();
            let file_type = entry
                .file_type()
                .unwrap_or_else(|err| panic!("failed to stat {}: {err}", path.display()));
            if !file_type.is_dir() {
                continue;
            }
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if id.starts_with('.') || id == "_template" {
                continue;
            }
            plugins.insert((kind.to_owned(), id));
        }
    }
    plugins.into_iter().collect()
}

fn validate_skill_markdown(
    label: &str,
    skill: &str,
    manifest: &PluginManifest,
    failures: &mut Vec<String>,
) {
    check_skill_headings_in_order(label, skill, failures);

    if !skill.contains(&manifest.config.section) {
        failures.push(format!(
            "{label}: missing config section '{}'",
            manifest.config.section
        ));
    }

    for key in manifest
        .config
        .required_keys
        .iter()
        .chain(manifest.config.optional_keys.iter())
        .chain(manifest.config.secret_refs.iter().map(|r| &r.config_key))
    {
        let needle = format!("`{key}`");
        if !skill.contains(&needle) {
            failures.push(format!("{label}: missing config key {needle}"));
        }
    }

    if !skill.contains("secret://") {
        failures.push(format!("{label}: must document secret:// hygiene"));
    }
    if !skill.contains("tix plugin ") {
        failures.push(format!("{label}: must include a 'tix plugin ' command"));
    }

    check_ste_prose(label, skill, failures);
}

#[test]
fn all_twelve_builtin_plugins_and_template_ship_consistent_ste_skills() {
    let root = repo_root();
    let mut failures = Vec::new();
    let discovered = discover_plugins(root);
    let discovered_set: BTreeSet<(String, String)> = discovered.iter().cloned().collect();

    for (kind, id) in ALL_BUILTIN_PLUGINS {
        if !discovered_set.contains(&(kind.to_owned(), id.to_owned())) {
            failures.push(format!(
                "plugins/{kind}/{id}: expected built-in plugin directory missing on disk"
            ));
        }
    }

    for (kind, id) in &discovered {
        let plugin_dir = root.join("plugins").join(kind).join(id);
        let manifest_path = plugin_dir.join("plugin.toml");
        let manifest_raw = fs::read_to_string(&manifest_path)
            .unwrap_or_else(|err| panic!("failed to read {}: {err}", manifest_path.display()));
        let manifest = parse_manifest_toml(&manifest_raw)
            .unwrap_or_else(|err| panic!("invalid manifest {}: {err}", manifest_path.display()));

        if manifest.skill_path.as_deref() != Some("SKILL.md") {
            failures.push(format!(
                "plugins/{kind}/{id}/plugin.toml: expected skill_path = \"SKILL.md\", got {:?}",
                manifest.skill_path
            ));
        }

        let skill_path = plugin_dir.join("SKILL.md");
        let label = format!("plugins/{kind}/{id}/SKILL.md");
        let meta = match fs::symlink_metadata(&skill_path) {
            Ok(meta) => meta,
            Err(err) => {
                failures.push(format!("{label}: missing SKILL.md ({err})"));
                continue;
            }
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            failures.push(format!(
                "{label}: SKILL.md must be a regular non-symlink file"
            ));
            continue;
        }
        let skill = fs::read_to_string(&skill_path).unwrap();
        validate_skill_markdown(&label, &skill, &manifest, &mut failures);
    }

    let template_manifest_raw = fs::read_to_string(root.join("plugins/_template/plugin.toml"))
        .expect("failed to read plugins/_template/plugin.toml");
    let template_manifest =
        parse_manifest_toml(&template_manifest_raw).expect("invalid plugins/_template/plugin.toml");
    let template_skill_path = root.join("plugins/_template/SKILL.md");
    let template_skill = fs::read_to_string(&template_skill_path).unwrap();
    validate_skill_markdown(
        "plugins/_template/SKILL.md",
        &template_skill,
        &template_manifest,
        &mut failures,
    );

    let guide_path = root.join("docs/plugins.md");
    let guide = fs::read_to_string(&guide_path).unwrap();
    for required in [
        "plugins/_template/",
        "tix plugin check-template",
        "tix plugin list",
        "tix plugin validate",
        "tix plugin resolve",
        "workflow-lean",
        "--require-plugin-skills",
        "## Built-in plugin catalog",
        "## Step-by-step plugin authoring guide",
    ] {
        if !guide.contains(required) {
            failures.push(format!("docs/plugins.md: missing '{required}'"));
        }
    }
    for (kind, id) in ALL_BUILTIN_PLUGINS {
        let rel = format!("plugins/{kind}/{id}/SKILL.md");
        if !guide.contains(&rel) {
            failures.push(format!("docs/plugins.md: missing link to '{rel}'"));
        }
    }
    check_ste_prose("docs/plugins.md", &guide, &mut failures);

    assert!(
        failures.is_empty(),
        "plugin skill and docs checks failed:\n{}",
        failures.join("\n")
    );
}

#[cfg(feature = "native")]
mod native_scaffold_tests {
    use std::{
        cell::RefCell,
        collections::{BTreeMap, BTreeSet},
        fs,
        path::Path,
    };

    use serde_json::json;
    use tixology_config_core::{
        CliOverrides, mappings::validate_harness_mapping_json, resolve_central_config,
    };
    use tixology_plugin_sdk::{
        ConformanceFault, ConformanceFixtureManifest, ConformanceHooks, ConformanceScenario,
        HarnessConformanceFixture, HarnessEventMapping, HarnessPlugin, HealthState, HealthStatus,
        HookBundle, LaunchPlan, PluginConfig, PluginError, PluginErrorKind, PluginManifest,
        PluginPlatform, PreflightCheck, PreflightContext, PreflightReport, StartupPolicy,
        TixPlugin, TurnLaunchSpec, assert_conformance_passed, native::load_registry_from_dir,
        run_harness_conformance, schema_subset::validate_object_against_schema,
        validate::permissions_within, validate_plugin_config,
    };

    use super::{repo_root, validate_skill_markdown};

    fn copy_dir_recursive(src: &Path, dst: &Path) {
        fs::create_dir_all(dst).unwrap();
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let src_path = entry.path();
            let dst_path = dst.join(entry.file_name());
            if src_path.is_dir() {
                copy_dir_recursive(&src_path, &dst_path);
            } else {
                fs::copy(&src_path, &dst_path).unwrap();
            }
        }
    }

    fn apply_template_substitutions(path: &Path) {
        let raw = fs::read_to_string(path).unwrap();
        let updated = raw
            .replace("Example Plugin Template", "Dummy Scaffold Plugin")
            .replace("tixology-plugin-example", "tixology-plugin-dummy-scaffold")
            .replace("example-plugin", "dummy-scaffold");
        fs::write(path, updated).unwrap();
    }

    struct DummyScaffoldState {
        manifest: PluginManifest,
        schema: serde_json::Value,
        health: HealthState,
        pending_fault: ConformanceFault,
        effects: usize,
        seen_deliveries: BTreeSet<String>,
        active_deliveries: BTreeSet<String>,
        expected_revision: Option<u64>,
    }

    impl DummyScaffoldState {
        fn take_fault(&mut self) -> Result<(), PluginError> {
            match std::mem::replace(&mut self.pending_fault, ConformanceFault::None) {
                ConformanceFault::None => Ok(()),
                ConformanceFault::DisconnectNext => Err(PluginError::retryable(
                    PluginErrorKind::Disconnected,
                    "disconnected",
                    "simulated disconnect",
                )),
                ConformanceFault::TimeoutNext => Err(PluginError::retryable(
                    PluginErrorKind::Timeout,
                    "timeout",
                    "simulated timeout",
                )),
            }
        }
    }

    struct DummyScaffoldPlugin {
        manifest: PluginManifest,
        mapping: HarnessEventMapping,
        state: RefCell<DummyScaffoldState>,
    }

    impl DummyScaffoldPlugin {
        fn new(manifest: PluginManifest, schema: serde_json::Value) -> Self {
            let mapping_json = include_str!("../../../schemas/harness-mappings/v1/claude.json");
            let mapping = validate_harness_mapping_json(mapping_json).unwrap();
            Self {
                manifest: manifest.clone(),
                mapping,
                state: RefCell::new(DummyScaffoldState {
                    manifest,
                    schema,
                    health: HealthState::Healthy,
                    pending_fault: ConformanceFault::None,
                    effects: 0,
                    seen_deliveries: BTreeSet::new(),
                    active_deliveries: BTreeSet::new(),
                    expected_revision: None,
                }),
            }
        }
    }

    impl TixPlugin for DummyScaffoldPlugin {
        fn manifest(&self) -> &PluginManifest {
            &self.manifest
        }

        fn validate_config(&self, config: &PluginConfig) -> Result<(), PluginError> {
            let state = self.state.borrow();
            let mut diags = validate_plugin_config(&state.manifest, config);
            validate_object_against_schema("values", &config.values, &state.schema, &mut diags);
            if diags.is_empty() {
                Ok(())
            } else {
                Err(PluginError::with_diagnostics(
                    PluginErrorKind::InvalidConfig,
                    "invalid_plugin_config",
                    "plugin configuration failed validation",
                    diags,
                ))
            }
        }

        fn preflight(&self, ctx: &PreflightContext) -> Result<PreflightReport, PluginError> {
            if !permissions_within(&self.manifest.permissions, &ctx.granted_permissions)
                || !permissions_within(&self.manifest.permissions, &ctx.config.granted_permissions)
            {
                return Err(PluginError::new(
                    PluginErrorKind::PermissionDenied,
                    "permission_denied",
                    "granted permissions do not cover manifest requirements",
                ));
            }
            if ctx.config.revision != ctx.expected_revision {
                return Err(PluginError::new(
                    PluginErrorKind::StaleRevision,
                    "stale_revision",
                    "configuration revision does not match expected revision",
                ));
            }
            self.validate_config(&ctx.config)?;
            for binding in &self.manifest.config.secret_refs {
                if !binding.required {
                    continue;
                }
                let ref_val = ctx
                    .config
                    .secret_refs
                    .get(&binding.config_key)
                    .or(binding.default_ref.as_ref());
                let Some(secret_ref) = ref_val else {
                    return Err(PluginError::new(
                        PluginErrorKind::MissingSecretRef,
                        "missing_secret_ref",
                        "required secret reference is not configured",
                    ));
                };
                if !ctx.available_secrets.contains(secret_ref) {
                    return Err(PluginError::new(
                        PluginErrorKind::MissingSecretRef,
                        "missing_secret_ref",
                        "required secret reference is not available",
                    ));
                }
            }
            self.state.borrow_mut().expected_revision = Some(ctx.expected_revision);
            Ok(PreflightReport {
                plugin_id: self.manifest.id.clone(),
                ready: true,
                revision: ctx.expected_revision,
                checks: vec![PreflightCheck {
                    name: "manifest_and_config".to_owned(),
                    passed: true,
                    message: "ok".to_owned(),
                }],
            })
        }

        fn health(&self) -> HealthStatus {
            let state = self.state.borrow();
            HealthStatus {
                state: state.health,
                message: "ok".to_owned(),
                active_handles: state.active_deliveries.len(),
                revision: state.expected_revision.unwrap_or(0),
            }
        }

        fn shutdown(&mut self) -> Result<(), PluginError> {
            let mut state = self.state.borrow_mut();
            state.active_deliveries.clear();
            state.health = HealthState::Stopped;
            Ok(())
        }
    }

    impl ConformanceHooks for DummyScaffoldPlugin {
        fn inject_fault(&mut self, fault: ConformanceFault) {
            self.state.borrow_mut().pending_fault = fault;
        }

        fn effect_count(&self) -> usize {
            self.state.borrow().effects
        }

        fn leaked_resources(&self) -> usize {
            self.state.borrow().active_deliveries.len()
        }
    }

    impl HarnessPlugin for DummyScaffoldPlugin {
        fn event_mapping(&self) -> &HarnessEventMapping {
            &self.mapping
        }

        fn render_hook_config(&self, config: &PluginConfig) -> Result<HookBundle, PluginError> {
            self.validate_config(config)?;
            let expected = self.state.borrow().expected_revision;
            if let Some(rev) = expected
                && config.revision != rev
            {
                return Err(PluginError::new(
                    PluginErrorKind::StaleRevision,
                    "stale_revision",
                    "hook config revision does not match preflight revision",
                ));
            }
            let mut files = BTreeMap::new();
            files.insert("hooks.json".to_owned(), "{}".to_owned());
            Ok(HookBundle {
                format: "dummy-scaffold".to_owned(),
                files,
                digest_sha256: "0".repeat(64),
            })
        }

        fn launch_command(&self, spec: &TurnLaunchSpec) -> Result<LaunchPlan, PluginError> {
            let mut state = self.state.borrow_mut();
            if state.health == HealthState::Stopped {
                return Err(PluginError::new(
                    PluginErrorKind::Lifecycle,
                    "plugin_stopped",
                    "plugin is stopped",
                ));
            }
            if let Some(rev) = state.expected_revision
                && spec.revision != rev
            {
                return Err(PluginError::new(
                    PluginErrorKind::StaleRevision,
                    "stale_revision",
                    "launch revision does not match preflight revision",
                ));
            }
            state.take_fault()?;
            let replayed = !state.seen_deliveries.insert(spec.delivery_id.clone());
            if !replayed {
                state.effects += 1;
            }
            state.active_deliveries.insert(spec.delivery_id.clone());
            Ok(LaunchPlan {
                delivery_id: spec.delivery_id.clone(),
                executable: "dummy-scaffold".to_owned(),
                args: spec.args.clone(),
                env_refs: BTreeMap::new(),
                replayed,
                digest_sha256: "1".repeat(64),
            })
        }
    }

    #[test]
    fn scaffold_template_dummy_plugin_end_to_end() {
        let root = repo_root();
        let tmp = tempfile::tempdir().unwrap();
        let plugins_dir = tmp.path().join("plugins");
        let dummy_dir = plugins_dir.join("harness/dummy-scaffold");
        copy_dir_recursive(&root.join("plugins/_template"), &dummy_dir);

        for rel in [
            "plugin.toml",
            "schema.json",
            "SKILL.md",
            "conformance/scenarios.json",
        ] {
            apply_template_substitutions(&dummy_dir.join(rel));
        }

        let registry = load_registry_from_dir(&plugins_dir).unwrap();
        assert_eq!(registry.len(), 1);
        let manifest = registry
            .get("dummy-scaffold")
            .expect("dummy-scaffold must register")
            .manifest
            .clone();
        assert_eq!(manifest.skill_path.as_deref(), Some("SKILL.md"));
        assert!(
            dummy_dir.join("mappings").is_dir(),
            "dummy scaffold must preserve mappings/ directory"
        );
        let dummy_skill = fs::read_to_string(dummy_dir.join("SKILL.md")).unwrap();
        let mut skill_failures = Vec::new();
        validate_skill_markdown(
            "dummy-scaffold/SKILL.md",
            &dummy_skill,
            &manifest,
            &mut skill_failures,
        );
        assert!(
            skill_failures.is_empty(),
            "dummy scaffold SKILL.md failed checks:\n{}",
            skill_failures.join("\n")
        );

        let central_raw = r#"
schema_version = 1

[plugins]
enabled = ["dummy-scaffold"]

[plugins.settings.dummy-scaffold]
mode = "local"
timeout_seconds = 30
api_key_ref = "secret://plugins/dummy-scaffold/api-key"
"#;
        let central = resolve_central_config(Some(central_raw), None, &CliOverrides::default())
            .unwrap()
            .config;
        let policy = StartupPolicy {
            platform: PluginPlatform::Macos,
            permission_ceiling: Default::default(),
            require_enabled_registered: true,
            available_secrets: Some(
                ["secret://plugins/dummy-scaffold/api-key".to_owned()]
                    .into_iter()
                    .collect(),
            ),
        };
        let report = registry.validate_startup(&central, &policy).unwrap();
        assert!(report.valid);
        assert_eq!(report.validated_plugins, vec!["dummy-scaffold"]);

        let canary = "ghp_DUMMY_SCAFFOLD_SECRET_123456";
        let secret_cfg_raw = format!(
            r#"
schema_version = 1

[plugins]
enabled = ["dummy-scaffold"]

[plugins.settings.dummy-scaffold]
mode = "{canary}"
timeout_seconds = 30
api_key_ref = "secret://plugins/dummy-scaffold/api-key"
"#
        );
        let err = resolve_central_config(Some(&secret_cfg_raw), None, &CliOverrides::default())
            .expect_err("inline secret must fail closed");
        let err_json = serde_json::to_string(&err).unwrap();
        assert!(
            err.diagnostics
                .iter()
                .any(|d| d.code == "inline_secret_forbidden"),
            "expected inline_secret_forbidden diagnostic: {err_json}"
        );
        assert!(
            !err_json.contains(canary),
            "error envelope must never echo inline secret: {err_json}"
        );

        let scenarios_raw =
            fs::read_to_string(dummy_dir.join("conformance/scenarios.json")).unwrap();
        let descriptor: ConformanceFixtureManifest = serde_json::from_str(&scenarios_raw).unwrap();
        assert_eq!(descriptor.plugin_id, "dummy-scaffold");
        assert_eq!(descriptor.kind, manifest.kind);
        assert_eq!(descriptor.scenarios.len(), ConformanceScenario::ALL.len());
        for expected in ConformanceScenario::ALL {
            assert!(descriptor.scenarios.contains(&expected));
        }

        let schema_raw = fs::read_to_string(dummy_dir.join("schema.json")).unwrap();
        let schema: serde_json::Value = serde_json::from_str(&schema_raw).unwrap();
        let mut dummy = DummyScaffoldPlugin::new(manifest.clone(), schema.clone());

        let mut values = serde_json::Map::new();
        values.insert("mode".to_owned(), json!("local"));
        values.insert("timeout_seconds".to_owned(), json!(30));
        let mut secret_refs = BTreeMap::new();
        secret_refs.insert(
            "api_key_ref".to_owned(),
            "secret://plugins/dummy-scaffold/api-key".to_owned(),
        );
        let valid_config = PluginConfig {
            plugin_id: manifest.id.clone(),
            revision: 7,
            values,
            secret_refs: secret_refs.clone(),
            granted_permissions: manifest.permissions.clone(),
        };
        let preflight_context = PreflightContext {
            plugin_id: manifest.id.clone(),
            platform: PluginPlatform::Macos,
            expected_revision: 7,
            available_secrets: secret_refs.values().cloned().collect(),
            granted_permissions: manifest.permissions.clone(),
            config: valid_config.clone(),
        };
        let launch_spec = TurnLaunchSpec {
            delivery_id: "delivery-dummy-1".to_owned(),
            revision: 7,
            role: "builder".to_owned(),
            model: "configured-default".to_owned(),
            args: Vec::new(),
            workspace_path: tmp.path().to_string_lossy().into_owned(),
            env_refs: BTreeMap::new(),
        };
        let fixture = HarnessConformanceFixture {
            valid_config,
            preflight_context,
            launch_spec,
            secret_canary: canary.to_owned(),
        };
        let conf_report = run_harness_conformance(&mut dummy, &fixture);
        assert_conformance_passed(&conf_report)
            .unwrap_or_else(|e| panic!("dummy scaffold failed conformance: {}", e.message));
        assert_eq!(conf_report.results.len(), 8);

        // Also exercise the required-secret refusal branch (required = true).
        let mut required_manifest = manifest.clone();
        assert!(!required_manifest.config.secret_refs.is_empty());
        required_manifest.config.secret_refs[0].required = true;
        let mut required_dummy = DummyScaffoldPlugin::new(required_manifest, schema);
        let mut missing_secret_ctx = fixture.preflight_context.clone();
        missing_secret_ctx.available_secrets.clear();
        let missing_err = required_dummy
            .preflight(&missing_secret_ctx)
            .expect_err("required secret missing from store must refuse preflight");
        assert_eq!(missing_err.kind, PluginErrorKind::MissingSecretRef);
        assert_eq!(missing_err.code, "missing_secret_ref");
        let required_report = run_harness_conformance(&mut required_dummy, &fixture);
        assert_conformance_passed(&required_report).unwrap_or_else(|e| {
            panic!(
                "required-secret dummy scaffold failed conformance: {}",
                e.message
            )
        });
        assert_eq!(required_report.results.len(), 8);
    }
}
