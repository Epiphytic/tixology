//! Deterministic ontology-to-code drift IR extractor, Rust diagnostic mirror,
//! and Lean 4 snapshot renderer.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    fmt::Write as _,
    fs, io,
    path::{Path, PathBuf},
};

use oxrdf::{BlankNode, NamedOrBlankNode, Term, Triple};
use oxttl::TurtleParser;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tixology_config_core::{
    CENTRAL_CONFIG_SCHEMA_JSON, CliOverrides, resolve_central_config, validate_central_config,
    validate_config_with_externals, validate_harness_mapping_json, validate_runtime_profiles_json,
};
use tixology_plugin_sdk::{
    PLUGIN_MANIFEST_SCHEMA_JSON,
    manifest::{PluginKind as SdkPluginKind, parse_manifest_toml},
    native::load_registry_from_dir,
    validate::is_safe_relative_path,
};

const NS: &str = "urn:tixology:repo:";
const BLOB: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const OWL_IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";
const STATEMENT_BUDGET_LIMIT: usize = 20_480;
const GENERATOR_VERSION: u32 = 1;
const DRIFT_MODEL_LEAN: &[u8] = include_bytes!("../lean/OntologyDrift.lean");
const DRIFT_PROOF_LEAN: &[u8] = include_bytes!("../lean/OntologyDriftProof.lean");
const TOOLCHAIN: &str = include_str!("../lean/lean-toolchain");

const KIND_DIRS: [(&str, PluginKind); 4] = [
    ("harness", PluginKind::Harness),
    ("cloud", PluginKind::Cloud),
    ("sandbox", PluginKind::Sandbox),
    ("bridge", PluginKind::Bridge),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    Harness,
    Cloud,
    Sandbox,
    Bridge,
}

impl PluginKind {
    fn from_sdk(kind: SdkPluginKind) -> Self {
        match kind {
            SdkPluginKind::Harness => Self::Harness,
            SdkPluginKind::Cloud => Self::Cloud,
            SdkPluginKind::Sandbox => Self::Sandbox,
            SdkPluginKind::Bridge => Self::Bridge,
        }
    }

    fn parse_str(value: &str) -> Option<Self> {
        match value {
            "harness" => Some(Self::Harness),
            "cloud" => Some(Self::Cloud),
            "sandbox" => Some(Self::Sandbox),
            "bridge" => Some(Self::Bridge),
            _ => None,
        }
    }

    fn lean_ctor(self) -> &'static str {
        match self {
            Self::Harness => ".harness",
            Self::Cloud => ".cloud",
            Self::Sandbox => ".sandbox",
            Self::Bridge => ".bridge",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftPolicy {
    pub require_plugin_skills: bool,
    pub require_enabled_plugins_registered: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftDiagnostic {
    pub code: String,
    pub subject: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OntologySummary {
    pub vocabulary_complete: bool,
    pub all_refs_resolved: bool,
    pub all_evidence_files_exist: bool,
    pub within_statement_budget: bool,
    pub specification_statement_count: usize,
    pub vocabulary_statement_count: usize,
    pub capability_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SchemaRegistry {
    pub central_schema_matches_rust: bool,
    pub plugin_schema_matches_rust: bool,
    pub central_config_valid: bool,
    pub top_sections: Vec<String>,
    pub concrete_paths: Vec<Vec<String>>,
    pub wildcard_sections: Vec<Vec<String>>,
    pub harness_ids: Vec<String>,
    pub plugin_kinds: Vec<PluginKind>,
    pub manifest_section_prefixes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityEntry {
    pub id: String,
    pub has_parent: bool,
    pub implemented_paths: Vec<String>,
    pub verified_paths: Vec<String>,
    pub linked_to_plugin_or_hook: bool,
    pub all_implemented_exist: bool,
    pub all_verified_exist: bool,
    pub expected_symbols: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginEntry {
    pub id: String,
    pub kind: PluginKind,
    pub is_template: bool,
    pub manifest_valid: bool,
    pub registered_in_rust: bool,
    pub config_section: String,
    pub config_section_segments: Vec<String>,
    pub referenced_keys: Vec<Vec<String>>,
    pub plugin_schema_keys: Vec<Vec<String>>,
    pub skill_declared: bool,
    pub skill_file_present: bool,
    pub entrypoint_ref: String,
    pub entrypoint_registered: bool,
    pub ontology_capabilities: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookManifestEntry {
    pub event_name: String,
    pub has_scripts: bool,
    pub all_scripts_exist: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessMappingEntry {
    pub harness_id: String,
    pub valid: bool,
    pub events: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentTurnSkillEntry {
    pub name: String,
    pub skill_file_present: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeLinkEntry {
    pub capability_id: String,
    pub path: String,
    pub path_exists: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftSnapshot {
    pub ontology: OntologySummary,
    pub schemas: SchemaRegistry,
    pub capabilities: Vec<CapabilityEntry>,
    pub code_links: Vec<CodeLinkEntry>,
    pub plugins: Vec<PluginEntry>,
    pub enabled_plugins: Vec<String>,
    pub hooks: Vec<HookManifestEntry>,
    pub harness_mappings: Vec<HarnessMappingEntry>,
    pub agent_turn_skills: Vec<AgentTurnSkillEntry>,
    pub registered_symbols: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DriftBundle {
    pub snapshot: DriftSnapshot,
    pub lean: String,
    pub manifest: String,
    pub diagnostics: Vec<DriftDiagnostic>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
struct DriftManifest {
    schema_version: u32,
    generator_version: u32,
    lean_toolchain: String,
    policy: DriftPolicy,
    snapshot_ir_sha256: String,
    generated_lean_sha256: String,
    model_lean_sha256: String,
    proof_lean_sha256: String,
    specification_statement_count: usize,
    vocabulary_statement_count: usize,
    capability_count: usize,
    tracked_capability_count: usize,
    plugin_count: usize,
    hook_event_count: usize,
    harness_mapping_count: usize,
    agent_turn_skill_count: usize,
    code_link_count: usize,
    registered_symbol_count: usize,
    warnings: Vec<String>,
    diagnostics: Vec<DriftDiagnostic>,
}

#[derive(Debug, Deserialize)]
struct CodeLinksFile {
    mappings: Vec<CodeLinkRaw>,
}

#[derive(Debug, Deserialize)]
struct CodeLinkRaw {
    capability: String,
    path: String,
}

pub fn render_bundle(repo_root: &Path, policy: DriftPolicy) -> io::Result<DriftBundle> {
    let root = fs::canonicalize(repo_root).map_err(|err| {
        io::Error::other(format!(
            "cannot resolve repository root '{}': {err}",
            repo_root.display()
        ))
    })?;

    let (schemas, enabled_plugins, mut warnings) = load_schema_registry(&root)?;
    let (hooks, hook_symbols) = load_hooks(&root)?;
    let harness_mappings = load_harness_mappings(&root)?;
    let agent_turn_skills = load_agent_turn_skills(&root)?;
    let code_links_raw = load_code_links(&root)?;
    let crate_names = scan_crate_names(&root);
    let (plugins, plugin_symbols, mut plugin_warnings) = load_plugins(&root, policy, &crate_names)?;
    warnings.append(&mut plugin_warnings);

    let plugin_ontology_caps: BTreeSet<String> = plugins
        .iter()
        .flat_map(|p| p.ontology_capabilities.iter().cloned())
        .collect();
    let code_link_caps: BTreeSet<String> = code_links_raw
        .iter()
        .map(|link| link.capability_id.clone())
        .collect();

    let (ontology, capabilities) = load_ontology_summary_and_capabilities(
        &root,
        &crate_names,
        &plugin_ontology_caps,
        &code_link_caps,
    )?;

    let mut needed_crates: BTreeSet<String> = BTreeSet::new();
    for cap in &capabilities {
        if cap.linked_to_plugin_or_hook {
            for path in &cap.implemented_paths {
                if let Some(crate_dir) = extract_crate_dir(path) {
                    needed_crates.insert(crate_dir);
                }
            }
        }
    }
    let rust_module_symbols = scan_rust_module_symbols(&root, &crate_names, &needed_crates);

    let mut registered_symbols: BTreeSet<String> = BTreeSet::new();
    registered_symbols.extend(hook_symbols);
    registered_symbols.extend(plugin_symbols);
    registered_symbols.extend(rust_module_symbols);

    // For plugin entrypoints, resolve symbol existence directly from disk if a crate exists.
    let mut updated_plugins = plugins;
    for plugin in &mut updated_plugins {
        if let Some((crate_name, symbol_name)) = plugin
            .entrypoint_ref
            .strip_prefix("rust_symbol:")
            .and_then(|rest| rest.split_once("::"))
            && crate_has_pub_symbol(&root, &crate_names, crate_name, symbol_name)
        {
            registered_symbols.insert(plugin.entrypoint_ref.clone());
            plugin.entrypoint_registered = true;
        }
    }

    let snapshot = DriftSnapshot {
        ontology,
        schemas,
        capabilities,
        code_links: code_links_raw,
        plugins: updated_plugins,
        enabled_plugins,
        hooks,
        harness_mappings,
        agent_turn_skills,
        registered_symbols: registered_symbols.into_iter().collect(),
    };

    let diagnostics = diagnose_snapshot(&policy, &snapshot);
    warnings.sort();
    warnings.dedup();

    let policy_ir = render_policy_lean(&policy);
    let snapshot_ir = render_snapshot_lean(&snapshot);
    let lean = format!(
        "import OntologyDrift\n\n\
         namespace Tixology.OntologyDrift.Generated\n\n\
         open Tixology.OntologyDrift\n\n\
         def policy : DriftPolicy :=\n{policy_ir}\n\n\
         def snapshot : DriftSnapshot :=\n{snapshot_ir}\n\n\
         end Tixology.OntologyDrift.Generated\n"
    );

    let manifest_obj = DriftManifest {
        schema_version: 1,
        generator_version: GENERATOR_VERSION,
        lean_toolchain: TOOLCHAIN.trim_end().to_owned(),
        policy,
        snapshot_ir_sha256: sha256_hex(snapshot_ir.as_bytes()),
        generated_lean_sha256: sha256_hex(lean.as_bytes()),
        model_lean_sha256: sha256_hex(DRIFT_MODEL_LEAN),
        proof_lean_sha256: sha256_hex(DRIFT_PROOF_LEAN),
        specification_statement_count: snapshot.ontology.specification_statement_count,
        vocabulary_statement_count: snapshot.ontology.vocabulary_statement_count,
        capability_count: snapshot.ontology.capability_count,
        tracked_capability_count: snapshot.capabilities.len(),
        plugin_count: snapshot.plugins.len(),
        hook_event_count: snapshot.hooks.len(),
        harness_mapping_count: snapshot.harness_mappings.len(),
        agent_turn_skill_count: snapshot.agent_turn_skills.len(),
        code_link_count: snapshot.code_links.len(),
        registered_symbol_count: snapshot.registered_symbols.len(),
        warnings: warnings.clone(),
        diagnostics: diagnostics.clone(),
    };
    let manifest = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest_obj).map_err(io::Error::other)?
    );

    Ok(DriftBundle {
        snapshot,
        lean,
        manifest,
        diagnostics,
        warnings,
    })
}

pub fn write_bundle(bundle: &DriftBundle, output: &Path) -> io::Result<()> {
    fs::create_dir(output)?;
    let generated = output.join("GeneratedDrift.lean");
    let manifest = output.join("drift-manifest.json");
    let result =
        fs::write(&generated, &bundle.lean).and_then(|()| fs::write(&manifest, &bundle.manifest));
    if result.is_err() {
        let _ = fs::remove_file(generated);
        let _ = fs::remove_file(manifest);
        let _ = fs::remove_dir(output);
    }
    result
}

pub fn diagnose_snapshot(policy: &DriftPolicy, snap: &DriftSnapshot) -> Vec<DriftDiagnostic> {
    let mut out = Vec::new();
    let ont = &snap.ontology;
    let ont_ok = ont.vocabulary_complete
        && ont.all_refs_resolved
        && ont.all_evidence_files_exist
        && ont.within_statement_budget
        && ont.specification_statement_count <= STATEMENT_BUDGET_LIMIT
        && ont.vocabulary_statement_count <= STATEMENT_BUDGET_LIMIT
        && ont.capability_count > 0;
    if !ont_ok {
        out.push(diag(
            "ontology_integrity_violation",
            "docs/ontology",
            "ontology vocabulary, references, evidence links, or statement budget check failed",
        ));
    }

    let r = &snap.schemas;
    let schema_parity_ok = r.central_schema_matches_rust
        && r.plugin_schema_matches_rust
        && r.manifest_section_prefixes
            .iter()
            .all(|p| r.top_sections.contains(p))
        && [
            PluginKind::Harness,
            PluginKind::Cloud,
            PluginKind::Sandbox,
            PluginKind::Bridge,
        ]
        .iter()
        .all(|k| r.plugin_kinds.contains(k));
    if !schema_parity_ok {
        out.push(diag(
            "schema_parity_mismatch",
            "schemas",
            "checked-in schemas do not match embedded Rust schemas or required prefixes/kinds",
        ));
    }
    if !r.central_config_valid {
        out.push(diag(
            "central_config_invalid",
            ".tixology/config.toml",
            "central configuration failed validation against config-core",
        ));
    }

    let registered: BTreeSet<&str> = snap.registered_symbols.iter().map(String::as_str).collect();
    let cap_ids: BTreeSet<&str> = snap.capabilities.iter().map(|c| c.id.as_str()).collect();
    let hook_events: BTreeSet<&str> = snap.hooks.iter().map(|h| h.event_name.as_str()).collect();
    let plugin_ids: BTreeSet<&str> = snap
        .plugins
        .iter()
        .filter(|p| !p.is_template && p.registered_in_rust)
        .map(|p| p.id.as_str())
        .collect();
    let mapping_ids: BTreeSet<&str> = snap
        .harness_mappings
        .iter()
        .map(|m| m.harness_id.as_str())
        .collect();

    for c in &snap.capabilities {
        let complete = c.has_parent
            && !c.implemented_paths.is_empty()
            && !c.verified_paths.is_empty()
            && c.all_implemented_exist
            && c.all_verified_exist;
        if !complete {
            out.push(diag(
                "incomplete_capability",
                &c.id,
                "capability lacks parent, existing implementedBy, or existing verifiedBy links",
            ));
        }
        if c.linked_to_plugin_or_hook {
            if c.expected_symbols.is_empty() {
                out.push(diag(
                    "unregistered_implementation_symbol",
                    &c.id,
                    "plugin- or hook-linked capability has no expected implementation symbol",
                ));
            } else {
                for sym in &c.expected_symbols {
                    if !registered.contains(sym.as_str()) {
                        out.push(diag(
                            "unregistered_implementation_symbol",
                            &c.id,
                            format!("missing registered symbol '{sym}'"),
                        ));
                    }
                }
            }
        }
    }

    for link in &snap.code_links {
        if !cap_ids.contains(link.capability_id.as_str()) {
            out.push(diag(
                "unregistered_capability",
                &link.path,
                format!(
                    "code link references unregistered capability '{}'",
                    link.capability_id
                ),
            ));
        }
        if !link.path_exists {
            out.push(diag(
                "broken_code_link",
                &link.capability_id,
                format!("code link target '{}' does not exist", link.path),
            ));
        }
    }

    for p in &snap.plugins {
        if !p.manifest_valid {
            out.push(diag(
                "invalid_plugin_manifest",
                &p.id,
                "plugin manifest failed schema or SDK validation",
            ));
        }
        if !p.registered_in_rust {
            out.push(diag(
                "unregistered_plugin",
                &p.id,
                "plugin failed registration in tixology-plugin-sdk PluginRegistry",
            ));
        }
        if !r.plugin_kinds.contains(&p.kind) {
            out.push(diag(
                "unsupported_plugin_kind",
                &p.id,
                "plugin kind is not listed in schemas/plugin-manifest/v1/schema.json",
            ));
        }
        if !check_config_section_valid(r, &p.config_section_segments) {
            out.push(diag(
                "mismatched_config_section",
                &p.id,
                format!(
                    "config section '{}' does not match central config schema",
                    p.config_section
                ),
            ));
        }
        for key in &p.referenced_keys {
            if !check_plugin_config_key(r, p, key) {
                out.push(diag(
                    "mismatched_config_field",
                    &p.id,
                    format!(
                        "config field '{}.{}' is missing from schema",
                        p.config_section,
                        key.join(".")
                    ),
                ));
            }
        }
        let skill_ok = if p.skill_declared {
            p.skill_file_present
        } else {
            p.is_template || !policy.require_plugin_skills
        };
        if !skill_ok {
            out.push(diag(
                "missing_plugin_skill",
                &p.id,
                "required plugin SKILL.md is missing",
            ));
        }
        if !p.entrypoint_registered || !registered.contains(p.entrypoint_ref.as_str()) {
            out.push(diag(
                "unregistered_implementation_symbol",
                &p.id,
                format!("plugin entrypoint '{}' is not registered", p.entrypoint_ref),
            ));
        }
        for cid in &p.ontology_capabilities {
            if !cap_ids.contains(cid.as_str()) {
                out.push(diag(
                    "unregistered_capability",
                    &p.id,
                    format!("plugin references unregistered capability '{cid}'"),
                ));
            }
        }
    }

    if policy.require_enabled_plugins_registered {
        for pid in &snap.enabled_plugins {
            if !plugin_ids.contains(pid.as_str()) {
                out.push(diag(
                    "unregistered_plugin",
                    pid,
                    "enabled plugin in central config is not registered under plugins/",
                ));
            }
        }
    }

    for h in &snap.hooks {
        if !h.has_scripts || !h.all_scripts_exist {
            out.push(diag(
                "missing_hook_script",
                &h.event_name,
                "hook event has no scripts or references a missing script file",
            ));
        }
    }

    for m in &snap.harness_mappings {
        if !m.valid {
            out.push(diag(
                "invalid_harness_mapping",
                &m.harness_id,
                "harness mapping JSON failed schema validation",
            ));
        }
        for ev in &m.events {
            if !hook_events.contains(ev.as_str()) {
                out.push(diag(
                    "unregistered_hook_event",
                    &m.harness_id,
                    format!("harness mapping event '{ev}' is not registered in hook manifests"),
                ));
            }
        }
    }

    for hid in &r.harness_ids {
        if !mapping_ids.contains(hid.as_str()) {
            out.push(diag(
                "missing_harness_mapping",
                hid,
                "central config harness id has no corresponding harness mapping file",
            ));
        }
    }

    for skill in &snap.agent_turn_skills {
        if !skill.skill_file_present {
            out.push(diag(
                "missing_agent_turn_skill",
                &skill.name,
                "agent-turn skill directory is missing SKILL.md",
            ));
        }
    }

    out
}

fn diag(code: &str, subject: &str, detail: impl Into<String>) -> DriftDiagnostic {
    DriftDiagnostic {
        code: code.to_owned(),
        subject: subject.to_owned(),
        detail: detail.into(),
    }
}

fn is_strict_prefix_of(prefix: &[String], full: &[String]) -> bool {
    prefix.len() < full.len() && full.starts_with(prefix)
}

fn is_under_wildcard(wildcards: &[Vec<String>], segments: &[String]) -> bool {
    wildcards.iter().any(|w| is_strict_prefix_of(w, segments))
}

fn check_config_section_valid(r: &SchemaRegistry, segments: &[String]) -> bool {
    match segments {
        [] => false,
        [single] => {
            r.top_sections.contains(single)
                || r.concrete_paths.iter().any(|p| p == segments)
                || is_under_wildcard(&r.wildcard_sections, segments)
        }
        _ => {
            r.concrete_paths.iter().any(|p| p == segments)
                || is_under_wildcard(&r.wildcard_sections, segments)
        }
    }
}

fn check_plugin_config_key(r: &SchemaRegistry, p: &PluginEntry, key: &[String]) -> bool {
    if is_under_wildcard(&r.wildcard_sections, &p.config_section_segments) {
        p.plugin_schema_keys.iter().any(|k| k == key)
    } else {
        let mut combined = p.config_section_segments.clone();
        combined.extend_from_slice(key);
        r.concrete_paths.contains(&combined)
    }
}

fn read_non_symlink_text(root: &Path, rel: &str) -> io::Result<String> {
    let rel_path = Path::new(rel);
    for ancestor in rel_path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let full = root.join(ancestor);
        let meta =
            fs::symlink_metadata(&full).map_err(|err| io::Error::other(format!("{rel}: {err}")))?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::other(format!("{rel}: symbolic link refused")));
        }
    }
    let full = root.join(rel_path);
    if !full.is_file() {
        return Err(io::Error::other(format!("{rel}: expected a regular file")));
    }
    fs::read_to_string(full)
}

fn is_non_symlink_regular_file(root: &Path, rel: &str) -> bool {
    let rel_path = Path::new(rel);
    if rel_path.is_absolute()
        || rel_path
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    for ancestor in rel_path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(root.join(ancestor)) {
            Ok(meta) if !meta.file_type().is_symlink() => {}
            _ => return false,
        }
    }
    fs::symlink_metadata(root.join(rel_path)).is_ok_and(|meta| meta.file_type().is_file())
}

fn is_non_symlink_dir(root: &Path, rel: &str) -> bool {
    let rel_path = Path::new(rel);
    for ancestor in rel_path.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        match fs::symlink_metadata(root.join(ancestor)) {
            Ok(meta) if !meta.file_type().is_symlink() => {}
            _ => return false,
        }
    }
    fs::symlink_metadata(root.join(rel_path)).is_ok_and(|meta| meta.file_type().is_dir())
}

fn load_schema_registry(root: &Path) -> io::Result<(SchemaRegistry, Vec<String>, Vec<String>)> {
    let mut warnings = Vec::new();
    let central_rel = "schemas/central-config/v1/schema.json";
    let plugin_rel = "schemas/plugin-manifest/v1/schema.json";
    let central_raw = read_non_symlink_text(root, central_rel)?;
    let plugin_raw = read_non_symlink_text(root, plugin_rel)?;

    let central_json: Value = serde_json::from_str(&central_raw).map_err(io::Error::other)?;
    let plugin_json: Value = serde_json::from_str(&plugin_raw).map_err(io::Error::other)?;
    let embedded_central: Value =
        serde_json::from_str(CENTRAL_CONFIG_SCHEMA_JSON).map_err(io::Error::other)?;
    let embedded_plugin: Value =
        serde_json::from_str(PLUGIN_MANIFEST_SCHEMA_JSON).map_err(io::Error::other)?;

    let central_schema_matches_rust = central_json == embedded_central;
    let plugin_schema_matches_rust = plugin_json == embedded_plugin;

    let mut top_sections = BTreeSet::new();
    let mut concrete_paths = BTreeSet::new();
    let mut wildcard_sections = BTreeSet::new();

    let defs = central_json
        .get("$defs")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    if let Some(props) = central_json.get("properties").and_then(Value::as_object) {
        for (name, prop_schema) in props {
            top_sections.insert(name.clone());
            let mut path = vec![name.clone()];
            concrete_paths.insert(path.clone());
            let mut visited = BTreeSet::new();
            collect_schema_paths(
                prop_schema,
                &defs,
                &mut path,
                &mut concrete_paths,
                &mut wildcard_sections,
                &mut visited,
            );
        }
    }

    let harness_ids: Vec<String> = defs
        .get("harnessId")
        .and_then(|v| v.get("enum"))
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    let plugin_kinds: Vec<PluginKind> = plugin_json
        .pointer("/properties/kind/enum")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter_map(PluginKind::parse_str)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        })
        .unwrap_or_default();

    let manifest_section_prefixes = plugin_json
        .pointer("/properties/config/properties/section/pattern")
        .and_then(Value::as_str)
        .map(extract_section_prefixes)
        .unwrap_or_default();

    let config_rel = ".tixology/config.toml";
    let mut enabled_plugins = Vec::new();
    let central_config_valid = match read_non_symlink_text(root, config_rel) {
        Ok(raw) => match resolve_central_config(Some(&raw), None, &CliOverrides::default()) {
            Ok(resolved) => {
                enabled_plugins = resolved
                    .config
                    .plugins
                    .enabled
                    .iter()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                let mut ok =
                    !tixology_config_core::has_errors(&validate_central_config(&resolved.config));
                let profiles_rel = "schemas/profiles/v1/runtime-profiles.json";
                if is_non_symlink_regular_file(root, profiles_rel) {
                    if let Ok(profiles_raw) = read_non_symlink_text(root, profiles_rel) {
                        match validate_runtime_profiles_json(&profiles_raw) {
                            Ok(profiles) => {
                                let ext_diags = validate_config_with_externals(
                                    &resolved.config,
                                    Some(&profiles),
                                    &[],
                                );
                                if tixology_config_core::has_errors(&ext_diags) {
                                    ok = false;
                                }
                            }
                            Err(_) => ok = false,
                        }
                    } else {
                        ok = false;
                    }
                }
                ok
            }
            Err(err) => {
                warnings.push(format!("central config parse failure: {}", err.code));
                false
            }
        },
        Err(_) => false,
    };

    Ok((
        SchemaRegistry {
            central_schema_matches_rust,
            plugin_schema_matches_rust,
            central_config_valid,
            top_sections: top_sections.into_iter().collect(),
            concrete_paths: concrete_paths.into_iter().collect(),
            wildcard_sections: wildcard_sections.into_iter().collect(),
            harness_ids,
            plugin_kinds,
            manifest_section_prefixes,
        },
        enabled_plugins,
        warnings,
    ))
}

fn collect_schema_paths(
    schema: &Value,
    defs: &serde_json::Map<String, Value>,
    path: &mut Vec<String>,
    concrete_paths: &mut BTreeSet<Vec<String>>,
    wildcard_sections: &mut BTreeSet<Vec<String>>,
    visited: &mut BTreeSet<String>,
) {
    if let Some(ref_str) = schema.get("$ref").and_then(Value::as_str)
        && let Some(def_name) = ref_str.strip_prefix("#/$defs/")
        && visited.insert(def_name.to_owned())
    {
        if let Some(target) = defs.get(def_name) {
            collect_schema_paths(
                target,
                defs,
                path,
                concrete_paths,
                wildcard_sections,
                visited,
            );
        }
        visited.remove(def_name);
        return;
    }

    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (key, value) in props {
            path.push(key.clone());
            concrete_paths.insert(path.clone());
            collect_schema_paths(
                value,
                defs,
                path,
                concrete_paths,
                wildcard_sections,
                visited,
            );
            path.pop();
        }
    }

    if let Some(add_props) = schema.get("additionalProperties")
        && add_props.is_object()
    {
        wildcard_sections.insert(path.clone());
    }
}

fn extract_section_prefixes(pattern: &str) -> Vec<String> {
    let Some(start) = pattern.find("(?:") else {
        return Vec::new();
    };
    let rest = &pattern[start + 3..];
    let Some(end) = rest.find(')') else {
        return Vec::new();
    };
    rest[..end]
        .split('|')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn read_ontology_family(root: &Path, family: &str) -> io::Result<Vec<Triple>> {
    let prefix = format!("docs/ontology/{family}");
    let mut pending = vec![format!("{prefix}.ttl")];
    let mut seen = BTreeSet::new();
    let mut all_triples = Vec::new();
    let mut module_index = 0usize;

    while let Some(rel) = pending.pop() {
        if !seen.insert(rel.clone()) {
            continue;
        }
        let raw = read_non_symlink_text(root, &rel)?;
        let mut triples = TurtleParser::new()
            .for_slice(raw.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| io::Error::other(format!("{rel}: {err}")))?;
        let mut imports = BTreeSet::new();
        let mut blanks: HashMap<BlankNode, BlankNode> = HashMap::new();
        let mut scope_blank = |blank: &mut BlankNode| {
            let number = blanks.len();
            *blank = blanks
                .entry(blank.clone())
                .or_insert_with(|| BlankNode::new(format!("m{module_index}_b{number}")).unwrap())
                .clone();
        };
        for triple in &mut triples {
            if triple.predicate.as_str() == OWL_IMPORTS {
                let name = match &triple.object {
                    Term::NamedNode(target) if family != "vocabulary" => target
                        .as_str()
                        .strip_prefix(&format!("{BLOB}{prefix}/"))
                        .and_then(|n| n.strip_suffix(".ttl")),
                    _ => None,
                };
                let valid = name.filter(|name| {
                    let mut bytes = name.bytes();
                    bytes.next().is_some_and(|first| {
                        first.is_ascii_alphanumeric() || b"_-".contains(&first)
                    }) && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                });
                let name = valid.ok_or_else(|| {
                    io::Error::other(format!("{rel}: invalid ontology import {}", triple.object))
                })?;
                imports.insert(format!("{prefix}/{name}.ttl"));
            }
            if let NamedOrBlankNode::BlankNode(blank) = &mut triple.subject {
                scope_blank(blank);
            }
            if let Term::BlankNode(blank) = &mut triple.object {
                scope_blank(blank);
            }
        }
        pending.extend(imports.into_iter().rev());
        all_triples.extend(triples);
        module_index += 1;
    }

    Ok(all_triples)
}

fn load_ontology_summary_and_capabilities(
    root: &Path,
    crate_names: &BTreeMap<String, String>,
    plugin_ontology_caps: &BTreeSet<String>,
    code_link_caps: &BTreeSet<String>,
) -> io::Result<(OntologySummary, Vec<CapabilityEntry>)> {
    let vocab_triples = read_ontology_family(root, "vocabulary")?;
    let spec_triples = read_ontology_family(root, "specification")?;
    let hist_triples = read_ontology_family(root, "history")?;

    let vocab_unique: HashSet<&Triple> = vocab_triples.iter().collect();
    let spec_unique: HashSet<&Triple> = spec_triples.iter().collect();
    let specification_statement_count = spec_unique.len();
    let vocabulary_statement_count = vocab_unique.len();
    let within_statement_budget = specification_statement_count <= STATEMENT_BUDGET_LIMIT
        && vocabulary_statement_count <= STATEMENT_BUDGET_LIMIT;

    let mut all_subjects: BTreeSet<&str> = BTreeSet::new();
    let mut vocab_subjects: BTreeSet<&str> = BTreeSet::new();
    let mut types_by_subject: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();

    for t in &vocab_triples {
        if let NamedOrBlankNode::NamedNode(n) = &t.subject {
            vocab_subjects.insert(n.as_str());
            all_subjects.insert(n.as_str());
        }
    }
    for t in vocab_triples
        .iter()
        .chain(spec_triples.iter())
        .chain(hist_triples.iter())
    {
        if let NamedOrBlankNode::NamedNode(n) = &t.subject {
            all_subjects.insert(n.as_str());
            if t.predicate.as_str() == RDF_TYPE
                && let Term::NamedNode(class_node) = &t.object
                && let Some(class_name) = class_node.as_str().strip_prefix(NS)
            {
                types_by_subject
                    .entry(n.as_str())
                    .or_default()
                    .insert(class_name);
            }
        }
    }

    let required_vocab = [
        "specification",
        "history",
        "Capability",
        "PullRequest",
        "Decision",
    ];
    let mut vocabulary_complete = required_vocab
        .iter()
        .all(|name| all_subjects.contains(format!("{NS}{name}").as_str()));
    let mut all_refs_resolved = true;
    let mut all_evidence_files_exist = true;

    for t in vocab_triples
        .iter()
        .chain(spec_triples.iter())
        .chain(hist_triples.iter())
    {
        let pred = t.predicate.as_str();
        if pred.starts_with(NS) && !vocab_subjects.contains(pred) && !all_subjects.contains(pred) {
            vocabulary_complete = false;
        }
        if let Term::NamedNode(obj) = &t.object {
            let iri = obj.as_str();
            if iri.starts_with(NS) && !all_subjects.contains(iri) {
                all_refs_resolved = false;
            }
            if let Some(rest) = iri.strip_prefix(BLOB) {
                let rel = rest.split('#').next().unwrap_or(rest);
                if !is_non_symlink_regular_file(root, rel) {
                    all_evidence_files_exist = false;
                }
            }
        }
        if matches!(pred.strip_prefix(NS), Some("affects" | "partOf")) {
            match &t.object {
                Term::NamedNode(target) => {
                    let ok = types_by_subject
                        .get(target.as_str())
                        .is_some_and(|classes| {
                            classes.contains("Capability") || classes.contains("Specification")
                        });
                    if !ok {
                        all_refs_resolved = false;
                    }
                }
                _ => all_refs_resolved = false,
            }
        }
    }

    let mut capability_count = 0usize;
    let mut cap_parents: BTreeMap<String, bool> = BTreeMap::new();
    let mut cap_impls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cap_vers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (subject, classes) in &types_by_subject {
        if let Some(local) = subject.strip_prefix(NS)
            && classes.contains("Capability")
        {
            capability_count += 1;
            let tx_id = format!("tx:{local}");
            cap_parents.entry(tx_id.clone()).or_insert(false);
            cap_impls.entry(tx_id.clone()).or_default();
            cap_vers.entry(tx_id).or_default();
        }
    }

    for t in &spec_triples {
        let NamedOrBlankNode::NamedNode(subj) = &t.subject else {
            continue;
        };
        let Some(local) = subj.as_str().strip_prefix(NS) else {
            continue;
        };
        let tx_id = format!("tx:{local}");
        if !cap_parents.contains_key(&tx_id) {
            continue;
        }
        match t.predicate.as_str().strip_prefix(NS) {
            Some("partOf") => {
                cap_parents.insert(tx_id, true);
            }
            Some("implementedBy") => {
                if let Term::NamedNode(obj) = &t.object
                    && let Some(rest) = obj.as_str().strip_prefix(BLOB)
                {
                    let rel = rest.split('#').next().unwrap_or(rest).to_owned();
                    cap_impls.entry(tx_id).or_default().insert(rel);
                }
            }
            Some("verifiedBy") => {
                if let Term::NamedNode(obj) = &t.object
                    && let Some(rest) = obj.as_str().strip_prefix(BLOB)
                {
                    let rel = rest.split('#').next().unwrap_or(rest).to_owned();
                    cap_vers.entry(tx_id).or_default().insert(rel);
                }
            }
            _ => {}
        }
    }

    let mut capabilities = Vec::new();
    for (tx_id, has_parent) in cap_parents {
        let impl_set = cap_impls.remove(&tx_id).unwrap_or_default();
        let ver_set = cap_vers.remove(&tx_id).unwrap_or_default();
        let touches_scope = impl_set.iter().any(|p| is_tracked_capability_path(p))
            || plugin_ontology_caps.contains(&tx_id)
            || code_link_caps.contains(&tx_id);
        if !touches_scope {
            continue;
        }

        let linked_to_plugin_or_hook = impl_set.iter().any(|p| is_plugin_or_hook_path(p))
            || plugin_ontology_caps.contains(&tx_id);

        let all_implemented_exist = impl_set
            .iter()
            .all(|p| is_non_symlink_regular_file(root, p));
        let all_verified_exist = ver_set.iter().all(|p| is_non_symlink_regular_file(root, p));

        let mut expected_symbols = BTreeSet::new();
        if linked_to_plugin_or_hook {
            for path in &impl_set {
                if let Some(sym) = derive_expected_symbol(path, crate_names) {
                    expected_symbols.insert(sym);
                }
            }
        }

        capabilities.push(CapabilityEntry {
            id: tx_id,
            has_parent,
            implemented_paths: impl_set.into_iter().collect(),
            verified_paths: ver_set.into_iter().collect(),
            linked_to_plugin_or_hook,
            all_implemented_exist,
            all_verified_exist,
            expected_symbols: expected_symbols.into_iter().collect(),
        });
    }

    Ok((
        OntologySummary {
            vocabulary_complete,
            all_refs_resolved,
            all_evidence_files_exist,
            within_statement_budget,
            specification_statement_count,
            vocabulary_statement_count,
            capability_count,
        },
        capabilities,
    ))
}

fn is_tracked_capability_path(path: &str) -> bool {
    path.starts_with("plugins/")
        || path.starts_with("schemas/")
        || path == ".tixology/config.toml"
        || path.starts_with("crates/plugin-sdk/")
        || path.starts_with("crates/config-core/")
        || path.starts_with("crates/workflow-lean/")
        || path.starts_with("integrations/agent-turn/hooks/")
        || path == "integrations/agent-turn/hooks.json"
        || path.starts_with("integrations/agent-turn/skills/")
}

fn is_plugin_or_hook_path(path: &str) -> bool {
    path.starts_with("plugins/")
        || path.starts_with("crates/plugin-sdk/")
        || path.starts_with("schemas/plugin-manifest/")
        || path == "integrations/agent-turn/hooks/hooks.json"
        || path == "integrations/agent-turn/hooks.json"
}

fn extract_crate_dir(path: &str) -> Option<String> {
    let rest = path.strip_prefix("crates/")?;
    let (crate_dir, tail) = rest.split_once('/')?;
    if tail.starts_with("src/") && tail.ends_with(".rs") {
        Some(crate_dir.to_owned())
    } else {
        None
    }
}

fn derive_expected_symbol(path: &str, crate_names: &BTreeMap<String, String>) -> Option<String> {
    if path == "integrations/agent-turn/hooks/hooks.json"
        || path == "integrations/agent-turn/hooks.json"
    {
        return Some(format!("hook_manifest:{path}"));
    }
    if let Some(rest) = path.strip_prefix("plugins/") {
        if rest == "_template/plugin.toml" {
            return Some("plugin_template:example-plugin".to_owned());
        }
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() == 3 && parts[2] == "plugin.toml" {
            return Some(format!("plugin:{}", parts[1]));
        }
        return None;
    }
    if let Some(rest) = path.strip_prefix("crates/")
        && let Some((crate_dir, tail)) = rest.split_once('/')
        && tail.starts_with("src/")
        && tail.ends_with(".rs")
    {
        let pkg = crate_names
            .get(crate_dir)
            .map(String::as_str)
            .unwrap_or(crate_dir);
        return Some(format!("rust_module:{pkg}::{tail}"));
    }
    None
}

fn scan_crate_names(root: &Path) -> BTreeMap<String, String> {
    let mut names = BTreeMap::new();
    let crates_dir = root.join("crates");
    let Ok(entries) = fs::read_dir(&crates_dir) else {
        return names;
    };
    for entry in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if !meta.file_type().is_dir() {
            continue;
        }
        let Some(dir_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let rel = format!("crates/{dir_name}/Cargo.toml");
        if let Ok(raw) = read_non_symlink_text(root, &rel)
            && let Some(pkg_name) = parse_cargo_package_name(&raw)
        {
            names.insert(dir_name, pkg_name);
        }
    }
    names
}

fn parse_cargo_package_name(raw: &str) -> Option<String> {
    let mut in_package = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_package = trimmed == "[package]";
            continue;
        }
        if in_package
            && let Some(rest) = trimmed.strip_prefix("name")
            && let Some(val) = rest.trim_start().strip_prefix('=')
        {
            let val = val.trim();
            if let Some(quoted) = val.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Some(quoted.to_owned());
            }
        }
    }
    None
}

fn scan_rust_module_symbols(
    root: &Path,
    crate_names: &BTreeMap<String, String>,
    needed_crates: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut symbols = BTreeSet::new();
    for crate_dir in needed_crates {
        let rel_src = format!("crates/{crate_dir}/src");
        if !is_non_symlink_dir(root, &rel_src) {
            continue;
        }
        let pkg = crate_names
            .get(crate_dir)
            .map(String::as_str)
            .unwrap_or(crate_dir);
        let mut files = Vec::new();
        walk_rs_files(
            &root.join(&rel_src),
            &root.join(format!("crates/{crate_dir}")),
            &mut files,
        );
        for rel_file in files {
            symbols.insert(format!("rust_module:{pkg}::{rel_file}"));
        }
    }
    symbols
}

fn walk_rs_files(dir: &Path, crate_root: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.file_type().is_dir() {
            walk_rs_files(&path, crate_root, out);
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(rel) = path.strip_prefix(crate_root)
            && let Some(rel_str) = rel.to_str()
        {
            out.push(rel_str.replace('\\', "/"));
        }
    }
}

fn crate_has_pub_symbol(
    root: &Path,
    crate_names: &BTreeMap<String, String>,
    target_crate: &str,
    target_symbol: &str,
) -> bool {
    let Some((dir_name, _)) = crate_names
        .iter()
        .find(|(_, name)| name.as_str() == target_crate)
    else {
        return false;
    };
    let rel_src = format!("crates/{dir_name}/src");
    if !is_non_symlink_dir(root, &rel_src) {
        return false;
    }
    let mut files = Vec::new();
    walk_rs_files(&root.join(&rel_src), root, &mut files);
    for rel_file in files {
        let Ok(source) = read_non_symlink_text(root, &rel_file) else {
            continue;
        };
        if source_defines_pub_symbol(&source, target_symbol) {
            return true;
        }
    }
    false
}

fn source_defines_pub_symbol(source: &str, target: &str) -> bool {
    let mut in_block_comment = false;
    for line in source.lines() {
        let mut trimmed = line.trim();
        if in_block_comment {
            if let Some(end) = trimmed.find("*/") {
                trimmed = trimmed[end + 2..].trim();
                in_block_comment = false;
            } else {
                continue;
            }
        }
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(start) = trimmed.find("/*") {
            if !trimmed[start + 2..].contains("*/") {
                in_block_comment = true;
            }
            trimmed = trimmed[..start].trim();
        }
        for kw in [
            "pub fn ",
            "pub struct ",
            "pub enum ",
            "pub trait ",
            "pub const ",
        ] {
            if let Some(rest) = trimmed.strip_prefix(kw) {
                let ident: String = rest
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect();
                if ident == target {
                    return true;
                }
            }
        }
    }
    false
}

fn load_plugins(
    root: &Path,
    policy: DriftPolicy,
    crate_names: &BTreeMap<String, String>,
) -> io::Result<(Vec<PluginEntry>, BTreeSet<String>, Vec<String>)> {
    let mut entries = Vec::new();
    let mut symbols = BTreeSet::new();
    let mut warnings = Vec::new();

    if !is_non_symlink_dir(root, "plugins") {
        return Ok((entries, symbols, warnings));
    }

    let sdk_registry = load_registry_from_dir(&root.join("plugins")).ok();

    if is_non_symlink_dir(root, "plugins/_template") {
        let (entry, plugin_syms, mut warns) = inspect_plugin_dir(
            root,
            "plugins/_template",
            PluginKind::Harness,
            true,
            policy,
            sdk_registry.as_ref(),
            crate_names,
        );
        symbols.extend(plugin_syms);
        warnings.append(&mut warns);
        entries.push(entry);
    }

    for (dir_name, expected_kind) in KIND_DIRS {
        let rel_kind = format!("plugins/{dir_name}");
        if !is_non_symlink_dir(root, &rel_kind) {
            continue;
        }
        let Ok(read_dir) = fs::read_dir(root.join(&rel_kind)) else {
            continue;
        };
        let mut children: Vec<String> = read_dir
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|name| !name.starts_with('.') && name != "_template")
            .collect();
        children.sort();

        for folder in children {
            let rel_plugin = format!("{rel_kind}/{folder}");
            if !is_non_symlink_dir(root, &rel_plugin) {
                continue;
            }
            let (entry, plugin_syms, mut warns) = inspect_plugin_dir(
                root,
                &rel_plugin,
                expected_kind,
                false,
                policy,
                sdk_registry.as_ref(),
                crate_names,
            );
            symbols.extend(plugin_syms);
            warnings.append(&mut warns);
            entries.push(entry);
        }
    }

    entries.sort_by(|a, b| (a.id.as_str(), a.is_template).cmp(&(b.id.as_str(), b.is_template)));
    Ok((entries, symbols, warnings))
}

#[allow(clippy::too_many_arguments)]
fn inspect_plugin_dir(
    root: &Path,
    rel_dir: &str,
    expected_kind: PluginKind,
    is_template: bool,
    policy: DriftPolicy,
    sdk_registry: Option<&tixology_plugin_sdk::PluginRegistry>,
    crate_names: &BTreeMap<String, String>,
) -> (PluginEntry, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let folder = Path::new(rel_dir)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_dir)
        .to_owned();
    let manifest_rel = format!("{rel_dir}/plugin.toml");
    let raw = match read_non_symlink_text(root, &manifest_rel) {
        Ok(text) => text,
        Err(_) => {
            return (
                PluginEntry {
                    id: folder,
                    kind: expected_kind,
                    is_template,
                    manifest_valid: false,
                    registered_in_rust: false,
                    config_section: String::new(),
                    config_section_segments: Vec::new(),
                    referenced_keys: Vec::new(),
                    plugin_schema_keys: Vec::new(),
                    skill_declared: false,
                    skill_file_present: is_non_symlink_regular_file(
                        root,
                        &format!("{rel_dir}/SKILL.md"),
                    ),
                    entrypoint_ref: "rust_symbol:unknown::missing".to_owned(),
                    entrypoint_registered: false,
                    ontology_capabilities: Vec::new(),
                },
                Vec::new(),
                warnings,
            );
        }
    };

    let manifest = match parse_manifest_toml(&raw) {
        Ok(m) => m,
        Err(_) => {
            return (
                PluginEntry {
                    id: folder,
                    kind: expected_kind,
                    is_template,
                    manifest_valid: false,
                    registered_in_rust: false,
                    config_section: String::new(),
                    config_section_segments: Vec::new(),
                    referenced_keys: Vec::new(),
                    plugin_schema_keys: Vec::new(),
                    skill_declared: false,
                    skill_file_present: is_non_symlink_regular_file(
                        root,
                        &format!("{rel_dir}/SKILL.md"),
                    ),
                    entrypoint_ref: "rust_symbol:unknown::invalid".to_owned(),
                    entrypoint_registered: false,
                    ontology_capabilities: Vec::new(),
                },
                Vec::new(),
                warnings,
            );
        }
    };

    let kind = PluginKind::from_sdk(manifest.kind);
    let kind_matches_dir = is_template || kind == expected_kind;
    let id_matches_dir = is_template || manifest.id == folder;
    let manifest_valid = kind_matches_dir && id_matches_dir;

    let registered_in_rust = if is_template {
        let schema_ok = match &manifest.config.schema_path {
            Some(rel) => {
                is_safe_relative_path(rel)
                    && is_non_symlink_regular_file(root, &format!("{rel_dir}/{rel}"))
            }
            None => true,
        };
        let mut temp = tixology_plugin_sdk::PluginRegistry::new();
        let schema_val = manifest.config.schema_path.as_ref().and_then(|rel| {
            let text = read_non_symlink_text(root, &format!("{rel_dir}/{rel}")).ok()?;
            serde_json::from_str(&text).ok()
        });
        manifest_valid && schema_ok && temp.register(manifest.clone(), schema_val).is_ok()
    } else {
        sdk_registry.and_then(|reg| reg.get(&manifest.id)).is_some()
    };

    let mut referenced_keys: BTreeSet<Vec<String>> = BTreeSet::new();
    for key in manifest
        .config
        .required_keys
        .iter()
        .chain(manifest.config.optional_keys.iter())
    {
        referenced_keys.insert(split_dot(key));
    }
    for binding in &manifest.config.secret_refs {
        referenced_keys.insert(split_dot(&binding.config_key));
    }

    let mut plugin_schema_keys = BTreeSet::new();
    if let Some(schema_rel) = &manifest.config.schema_path
        && is_safe_relative_path(schema_rel)
        && let Ok(schema_raw) = read_non_symlink_text(root, &format!("{rel_dir}/{schema_rel}"))
        && let Ok(schema_json) = serde_json::from_str::<Value>(&schema_raw)
    {
        collect_plugin_schema_keys(&schema_json, &mut Vec::new(), &mut plugin_schema_keys);
    }

    let skill_declared = manifest.skill_path.is_some();
    let skill_file_present = match &manifest.skill_path {
        Some(rel) => {
            is_safe_relative_path(rel)
                && is_non_symlink_regular_file(root, &format!("{rel_dir}/{rel}"))
        }
        None => is_non_symlink_regular_file(root, &format!("{rel_dir}/SKILL.md")),
    };
    if !is_template && !skill_declared && !policy.require_plugin_skills {
        warnings.push(format!(
            "phased SKILL.md check: plugin '{}' does not declare skill_path yet (enforced when --require-plugin-skills is set)",
            manifest.id
        ));
    }

    let entrypoint_ref = format!(
        "rust_symbol:{}::{}",
        manifest.entrypoint.crate_name, manifest.entrypoint.symbol
    );
    let symbol_in_workspace = crate_names
        .values()
        .any(|name| name == &manifest.entrypoint.crate_name);
    let entrypoint_registered = if is_template && !symbol_in_workspace {
        // The _template scaffold uses a placeholder crate name (`tixology-plugin-example`).
        true
    } else {
        crate_has_pub_symbol(
            root,
            crate_names,
            &manifest.entrypoint.crate_name,
            &manifest.entrypoint.symbol,
        )
    };

    let mut plugin_symbols = Vec::new();
    if registered_in_rust {
        plugin_symbols.push(if is_template {
            format!("plugin_template:{}", manifest.id)
        } else {
            format!("plugin:{}", manifest.id)
        });
        if is_template && !symbol_in_workspace {
            // Register the template's placeholder entrypoint symbol explicitly so the model stays sound.
            plugin_symbols.push(entrypoint_ref.clone());
        }
    }

    let mut ontology_capabilities = manifest.ontology_capabilities;
    ontology_capabilities.sort();
    ontology_capabilities.dedup();

    let config_section_segments = split_dot(&manifest.config.section);

    (
        PluginEntry {
            id: manifest.id,
            kind,
            is_template,
            manifest_valid,
            registered_in_rust,
            config_section: manifest.config.section,
            config_section_segments,
            referenced_keys: referenced_keys.into_iter().collect(),
            plugin_schema_keys: plugin_schema_keys.into_iter().collect(),
            skill_declared,
            skill_file_present,
            entrypoint_ref,
            entrypoint_registered,
            ontology_capabilities,
        },
        plugin_symbols,
        warnings,
    )
}

fn collect_plugin_schema_keys(
    schema: &Value,
    prefix: &mut Vec<String>,
    out: &mut BTreeSet<Vec<String>>,
) {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (key, value) in props {
        prefix.push(key.clone());
        out.insert(prefix.clone());
        collect_plugin_schema_keys(value, prefix, out);
        prefix.pop();
    }
}

fn load_hooks(root: &Path) -> io::Result<(Vec<HookManifestEntry>, BTreeSet<String>)> {
    let mut events: BTreeMap<String, (bool, bool)> = BTreeMap::new();
    let mut symbols = BTreeSet::new();

    for (rel, wrapper_key) in [
        ("integrations/agent-turn/hooks/hooks.json", "hooks"),
        ("integrations/agent-turn/hooks.json", "tixology-turn"),
    ] {
        let Ok(raw) = read_non_symlink_text(root, rel) else {
            continue;
        };
        let Ok(json) = serde_json::from_str::<Value>(&raw) else {
            continue;
        };
        let Some(table) = json.get(wrapper_key).and_then(Value::as_object) else {
            continue;
        };
        let mut manifest_ok = !table.is_empty();
        for (event_name, handlers) in table {
            let mut scripts = Vec::new();
            collect_hook_commands(handlers, &mut scripts);
            let has_scripts = !scripts.is_empty();
            let all_exist = scripts.iter().all(|cmd| {
                extract_hook_script_path(cmd)
                    .is_some_and(|script_rel| is_non_symlink_regular_file(root, &script_rel))
            });
            if !has_scripts || !all_exist {
                manifest_ok = false;
            }
            let entry = events.entry(event_name.clone()).or_insert((false, true));
            entry.0 |= has_scripts;
            entry.1 &= all_exist;
        }
        if manifest_ok {
            symbols.insert(format!("hook_manifest:{rel}"));
        }
    }

    let hooks = events
        .into_iter()
        .map(
            |(event_name, (has_scripts, all_scripts_exist))| HookManifestEntry {
                event_name,
                has_scripts,
                all_scripts_exist,
            },
        )
        .collect();
    Ok((hooks, symbols))
}

fn collect_hook_commands(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(cmd) = map.get("command").and_then(Value::as_str) {
                out.push(cmd.to_owned());
            }
            if let Some(nested) = map.get("hooks") {
                collect_hook_commands(nested, out);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_hook_commands(item, out);
            }
        }
        _ => {}
    }
}

fn extract_hook_script_path(command: &str) -> Option<String> {
    if let Some(idx) = command.find("${CLAUDE_PLUGIN_ROOT}/") {
        let rest = &command[idx + "${CLAUDE_PLUGIN_ROOT}/".len()..];
        let rel: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
            .collect();
        if !rel.is_empty() {
            return Some(format!("integrations/agent-turn/{rel}"));
        }
    }
    if let Some(idx) = command.find("./scripts/") {
        let rest = &command[idx + 2..];
        let rel: String = rest
            .chars()
            .take_while(|c| !c.is_whitespace() && *c != '"' && *c != '\'')
            .collect();
        if !rel.is_empty() {
            return Some(format!("integrations/agent-turn/{rel}"));
        }
    }
    None
}

fn load_harness_mappings(root: &Path) -> io::Result<Vec<HarnessMappingEntry>> {
    let rel_dir = "schemas/harness-mappings/v1";
    if !is_non_symlink_dir(root, rel_dir) {
        return Ok(Vec::new());
    }
    let mut files: Vec<String> = fs::read_dir(root.join(rel_dir))?
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|name| name.ends_with(".json") && name != "schema.json")
        .collect();
    files.sort();

    let mut mappings = Vec::new();
    for file in files {
        let rel = format!("{rel_dir}/{file}");
        let fallback_id = file.trim_end_matches(".json").to_owned();
        let Ok(raw) = read_non_symlink_text(root, &rel) else {
            mappings.push(HarnessMappingEntry {
                harness_id: fallback_id,
                valid: false,
                events: Vec::new(),
            });
            continue;
        };
        match validate_harness_mapping_json(&raw) {
            Ok(parsed) => {
                let events: Vec<String> = parsed
                    .events
                    .keys()
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                mappings.push(HarnessMappingEntry {
                    harness_id: parsed.harness_id,
                    valid: true,
                    events,
                });
            }
            Err(_) => {
                let events = serde_json::from_str::<Value>(&raw)
                    .ok()
                    .and_then(|v| v.get("events").and_then(Value::as_object).cloned())
                    .map(|m| {
                        m.keys()
                            .cloned()
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect()
                    })
                    .unwrap_or_default();
                mappings.push(HarnessMappingEntry {
                    harness_id: fallback_id,
                    valid: false,
                    events,
                });
            }
        }
    }
    mappings.sort_by(|a, b| a.harness_id.cmp(&b.harness_id));
    Ok(mappings)
}

fn load_agent_turn_skills(root: &Path) -> io::Result<Vec<AgentTurnSkillEntry>> {
    let rel_dir = "integrations/agent-turn/skills";
    if !is_non_symlink_dir(root, rel_dir) {
        return Ok(Vec::new());
    }
    let mut names: Vec<String> = fs::read_dir(root.join(rel_dir))?
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|name| !name.starts_with('.'))
        .collect();
    names.sort();

    let mut skills = Vec::new();
    for name in names {
        let skill_dir_rel = format!("{rel_dir}/{name}");
        if !is_non_symlink_dir(root, &skill_dir_rel) {
            continue;
        }
        let skill_file_present =
            is_non_symlink_regular_file(root, &format!("{skill_dir_rel}/SKILL.md"));
        skills.push(AgentTurnSkillEntry {
            name,
            skill_file_present,
        });
    }
    Ok(skills)
}

fn load_code_links(root: &Path) -> io::Result<Vec<CodeLinkEntry>> {
    let rel = "docs/ontology/code-links.json";
    if !is_non_symlink_regular_file(root, rel) {
        return Ok(Vec::new());
    }
    let raw = read_non_symlink_text(root, rel)?;
    let parsed: CodeLinksFile = serde_json::from_str(&raw).map_err(io::Error::other)?;
    let mut entries: Vec<CodeLinkEntry> = parsed
        .mappings
        .into_iter()
        .map(|m| {
            let capability_id = m
                .capability
                .strip_prefix(NS)
                .map(|local| format!("tx:{local}"))
                .unwrap_or(m.capability);
            let path_exists = is_non_symlink_regular_file(root, &m.path);
            CodeLinkEntry {
                capability_id,
                path: m.path,
                path_exists,
            }
        })
        .collect();
    entries.sort_by(|a, b| {
        (a.capability_id.as_str(), a.path.as_str())
            .cmp(&(b.capability_id.as_str(), b.path.as_str()))
    });
    Ok(entries)
}

fn split_dot(path: &str) -> Vec<String> {
    if path.is_empty() {
        Vec::new()
    } else {
        path.split('.').map(str::to_owned).collect()
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn lean_bool(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

fn lean_str(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                write!(out, "\\u{:04x}", c as u32).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn lean_str_list(items: &[String]) -> String {
    let parts: Vec<String> = items.iter().map(|s| lean_str(s)).collect();
    format!("[{}]", parts.join(", "))
}

fn lean_str_list_list(items: &[Vec<String>]) -> String {
    let parts: Vec<String> = items.iter().map(|xs| lean_str_list(xs)).collect();
    format!("[{}]", parts.join(", "))
}

fn render_policy_lean(policy: &DriftPolicy) -> String {
    format!(
        "  {{ requirePluginSkills := {}, requireEnabledPluginsRegistered := {} }}",
        lean_bool(policy.require_plugin_skills),
        lean_bool(policy.require_enabled_plugins_registered)
    )
}

fn render_snapshot_lean(snap: &DriftSnapshot) -> String {
    let ont = &snap.ontology;
    let r = &snap.schemas;
    let kinds: Vec<&str> = r.plugin_kinds.iter().map(|k| k.lean_ctor()).collect();

    let caps: Vec<String> = snap
        .capabilities
        .iter()
        .map(|c| {
            format!(
                "      {{ id := {}, hasParent := {}, implementedPaths := {}, verifiedPaths := {}, linkedToPluginOrHook := {}, allImplementedExist := {}, allVerifiedExist := {}, expectedSymbols := {} }}",
                lean_str(&c.id),
                lean_bool(c.has_parent),
                lean_str_list(&c.implemented_paths),
                lean_str_list(&c.verified_paths),
                lean_bool(c.linked_to_plugin_or_hook),
                lean_bool(c.all_implemented_exist),
                lean_bool(c.all_verified_exist),
                lean_str_list(&c.expected_symbols),
            )
        })
        .collect();

    let code_links: Vec<String> = snap
        .code_links
        .iter()
        .map(|l| {
            format!(
                "      {{ capabilityId := {}, path := {}, pathExists := {} }}",
                lean_str(&l.capability_id),
                lean_str(&l.path),
                lean_bool(l.path_exists),
            )
        })
        .collect();

    let plugins: Vec<String> = snap
        .plugins
        .iter()
        .map(|p| {
            format!(
                "      {{ id := {}, kind := {}, isTemplate := {}, manifestValid := {}, registeredInRust := {}, configSection := {}, configSectionSegments := {}, referencedKeys := {}, pluginSchemaKeys := {}, skillDeclared := {}, skillFilePresent := {}, entrypointRef := {}, entrypointRegistered := {}, ontologyCapabilities := {} }}",
                lean_str(&p.id),
                p.kind.lean_ctor(),
                lean_bool(p.is_template),
                lean_bool(p.manifest_valid),
                lean_bool(p.registered_in_rust),
                lean_str(&p.config_section),
                lean_str_list(&p.config_section_segments),
                lean_str_list_list(&p.referenced_keys),
                lean_str_list_list(&p.plugin_schema_keys),
                lean_bool(p.skill_declared),
                lean_bool(p.skill_file_present),
                lean_str(&p.entrypoint_ref),
                lean_bool(p.entrypoint_registered),
                lean_str_list(&p.ontology_capabilities),
            )
        })
        .collect();

    let hooks: Vec<String> = snap
        .hooks
        .iter()
        .map(|h| {
            format!(
                "      {{ eventName := {}, hasScripts := {}, allScriptsExist := {} }}",
                lean_str(&h.event_name),
                lean_bool(h.has_scripts),
                lean_bool(h.all_scripts_exist),
            )
        })
        .collect();

    let mappings: Vec<String> = snap
        .harness_mappings
        .iter()
        .map(|m| {
            format!(
                "      {{ harnessId := {}, valid := {}, events := {} }}",
                lean_str(&m.harness_id),
                lean_bool(m.valid),
                lean_str_list(&m.events),
            )
        })
        .collect();

    let skills: Vec<String> = snap
        .agent_turn_skills
        .iter()
        .map(|s| {
            format!(
                "      {{ name := {}, skillFilePresent := {} }}",
                lean_str(&s.name),
                lean_bool(s.skill_file_present),
            )
        })
        .collect();

    format!(
        "  {{\n\
         \x20   ontology := {{ vocabularyComplete := {}, allRefsResolved := {}, allEvidenceFilesExist := {}, withinStatementBudget := {}, specificationStatementCount := {}, vocabularyStatementCount := {}, capabilityCount := {} }}\n\
         \x20   schemas := {{\n\
         \x20     centralSchemaMatchesRust := {}\n\
         \x20     pluginSchemaMatchesRust := {}\n\
         \x20     centralConfigValid := {}\n\
         \x20     topSections := {}\n\
         \x20     concretePaths := {}\n\
         \x20     wildcardSections := {}\n\
         \x20     harnessIds := {}\n\
         \x20     pluginKinds := [{}]\n\
         \x20     manifestSectionPrefixes := {}\n\
         \x20   }}\n\
         \x20   capabilities := [\n{}\n    ]\n\
         \x20   codeLinks := [\n{}\n    ]\n\
         \x20   plugins := [\n{}\n    ]\n\
         \x20   enabledPlugins := {}\n\
         \x20   hooks := [\n{}\n    ]\n\
         \x20   harnessMappings := [\n{}\n    ]\n\
         \x20   agentTurnSkills := [\n{}\n    ]\n\
         \x20   registeredSymbols := {}\n\
         \x20 }}",
        lean_bool(ont.vocabulary_complete),
        lean_bool(ont.all_refs_resolved),
        lean_bool(ont.all_evidence_files_exist),
        lean_bool(ont.within_statement_budget),
        ont.specification_statement_count,
        ont.vocabulary_statement_count,
        ont.capability_count,
        lean_bool(r.central_schema_matches_rust),
        lean_bool(r.plugin_schema_matches_rust),
        lean_bool(r.central_config_valid),
        lean_str_list(&r.top_sections),
        lean_str_list_list(&r.concrete_paths),
        lean_str_list_list(&r.wildcard_sections),
        lean_str_list(&r.harness_ids),
        kinds.join(", "),
        lean_str_list(&r.manifest_section_prefixes),
        caps.join(",\n"),
        code_links.join(",\n"),
        plugins.join(",\n"),
        lean_str_list(&snap.enabled_plugins),
        hooks.join(",\n"),
        mappings.join(",\n"),
        skills.join(",\n"),
        lean_str_list(&snap.registered_symbols),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct FixtureRepo(PathBuf);

    impl FixtureRepo {
        fn new_minimal() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().join(format!(
                "tix-ontology-drift-unit-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            let repo = Self(root);
            repo.write(
                "schemas/central-config/v1/schema.json",
                CENTRAL_CONFIG_SCHEMA_JSON,
            );
            repo.write(
                "schemas/plugin-manifest/v1/schema.json",
                PLUGIN_MANIFEST_SCHEMA_JSON,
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
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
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

        fn write(&self, rel: &str, content: &str) {
            let full = self.0.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(full, content).unwrap();
        }
    }

    impl Drop for FixtureRepo {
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

    #[test]
    fn live_repository_ontology_drift_ir_is_clean_and_deterministic() {
        let root = repo_root();
        let first = render_bundle(&root, DriftPolicy::default()).unwrap();
        let second = render_bundle(&root, DriftPolicy::default()).unwrap();
        assert!(
            first.diagnostics.is_empty(),
            "unexpected drift diagnostics: {:?}",
            first.diagnostics
        );
        assert_eq!(first.lean, second.lean);
        assert_eq!(first.manifest, second.manifest);
        assert!(first.snapshot.ontology.capability_count > 0);
        assert!(!first.snapshot.capabilities.is_empty());
        assert!(!first.snapshot.hooks.is_empty());
        assert_eq!(first.snapshot.harness_mappings.len(), 4);
        assert!(!first.snapshot.agent_turn_skills.is_empty());
        assert!(!first.snapshot.plugins.is_empty());
    }

    #[test]
    fn fixture_baseline_is_clean_and_negative_drifts_are_detected_deterministically() {
        let clean = FixtureRepo::new_minimal();
        let bundle = render_bundle(&clean.0, DriftPolicy::default()).unwrap();
        assert!(bundle.diagnostics.is_empty(), "{:?}", bundle.diagnostics);

        // 1. Missing declared plugin SKILL.md fails even in phased mode.
        let missing_declared_skill = FixtureRepo::new_minimal();
        fs::remove_file(
            missing_declared_skill
                .0
                .join("plugins/harness/demo/SKILL.md"),
        )
        .unwrap();
        let d = render_bundle(&missing_declared_skill.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(d.iter().any(|e| e.code == "missing_plugin_skill"), "{d:?}");

        // 2. Undeclared plugin SKILL.md warns in phased mode and fails when enforced.
        let undeclared_skill = FixtureRepo::new_minimal();
        let manifest =
            fs::read_to_string(undeclared_skill.0.join("plugins/harness/demo/plugin.toml"))
                .unwrap()
                .replace("skill_path = \"SKILL.md\"\n", "");
        undeclared_skill.write("plugins/harness/demo/plugin.toml", &manifest);
        fs::remove_file(undeclared_skill.0.join("plugins/harness/demo/SKILL.md")).unwrap();
        let phased = render_bundle(&undeclared_skill.0, DriftPolicy::default()).unwrap();
        assert!(phased.diagnostics.is_empty(), "{:?}", phased.diagnostics);
        assert!(!phased.warnings.is_empty());
        let enforced = render_bundle(
            &undeclared_skill.0,
            DriftPolicy {
                require_plugin_skills: true,
                require_enabled_plugins_registered: false,
            },
        )
        .unwrap();
        assert!(
            enforced
                .diagnostics
                .iter()
                .any(|e| e.code == "missing_plugin_skill"),
            "{:?}",
            enforced.diagnostics
        );

        // 3. Mismatched config field (concrete section key not in central config schema).
        let bad_config_field = FixtureRepo::new_minimal();
        let manifest =
            fs::read_to_string(bad_config_field.0.join("plugins/harness/demo/plugin.toml"))
                .unwrap()
                .replace(
                    "section = \"plugins.settings.demo\"",
                    "section = \"clouds.gcp\"",
                )
                .replace(
                    "required_keys = [\"mode\"]",
                    "required_keys = [\"nonexistent_key\"]",
                );
        bad_config_field.write("plugins/harness/demo/plugin.toml", &manifest);
        let d = render_bundle(&bad_config_field.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "mismatched_config_field"),
            "{d:?}"
        );

        // 4. Unregistered hook event in harness mapping.
        let bad_hook = FixtureRepo::new_minimal();
        let mapping = fs::read_to_string(bad_hook.0.join("schemas/harness-mappings/v1/codex.json"))
            .unwrap()
            .replace(
                "\"Stop\":",
                "\"GhostEvent\": { \"host_event\": \"GhostEvent\", \"timeout_seconds\": 8, \"supported\": true },\n    \"Stop\":",
            );
        bad_hook.write("schemas/harness-mappings/v1/codex.json", &mapping);
        let d = render_bundle(&bad_hook.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "unregistered_hook_event"),
            "{d:?}"
        );

        // 5. Unregistered capability in plugin manifest and code-links.json.
        let bad_cap = FixtureRepo::new_minimal();
        let manifest = fs::read_to_string(bad_cap.0.join("plugins/harness/demo/plugin.toml"))
            .unwrap()
            .replace("tx:demoCap", "tx:doesNotExist");
        bad_cap.write("plugins/harness/demo/plugin.toml", &manifest);
        let d = render_bundle(&bad_cap.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "unregistered_capability"),
            "{d:?}"
        );

        // 6. Unregistered implementation symbol in plugin entrypoint.
        let bad_sym = FixtureRepo::new_minimal();
        bad_sym.write("crates/demo/src/lib.rs", "pub fn renamed_demo() {}\n");
        let d = render_bundle(&bad_sym.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_implementation_symbol"),
            "{d:?}"
        );

        // 7. Schema-vs-Rust parity mismatch.
        let bad_schema = FixtureRepo::new_minimal();
        let schema = fs::read_to_string(bad_schema.0.join("schemas/central-config/v1/schema.json"))
            .unwrap()
            .replace("\"Tixology Central Configuration v1\"", "\"Drifted Title\"");
        bad_schema.write("schemas/central-config/v1/schema.json", &schema);
        let d = render_bundle(&bad_schema.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "schema_parity_mismatch"),
            "{d:?}"
        );

        // 8. Missing agent-turn skill SKILL.md.
        let bad_agent_skill = FixtureRepo::new_minimal();
        fs::remove_file(
            bad_agent_skill
                .0
                .join("integrations/agent-turn/skills/demo/SKILL.md"),
        )
        .unwrap();
        let d = render_bundle(&bad_agent_skill.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "missing_agent_turn_skill"),
            "{d:?}"
        );
    }
}
