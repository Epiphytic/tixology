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
    CliOverrides,
    native::{
        check_optional_relative_member, read_bounded_relative_file,
        read_bounded_relative_file_with_limit,
    },
    parse::{parse_json_unique, parse_toml_to_value},
    resolve_central_config,
    schema_contract::{
        CENTRAL_CONFIG_CONSTS, CENTRAL_CONFIG_ENUMS, CENTRAL_CONFIG_OBJECTS, CENTRAL_CONFIG_TYPES,
        SchemaEnumContract, SchemaObjectContract, SchemaTypeContract,
    },
    validate_central_config, validate_config_with_externals, validate_harness_mapping_json,
    validate_runtime_profiles_json,
};
use tixology_plugin_sdk::{
    manifest::{PluginKind as SdkPluginKind, parse_manifest_toml},
    native::load_registry_from_dir,
    schema_contract::{
        PLUGIN_MANIFEST_CONSTS, PLUGIN_MANIFEST_ENUMS, PLUGIN_MANIFEST_OBJECTS,
        PLUGIN_MANIFEST_TYPES,
    },
    schema_subset::validate_plugin_schema,
    validate::{VALID_CONFIG_ROOTS, is_safe_relative_path},
};

const NS: &str = "urn:tixology:repo:";
const BLOB: &str = "https://github.com/Epiphytic/tixology/blob/main/";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
const OWL_IMPORTS: &str = "http://www.w3.org/2002/07/owl#imports";
const STATEMENT_BUDGET_LIMIT: usize = 20_480;
const GENERATOR_VERSION: u32 = 2;
const MAX_SOURCE_TEXT_BYTES: usize = 2 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 16;
const MAX_WALK_FILES: usize = 2048;
const TEMPLATE_PLACEHOLDER_CRATE: &str = "tixology-plugin-example";
const TEMPLATE_PLACEHOLDER_SYMBOL: &str = "register_plugin";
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
    pub kind_valid: bool,
    pub is_template: bool,
    pub manifest_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_error: Option<String>,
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
    pub manifest_path: String,
    pub event_name: String,
    pub has_scripts: bool,
    pub all_scripts_exist: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessMappingEntry {
    pub harness_id: String,
    pub hook_manifest_path: String,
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
    input_hashes: BTreeMap<String, String>,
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

    let mut input_hashes = BTreeMap::new();
    let (schemas, enabled_plugins, mut warnings) = load_schema_registry(&root, &mut input_hashes)?;
    let (hooks, hook_symbols, mut hook_warnings) = load_hooks(&root, &mut input_hashes)?;
    warnings.append(&mut hook_warnings);
    let harness_mappings = load_harness_mappings(&root, &mut input_hashes)?;
    let agent_turn_skills = load_agent_turn_skills(&root, &mut input_hashes)?;
    let code_links_raw = load_code_links(&root, &mut input_hashes)?;
    let crate_names = scan_crate_names(&root)?;
    let (plugins, plugin_symbols, mut plugin_warnings) =
        load_plugins(&root, policy, &crate_names, &mut input_hashes)?;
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
        &mut input_hashes,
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
    let rust_module_symbols =
        scan_rust_module_symbols(&root, &crate_names, &needed_crates, &mut input_hashes)?;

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
            && crate_has_pub_symbol(
                &root,
                &crate_names,
                crate_name,
                symbol_name,
                &mut input_hashes,
            )?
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
        schema_version: 2,
        generator_version: GENERATOR_VERSION,
        lean_toolchain: TOOLCHAIN.trim_end().to_owned(),
        policy,
        input_hashes,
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

pub fn verify_bundle_dir(bundle: &DriftBundle, bundle_dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(bundle_dir).map_err(|err| {
        io::Error::other(format!(
            "cannot inspect exported bundle directory '{}': {err}",
            bundle_dir.display()
        ))
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::other(format!(
            "exported bundle path '{}' must be a real directory",
            bundle_dir.display()
        )));
    }
    let allowed: BTreeSet<&str> = ["GeneratedDrift.lean", "drift-manifest.json"]
        .into_iter()
        .collect();
    for entry in fs::read_dir(bundle_dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            io::Error::other("exported bundle directory contains non-UTF-8 entry name")
        })?;
        if !allowed.contains(name_str) {
            return Err(io::Error::other(format!(
                "exported bundle directory contains unexpected entry '{name_str}'"
            )));
        }
    }
    for (name, expected) in [
        ("GeneratedDrift.lean", bundle.lean.as_str()),
        ("drift-manifest.json", bundle.manifest.as_str()),
    ] {
        let actual = read_non_symlink_text_capped(bundle_dir, name, MAX_SOURCE_TEXT_BYTES)
            .map_err(|err| {
                io::Error::other(format!("exported bundle file '{name}' invalid: {err}"))
            })?;
        if actual != expected {
            return Err(io::Error::other(format!(
                "exported bundle file '{name}' does not match regenerated ontology drift bundle (tampered or stale)"
            )));
        }
    }
    Ok(())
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
    let hook_events: BTreeSet<(&str, &str)> = snap
        .hooks
        .iter()
        .map(|h| (h.manifest_path.as_str(), h.event_name.as_str()))
        .collect();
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
            let detail = p
                .manifest_error
                .as_deref()
                .unwrap_or("plugin manifest failed schema or SDK validation");
            out.push(diag("invalid_plugin_manifest", &p.id, detail));
        }
        if !p.registered_in_rust {
            out.push(diag(
                "unregistered_plugin",
                &p.id,
                "plugin failed registration in tixology-plugin-sdk PluginRegistry",
            ));
        }
        if !p.kind_valid || !r.plugin_kinds.contains(&p.kind) {
            let detail = p
                .manifest_error
                .as_deref()
                .unwrap_or("plugin kind is not listed in schemas/plugin-manifest/v1/schema.json");
            out.push(diag("unsupported_plugin_kind", &p.id, detail));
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
                "required plugin SKILL.md is missing, empty, or lacks Markdown headings",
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
            if !hook_events.contains(&(m.hook_manifest_path.as_str(), ev.as_str())) {
                out.push(diag(
                    "unregistered_hook_event",
                    &m.harness_id,
                    format!(
                        "harness mapping event '{ev}' is not registered in '{}'",
                        m.hook_manifest_path
                    ),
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

fn record_input_hash(input_hashes: &mut BTreeMap<String, String>, rel: &str, text: &str) {
    let normalized = rel.replace('\\', "/");
    input_hashes.insert(normalized, sha256_hex(text.as_bytes()));
}

fn read_bounded_config_text(
    root: &Path,
    rel: &str,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<String> {
    let text = read_bounded_relative_file(root, rel, false)
        .map_err(|err| io::Error::other(format!("{rel}: {}: {}", err.code, err.message)))?;
    record_input_hash(input_hashes, rel, &text);
    Ok(text)
}

fn read_non_symlink_text_capped(root: &Path, rel: &str, max_bytes: usize) -> io::Result<String> {
    read_bounded_relative_file_with_limit(root, rel, false, max_bytes)
        .map_err(|err| io::Error::other(format!("{rel}: {}: {}", err.code, err.message)))
}

fn read_source_text_hashed(
    root: &Path,
    rel: &str,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<String> {
    let text = read_non_symlink_text_capped(root, rel, MAX_SOURCE_TEXT_BYTES)?;
    record_input_hash(input_hashes, rel, &text);
    Ok(text)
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

fn resolve_schema_node<'a>(
    root: &'a Value,
    mut node: &'a Value,
    visited: &mut BTreeSet<String>,
) -> Option<&'a Value> {
    let defs = root.get("$defs").and_then(Value::as_object);
    loop {
        let Some(ref_str) = node.get("$ref").and_then(Value::as_str) else {
            return Some(node);
        };
        let def_name = ref_str.strip_prefix("#/$defs/")?;
        if !visited.insert(def_name.to_owned()) {
            return None;
        }
        node = defs?.get(def_name)?;
    }
}

fn schema_node_at<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    if path.is_empty() {
        let mut visited = BTreeSet::new();
        return resolve_schema_node(root, current, &mut visited);
    }
    for segment in path.split('.') {
        let mut visited = BTreeSet::new();
        current = resolve_schema_node(root, current, &mut visited)?;
        if let Some(def_name) = segment.strip_prefix("$defs/") {
            current = root.get("$defs")?.get(def_name)?;
            continue;
        }
        if segment == "*" {
            current = current.get("additionalProperties")?;
            continue;
        }
        if let Some(array_key) = segment.strip_suffix("[]") {
            let prop = current.get("properties")?.get(array_key)?;
            let mut v2 = BTreeSet::new();
            let resolved_prop = resolve_schema_node(root, prop, &mut v2)?;
            current = resolved_prop.get("items")?;
            continue;
        }
        current = current.get("properties")?.get(segment)?;
    }
    let mut visited = BTreeSet::new();
    resolve_schema_node(root, current, &mut visited)
}

fn check_object_contract(root: &Value, contract: &SchemaObjectContract) -> bool {
    let Some(node) = schema_node_at(root, contract.path) else {
        return false;
    };
    if node.get("additionalProperties").and_then(Value::as_bool) != Some(false) {
        return false;
    }
    let actual_props: BTreeSet<&str> = match node.get("properties").and_then(Value::as_object) {
        Some(map) => map.keys().map(String::as_str).collect(),
        None => return false,
    };
    let expected_props: BTreeSet<&str> = contract.properties.iter().copied().collect();
    if actual_props != expected_props {
        return false;
    }
    let actual_req: BTreeSet<&str> = match node.get("required") {
        Some(Value::Array(arr)) => {
            let mut set = BTreeSet::new();
            for item in arr {
                let Some(s) = item.as_str() else {
                    return false;
                };
                set.insert(s);
            }
            set
        }
        Some(_) => return false,
        None => BTreeSet::new(),
    };
    let expected_req: BTreeSet<&str> = contract.required.iter().copied().collect();
    actual_req == expected_req
}

fn check_enum_contract(root: &Value, contract: &SchemaEnumContract) -> bool {
    let node = if let Some(def_name) = contract.name.strip_prefix("$defs/") {
        root.get("$defs").and_then(|d| d.get(def_name))
    } else {
        schema_node_at(root, contract.name)
    };
    let Some(arr) = node.and_then(|n| n.get("enum")).and_then(Value::as_array) else {
        return false;
    };
    let mut actual = BTreeSet::new();
    for item in arr {
        let Some(s) = item.as_str() else {
            return false;
        };
        actual.insert(s);
    }
    let expected: BTreeSet<&str> = contract.values.iter().copied().collect();
    actual == expected
}

fn check_type_contract(root: &Value, contract: &SchemaTypeContract) -> bool {
    let Some(node) = schema_node_at(root, contract.path) else {
        return false;
    };
    if node.get("type").and_then(Value::as_str) != Some(contract.json_type) {
        return false;
    }
    for (key, expected) in [
        ("minimum", contract.minimum),
        ("maximum", contract.maximum),
        ("exclusiveMinimum", contract.exclusive_minimum),
        ("exclusiveMaximum", contract.exclusive_maximum),
    ] {
        let actual = node.get(key).and_then(Value::as_f64);
        let exp_f64 = expected.map(|v| v as f64);
        if actual != exp_f64 {
            return false;
        }
    }
    true
}

fn check_central_schema_parity(central_json: &Value) -> bool {
    CENTRAL_CONFIG_OBJECTS
        .iter()
        .all(|c| check_object_contract(central_json, c))
        && CENTRAL_CONFIG_ENUMS
            .iter()
            .all(|e| check_enum_contract(central_json, e))
        && CENTRAL_CONFIG_CONSTS.iter().all(|c| {
            schema_node_at(central_json, c.path)
                .and_then(|n| n.get("const"))
                .and_then(Value::as_u64)
                == Some(c.value)
        })
        && CENTRAL_CONFIG_TYPES
            .iter()
            .all(|t| check_type_contract(central_json, t))
}

fn check_plugin_schema_parity(plugin_json: &Value, manifest_section_prefixes: &[String]) -> bool {
    let actual_roots: BTreeSet<&str> = manifest_section_prefixes
        .iter()
        .map(String::as_str)
        .collect();
    let expected_roots: BTreeSet<&str> = VALID_CONFIG_ROOTS.iter().copied().collect();
    actual_roots == expected_roots
        && PLUGIN_MANIFEST_OBJECTS
            .iter()
            .all(|c| check_object_contract(plugin_json, c))
        && PLUGIN_MANIFEST_ENUMS
            .iter()
            .all(|e| check_enum_contract(plugin_json, e))
        && PLUGIN_MANIFEST_CONSTS.iter().all(|c| {
            schema_node_at(plugin_json, c.path)
                .and_then(|n| n.get("const"))
                .and_then(Value::as_u64)
                == Some(c.value)
        })
        && PLUGIN_MANIFEST_TYPES
            .iter()
            .all(|t| check_type_contract(plugin_json, t))
}

fn json_matches_schema_type(value: &Value, expected: &str) -> bool {
    match expected {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        "number" => value.is_number(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn validate_value_against_json_schema(
    root_schema: &Value,
    schema: &Value,
    value: &Value,
    path: &str,
    enforce_required: bool,
    errors: &mut Vec<String>,
) {
    let mut visited = BTreeSet::new();
    let Some(node) = resolve_schema_node(root_schema, schema, &mut visited) else {
        errors.push(format!("{path}: unresolvable schema reference"));
        return;
    };
    if let Some(const_val) = node.get("const")
        && value != const_val
    {
        errors.push(format!("{path}: value does not match const {const_val}"));
    }
    if let Some(enum_vals) = node.get("enum").and_then(Value::as_array)
        && !enum_vals.contains(value)
    {
        errors.push(format!("{path}: value is not in schema enum"));
    }
    if let Some(expected_type) = node.get("type").and_then(Value::as_str)
        && !json_matches_schema_type(value, expected_type)
    {
        errors.push(format!("{path}: expected JSON type '{expected_type}'"));
        return;
    }
    match value {
        Value::Object(map) => {
            let props = node.get("properties").and_then(Value::as_object);
            if enforce_required
                && let Some(req_arr) = node.get("required").and_then(Value::as_array)
            {
                for req in req_arr.iter().filter_map(Value::as_str) {
                    if !map.contains_key(req) {
                        errors.push(format!("{path}: missing required key '{req}'"));
                    }
                }
            }
            let add_props = node.get("additionalProperties");
            for (k, v) in map {
                let child_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                    validate_value_against_json_schema(
                        root_schema,
                        prop_schema,
                        v,
                        &child_path,
                        enforce_required,
                        errors,
                    );
                } else {
                    match add_props {
                        Some(Value::Bool(false)) => {
                            errors.push(format!("{child_path}: unknown key rejected by schema"));
                        }
                        Some(Value::Object(_)) => {
                            if let Some(ap_schema) = add_props {
                                validate_value_against_json_schema(
                                    root_schema,
                                    ap_schema,
                                    v,
                                    &child_path,
                                    enforce_required,
                                    errors,
                                );
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        Value::Array(items) => {
            if let Some(min_items) = node.get("minItems").and_then(Value::as_u64)
                && (items.len() as u64) < min_items
            {
                errors.push(format!("{path}: fewer than {min_items} items"));
            }
            if node.get("uniqueItems").and_then(Value::as_bool) == Some(true) {
                let mut seen = Vec::new();
                for item in items {
                    if seen.contains(&item) {
                        errors.push(format!("{path}: duplicate array item"));
                        break;
                    }
                    seen.push(item);
                }
            }
            if let Some(item_schema) = node.get("items") {
                for (idx, item) in items.iter().enumerate() {
                    validate_value_against_json_schema(
                        root_schema,
                        item_schema,
                        item,
                        &format!("{path}[{idx}]"),
                        enforce_required,
                        errors,
                    );
                }
            }
        }
        Value::String(s) => {
            let len = s.chars().count() as u64;
            if let Some(min_len) = node.get("minLength").and_then(Value::as_u64)
                && len < min_len
            {
                errors.push(format!("{path}: string shorter than {min_len}"));
            }
            if let Some(max_len) = node.get("maxLength").and_then(Value::as_u64)
                && len > max_len
            {
                errors.push(format!("{path}: string longer than {max_len}"));
            }
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if let Some(min) = node.get("minimum").and_then(Value::as_f64)
                    && f < min
                {
                    errors.push(format!("{path}: number below minimum {min}"));
                }
                if let Some(ex_min) = node.get("exclusiveMinimum").and_then(Value::as_f64)
                    && f <= ex_min
                {
                    errors.push(format!("{path}: number must be greater than {ex_min}"));
                }
                if let Some(max) = node.get("maximum").and_then(Value::as_f64)
                    && f > max
                {
                    errors.push(format!("{path}: number exceeds maximum {max}"));
                }
            }
        }
        _ => {}
    }
}

fn load_schema_registry(
    root: &Path,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<(SchemaRegistry, Vec<String>, Vec<String>)> {
    let mut warnings = Vec::new();
    let central_rel = "schemas/central-config/v1/schema.json";
    let plugin_rel = "schemas/plugin-manifest/v1/schema.json";
    let central_raw = read_bounded_config_text(root, central_rel, input_hashes)?;
    let plugin_raw = read_bounded_config_text(root, plugin_rel, input_hashes)?;

    let central_json: Value = serde_json::from_str(&central_raw).map_err(io::Error::other)?;
    let plugin_json: Value = serde_json::from_str(&plugin_raw).map_err(io::Error::other)?;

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

    let central_schema_matches_rust = check_central_schema_parity(&central_json);
    let plugin_schema_matches_rust =
        check_plugin_schema_parity(&plugin_json, &manifest_section_prefixes);

    let config_rel = ".tixology/config.toml";
    let mut enabled_plugins = Vec::new();
    let central_config_valid = match read_bounded_config_text(root, config_rel, input_hashes) {
        Ok(raw) => {
            let mut ok = true;
            // Validate raw TOML keys/types directly against the checked-in JSON schema.
            match parse_toml_to_value(&raw) {
                Ok(raw_val) => {
                    let mut raw_schema_errs = Vec::new();
                    validate_value_against_json_schema(
                        &central_json,
                        &central_json,
                        &raw_val,
                        "",
                        false,
                        &mut raw_schema_errs,
                    );
                    if !raw_schema_errs.is_empty() {
                        warnings.push(format!(
                            "central config JSON schema mismatch: {}",
                            raw_schema_errs[0]
                        ));
                        ok = false;
                    }
                }
                Err(err) => {
                    warnings.push(format!("central config TOML parse failure: {}", err.code));
                    ok = false;
                }
            }
            match resolve_central_config(Some(&raw), None, &CliOverrides::default()) {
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
                    if tixology_config_core::has_errors(&validate_central_config(&resolved.config))
                    {
                        ok = false;
                    }
                    // Validate the effective merged config strictly (including required keys).
                    match serde_json::to_value(&resolved.config) {
                        Ok(effective_val) => {
                            let mut eff_schema_errs = Vec::new();
                            validate_value_against_json_schema(
                                &central_json,
                                &central_json,
                                &effective_val,
                                "",
                                true,
                                &mut eff_schema_errs,
                            );
                            if !eff_schema_errs.is_empty() {
                                warnings.push(format!(
                                    "effective central config JSON schema mismatch: {}",
                                    eff_schema_errs[0]
                                ));
                                ok = false;
                            }
                        }
                        Err(_) => ok = false,
                    }
                    let profiles_rel = "schemas/profiles/v1/runtime-profiles.json";
                    match read_bounded_config_text(root, profiles_rel, input_hashes) {
                        Ok(profiles_raw) => match validate_runtime_profiles_json(&profiles_raw) {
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
                            Err(err) => {
                                warnings.push(format!(
                                    "invalid runtime profiles ({profiles_rel}): {}",
                                    err.code
                                ));
                                ok = false;
                            }
                        },
                        Err(err) => {
                            warnings.push(format!(
                                "missing or unreadable runtime profiles ({profiles_rel}): {err}"
                            ));
                            ok = false;
                        }
                    }
                    ok
                }
                Err(err) => {
                    warnings.push(format!("central config parse failure: {}", err.code));
                    false
                }
            }
        }
        Err(err) => {
            warnings.push(format!("missing or unreadable central config: {err}"));
            false
        }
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

fn read_ontology_family(
    root: &Path,
    family: &str,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<Vec<Triple>> {
    let prefix = format!("docs/ontology/{family}");
    let mut pending = vec![format!("{prefix}.ttl")];
    let mut seen = BTreeSet::new();
    let mut all_triples = Vec::new();
    let mut module_index = 0usize;

    while let Some(rel) = pending.pop() {
        if !seen.insert(rel.clone()) {
            continue;
        }
        let raw = read_source_text_hashed(root, &rel, input_hashes)?;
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
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<(OntologySummary, Vec<CapabilityEntry>)> {
    let vocab_triples = read_ontology_family(root, "vocabulary", input_hashes)?;
    let spec_triples = read_ontology_family(root, "specification", input_hashes)?;
    let hist_triples = read_ontology_family(root, "history", input_hashes)?;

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
    let mut cap_has_any_impl: BTreeMap<String, bool> = BTreeMap::new();
    let mut cap_all_impl_valid: BTreeMap<String, bool> = BTreeMap::new();
    let mut cap_has_any_ver: BTreeMap<String, bool> = BTreeMap::new();
    let mut cap_all_ver_valid: BTreeMap<String, bool> = BTreeMap::new();
    let mut cap_impls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut cap_vers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();

    for (subject, classes) in &types_by_subject {
        if let Some(local) = subject.strip_prefix(NS)
            && classes.contains("Capability")
        {
            capability_count += 1;
            let tx_id = format!("tx:{local}");
            cap_parents.entry(tx_id.clone()).or_insert(false);
            cap_has_any_impl.entry(tx_id.clone()).or_insert(false);
            cap_all_impl_valid.entry(tx_id.clone()).or_insert(true);
            cap_has_any_ver.entry(tx_id.clone()).or_insert(false);
            cap_all_ver_valid.entry(tx_id.clone()).or_insert(true);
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
                if let Term::NamedNode(obj) = &t.object {
                    let iri = obj.as_str();
                    if is_valid_evidence_url(root, iri, false) {
                        cap_has_any_impl.insert(tx_id.clone(), true);
                    } else {
                        cap_all_impl_valid.insert(tx_id.clone(), false);
                    }
                    if let Some(rest) = iri.strip_prefix(BLOB) {
                        let rel = rest.split('#').next().unwrap_or(rest).to_owned();
                        cap_impls.entry(tx_id).or_default().insert(rel);
                    }
                } else {
                    cap_all_impl_valid.insert(tx_id, false);
                }
            }
            Some("verifiedBy") => {
                if let Term::NamedNode(obj) = &t.object {
                    let iri = obj.as_str();
                    if is_valid_evidence_url(root, iri, true) {
                        cap_has_any_ver.insert(tx_id.clone(), true);
                    } else {
                        cap_all_ver_valid.insert(tx_id.clone(), false);
                    }
                    if let Some(rest) = iri.strip_prefix(BLOB) {
                        let rel = rest.split('#').next().unwrap_or(rest).to_owned();
                        cap_vers.entry(tx_id).or_default().insert(rel);
                    }
                } else {
                    cap_all_ver_valid.insert(tx_id, false);
                }
            }
            _ => {}
        }
    }

    let mut capabilities = Vec::new();
    for (tx_id, has_parent) in cap_parents {
        let has_any_impl = cap_has_any_impl.remove(&tx_id).unwrap_or(false);
        let all_impl_valid = cap_all_impl_valid.remove(&tx_id).unwrap_or(true);
        let has_any_ver = cap_has_any_ver.remove(&tx_id).unwrap_or(false);
        let all_ver_valid = cap_all_ver_valid.remove(&tx_id).unwrap_or(true);
        let impl_set = cap_impls.remove(&tx_id).unwrap_or_default();
        let ver_set = cap_vers.remove(&tx_id).unwrap_or_default();

        let all_implemented_exist = all_impl_valid
            && impl_set
                .iter()
                .all(|p| is_non_symlink_regular_file(root, p));
        let all_verified_exist =
            all_ver_valid && ver_set.iter().all(|p| is_non_symlink_regular_file(root, p));
        let structurally_complete = has_parent
            && has_any_impl
            && has_any_ver
            && all_implemented_exist
            && all_verified_exist;

        // Every incomplete capability stays in scope so stripping links can never hide it.
        let touches_scope = !structurally_complete
            || impl_set.iter().any(|p| is_tracked_capability_path(p))
            || plugin_ontology_caps.contains(&tx_id)
            || code_link_caps.contains(&tx_id);
        if !touches_scope {
            continue;
        }

        let linked_to_plugin_or_hook = impl_set.iter().any(|p| is_plugin_or_hook_path(p))
            || plugin_ontology_caps.contains(&tx_id);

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

fn is_valid_evidence_url(root: &Path, iri: &str, is_verified_by: bool) -> bool {
    if let Some(rest) = iri.strip_prefix(BLOB) {
        let rel = rest.split('#').next().unwrap_or(rest);
        return is_non_symlink_regular_file(root, rel);
    }
    if let Some(rest) = iri.strip_prefix("https://github.com/Epiphytic/tixology/blob/") {
        if let Some(tail) = rest.strip_prefix("feat/cli-error-recovery/") {
            // Grandfathered legacy branch URLs present in historical specification modules.
            let rel = tail.split('#').next().unwrap_or(tail);
            return is_non_symlink_regular_file(root, rel);
        }
        if let Some((rev, tail)) = rest.split_once('/') {
            let rel = tail.split('#').next().unwrap_or(tail);
            // Accept immutable 40-hex commit pins whose local target file exists on disk.
            // Push quality CI uses shallow checkouts (`fetch-depth: 1`), so historical SHAs
            // cannot always be verified with `git cat-file -e` offline.
            if rev.len() == 40
                && rev
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                && is_non_symlink_regular_file(root, rel)
            {
                return true;
            }
        }
        return false;
    }
    if let Some(digits) = iri.strip_prefix("https://github.com/Epiphytic/tixology/rules/")
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if is_verified_by {
        if let Some(digits) =
            iri.strip_prefix("https://github.com/Epiphytic/tixology/actions/runs/")
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
        {
            return true;
        }
        if let Some(rest) = iri.strip_prefix("https://github.com/Epiphytic/tixology/pull/")
            && let Some((digits, tail)) = rest.split_once('/')
            && !digits.is_empty()
            && digits.bytes().all(|b| b.is_ascii_digit())
            && !tail.is_empty()
        {
            return true;
        }
        if iri.starts_with("https://github.com/Epiphytic/.github/blob/main/")
            || iri.starts_with("https://tix.dev.epiphytic.org/projects/tixology/")
            || matches!(
                iri,
                "urn:tixology:repo:migrateReviewedWorkflowPinsUnderFrozenContracts"
                    | "urn:tixology:repo:profileBuilderRoleLeasePreview"
            )
        {
            return true;
        }
    }
    false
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

fn scan_crate_names(root: &Path) -> io::Result<BTreeMap<String, String>> {
    let mut names = BTreeMap::new();
    let crates_dir = root.join("crates");
    if !is_non_symlink_dir(root, "crates") {
        return Ok(names);
    }
    let entries = fs::read_dir(&crates_dir)?;
    for entry in entries.flatten() {
        let Ok(meta) = fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let Some(dir_name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let rel = format!("crates/{dir_name}/Cargo.toml");
        if let Ok(raw) = read_bounded_relative_file(root, &rel, false)
            && let Some(pkg_name) = parse_cargo_package_name(&raw)
        {
            names.insert(dir_name, pkg_name);
        }
    }
    Ok(names)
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
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<BTreeSet<String>> {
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
            0,
            &mut files,
        )?;
        for rel_file in files {
            let repo_rel = format!("crates/{crate_dir}/{rel_file}");
            let source = read_source_text_hashed(root, &repo_rel, input_hashes)?;
            if rel_file == "src/main.rs" {
                // Binary crate roots are executable entrypoints and need not export pub items.
                symbols.insert(format!("rust_module:{pkg}::{rel_file}"));
                continue;
            }
            let is_lib_root = rel_file == "src/lib.rs";
            let (items, has_glob) = extract_items(&source, !is_lib_root);
            if !items.is_empty() || has_glob {
                symbols.insert(format!("rust_module:{pkg}::{rel_file}"));
            }
        }
    }
    Ok(symbols)
}

fn walk_rs_files(
    dir: &Path,
    base_root: &Path,
    depth: usize,
    out: &mut Vec<String>,
) -> io::Result<()> {
    if depth > MAX_WALK_DEPTH {
        return Err(io::Error::other(format!(
            "Rust source walk exceeded maximum depth {MAX_WALK_DEPTH} at '{}'",
            dir.display()
        )));
    }
    let entries = fs::read_dir(dir)?;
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
            walk_rs_files(&path, base_root, depth + 1, out)?;
        } else if meta.file_type().is_file()
            && path.extension().and_then(|e| e.to_str()) == Some("rs")
            && let Ok(rel) = path.strip_prefix(base_root)
            && let Some(rel_str) = rel.to_str()
        {
            if out.len() >= MAX_WALK_FILES {
                return Err(io::Error::other(format!(
                    "Rust source walk exceeded maximum file count {MAX_WALK_FILES} at '{}'",
                    base_root.display()
                )));
            }
            out.push(rel_str.replace('\\', "/"));
        }
    }
    Ok(())
}

fn resolve_child_mod_path(root: &Path, child: &ChildMod) -> Option<String> {
    let base = Path::new(&child.base_dir);
    if let Some(explicit) = &child.explicit_path {
        if !is_safe_relative_path(explicit) {
            return None;
        }
        // When `#[path = "..."]` is specified, never fall back to `<name>.rs`.
        let candidate = base.join(explicit).to_string_lossy().replace('\\', "/");
        return is_non_symlink_regular_file(root, &candidate).then_some(candidate);
    }
    for candidate in [
        base.join(format!("{}.rs", child.name)),
        base.join(&child.name).join("mod.rs"),
    ] {
        let candidate_str = candidate.to_string_lossy().replace('\\', "/");
        if is_non_symlink_regular_file(root, &candidate_str) {
            return Some(candidate_str);
        }
    }
    None
}

fn crate_has_pub_symbol(
    root: &Path,
    crate_names: &BTreeMap<String, String>,
    target_crate: &str,
    target_symbol: &str,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<bool> {
    let Some((dir_name, _)) = crate_names
        .iter()
        .find(|(_, name)| name.as_str() == target_crate)
    else {
        return Ok(false);
    };
    let lib_rel = format!("crates/{dir_name}/src/lib.rs");
    let main_rel = format!("crates/{dir_name}/src/main.rs");
    let root_rel = if is_non_symlink_regular_file(root, &lib_rel) {
        lib_rel
    } else if is_non_symlink_regular_file(root, &main_rel) {
        main_rel
    } else {
        return Ok(false);
    };

    let mut visited = BTreeSet::new();
    let mut queue = vec![(root_rel, false)];
    while let Some((rel_file, from_path_attr)) = queue.pop() {
        if visited.len() >= MAX_WALK_FILES {
            return Err(io::Error::other(format!(
                "Rust module traversal exceeded maximum file count {MAX_WALK_FILES}"
            )));
        }
        if !visited.insert(rel_file.clone()) {
            continue;
        }
        let source = read_source_text_hashed(root, &rel_file, input_hashes)?;
        let rel_path = Path::new(&rel_file);
        let parent_dir = rel_path.parent().unwrap_or_else(|| Path::new(""));
        let parent_dir_str = parent_dir.to_string_lossy().replace('\\', "/");
        let stem = rel_path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let base_dir = if from_path_attr || matches!(stem, "lib" | "main" | "mod") {
            parent_dir_str.clone()
        } else {
            parent_dir.join(stem).to_string_lossy().replace('\\', "/")
        };
        let parsed = parse_module_surface(&source, false, true, &base_dir, &parent_dir_str);
        if parsed.is_cfg_test {
            continue;
        }
        if parsed.entrypoint_symbols.contains(target_symbol) {
            return Ok(true);
        }
        let glob_mods: BTreeSet<&str> = parsed.glob_reexports.iter().map(String::as_str).collect();
        // Resolve `pub use inline_mod::*;` for inline (including private) modules.
        let mut pending_globs: Vec<String> = parsed.glob_reexports.clone();
        let mut seen_inline = BTreeSet::new();
        while let Some(mod_name) = pending_globs.pop() {
            if !seen_inline.insert(mod_name.clone()) {
                continue;
            }
            if let Some(inline_surface) = parsed.inline_sub_mods.get(&mod_name) {
                if inline_surface.entrypoint_symbols.contains(target_symbol) {
                    return Ok(true);
                }
                for child in &inline_surface.child_mods {
                    if let Some(path) = resolve_child_mod_path(root, child) {
                        queue.push((path, child.explicit_path.is_some()));
                    }
                }
                pending_globs.extend(inline_surface.glob_reexports.iter().cloned());
            }
        }
        for child in &parsed.child_mods {
            if !child.is_pub && !glob_mods.contains(child.name.as_str()) {
                // Only publicly reachable or `pub use <mod>::*` re-exported modules expose entrypoints.
                continue;
            }
            if let Some(candidate_str) = resolve_child_mod_path(root, child) {
                queue.push((candidate_str, child.explicit_path.is_some()));
            }
        }
    }
    Ok(false)
}

#[cfg(test)]
fn source_defines_pub_symbol(source: &str, target: &str) -> bool {
    let parsed = parse_module_surface(source, false, true, "", "");
    if parsed.is_cfg_test {
        return false;
    }
    if parsed.entrypoint_symbols.contains(target) {
        return true;
    }
    let mut pending: Vec<String> = parsed.glob_reexports.clone();
    let mut seen = BTreeSet::new();
    while let Some(name) = pending.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(inner) = parsed.inline_sub_mods.get(&name) {
            if inner.entrypoint_symbols.contains(target) {
                return true;
            }
            pending.extend(inner.glob_reexports.iter().cloned());
        }
    }
    false
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Ident(String),
    Str(String),
    Punct(char),
}

/// Tokenizes Rust source directly, skipping comments (nested block comments),
/// raw strings, byte strings, and char literals (including `'\''`), while
/// preserving plain string literals as `Tok::Str` so `#[path = "..."]` is
/// captured accurately without ever exposing string bodies as code tokens.
fn tokenize_rust_source(source: &str) -> Vec<Tok> {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut toks = Vec::new();
    let mut i = 0;

    while i < len {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Nested block comment
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && i + 1 < len && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        // Raw string literal: r"...", r#"..."#, br"...", br#"..."#, cr"..."
        let is_raw_start =
            (b == b'r' && i + 1 < len && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#'))
                || ((b == b'b' || b == b'c')
                    && i + 2 < len
                    && bytes[i + 1] == b'r'
                    && (bytes[i + 2] == b'"' || bytes[i + 2] == b'#'));
        if is_raw_start {
            let mut j = if b == b'r' { i + 1 } else { i + 2 };
            let mut hashes = 0usize;
            while j < len && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < len && bytes[j] == b'"' {
                j += 1;
                let content_start = j;
                let mut content_end = j;
                while j < len {
                    if bytes[j] == b'"' {
                        let mut matched = 0usize;
                        while matched < hashes
                            && j + 1 + matched < len
                            && bytes[j + 1 + matched] == b'#'
                        {
                            matched += 1;
                        }
                        if matched == hashes {
                            content_end = j;
                            j += 1 + hashes;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                if let Ok(s) = std::str::from_utf8(&bytes[content_start..content_end]) {
                    toks.push(Tok::Str(s.to_owned()));
                }
                continue;
            }
        }
        // Byte/normal string literal
        let is_str_start =
            b == b'"' || ((b == b'b' || b == b'c') && i + 1 < len && bytes[i + 1] == b'"');
        if is_str_start {
            let mut s = String::new();
            i = if b == b'"' { i + 1 } else { i + 2 };
            while i < len {
                if bytes[i] == b'\\' && i + 1 < len {
                    let esc = bytes[i + 1];
                    match esc {
                        b'"' => s.push('"'),
                        b'\\' => s.push('\\'),
                        b'n' => s.push('\n'),
                        b'r' => s.push('\r'),
                        b't' => s.push('\t'),
                        other => s.push(other as char),
                    }
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    i += 1;
                    break;
                }
                let ch = source[i..].chars().next().unwrap();
                s.push(ch);
                i += ch.len_utf8();
            }
            toks.push(Tok::Str(s));
            continue;
        }
        // Character literal (distinguish from lifetime 'a; start escaped scan at i + 3 so '\'' works).
        if b == b'\'' {
            if i + 2 < len && bytes[i + 1] == b'\\' {
                let mut j = i + 3;
                while j < len && j <= i + 10 && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < len && bytes[j] == b'\'' {
                    i = j + 1;
                    continue;
                }
            } else if i + 2 < len && bytes[i + 2] == b'\'' && bytes[i + 1] != b'\n' {
                i += 3;
                continue;
            }
        }
        if is_ident_start(b) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(bytes[i]) {
                i += 1;
            }
            toks.push(Tok::Ident(source[start..i].to_owned()));
            continue;
        }
        let ch = source[i..].chars().next().unwrap();
        toks.push(Tok::Punct(ch));
        i += ch.len_utf8();
    }
    toks
}

fn attr_path_value(attr_toks: &[Tok]) -> Option<String> {
    match attr_toks {
        [Tok::Ident(k), Tok::Punct('='), Tok::Str(val)] if k == "path" => Some(val.clone()),
        _ => None,
    }
}

fn attr_is_cfg_test(attr_toks: &[Tok]) -> bool {
    // Expect `[cfg(...)]`
    if attr_toks.len() < 4 {
        return false;
    }
    let Some(Tok::Ident(head)) = attr_toks.first() else {
        return false;
    };
    if head != "cfg" || attr_toks.get(1) != Some(&Tok::Punct('(')) {
        return false;
    }
    cfg_expr_requires_test(&attr_toks[2..attr_toks.len().saturating_sub(1)])
}

fn cfg_expr_requires_test(toks: &[Tok]) -> bool {
    match toks {
        [Tok::Ident(id)] => id == "test",
        [Tok::Ident(op), Tok::Punct('('), Tok::Punct(')')] if op == "any" => true,
        [Tok::Ident(op), Tok::Punct('('), rest @ .., Tok::Punct(')')] if op == "all" => {
            split_top_level_commas(rest)
                .into_iter()
                .any(cfg_expr_requires_test)
        }
        [Tok::Ident(op), Tok::Punct('('), rest @ .., Tok::Punct(')')] if op == "any" => {
            let parts = split_top_level_commas(rest);
            parts.is_empty() || parts.into_iter().all(cfg_expr_requires_test)
        }
        _ => false,
    }
}

fn split_top_level_commas(toks: &[Tok]) -> Vec<&[Tok]> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, tok) in toks.iter().enumerate() {
        match tok {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => depth = depth.saturating_sub(1),
            Tok::Punct(',') if depth == 0 => {
                parts.push(&toks[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < toks.len() {
        parts.push(&toks[start..]);
    }
    parts
}

fn find_matching_delim(toks: &[Tok], open_idx: usize, open: char, close: char) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, tok) in toks.iter().enumerate().skip(open_idx) {
        if *tok == Tok::Punct(open) {
            depth += 1;
        } else if *tok == Tok::Punct(close) {
            depth -= 1;
            if depth == 0 {
                return Some(idx);
            }
        }
    }
    None
}

fn skip_item(toks: &[Tok], mut idx: usize) -> usize {
    while idx < toks.len() {
        match toks[idx] {
            Tok::Punct(';') => return idx + 1,
            Tok::Punct('{') => {
                return find_matching_delim(toks, idx, '{', '}').map_or(toks.len(), |end| end + 1);
            }
            Tok::Punct('(') => {
                idx = find_matching_delim(toks, idx, '(', ')').map_or(toks.len(), |end| end + 1);
            }
            Tok::Punct('[') => {
                idx = find_matching_delim(toks, idx, '[', ']').map_or(toks.len(), |end| end + 1);
            }
            _ => idx += 1,
        }
    }
    toks.len()
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn parse_use_tree(
    toks: &[Tok],
    items: &mut BTreeSet<String>,
    has_glob: &mut bool,
    glob_mods: &mut Vec<String>,
) {
    for part in split_top_level_commas(toks) {
        if part.is_empty() {
            continue;
        }
        // Strip leading `::`
        let part =
            if part.first() == Some(&Tok::Punct(':')) && part.get(1) == Some(&Tok::Punct(':')) {
                &part[2..]
            } else {
                part
            };
        if let Some(brace_idx) = part.iter().position(|t| *t == Tok::Punct('{')) {
            if let Some(close_idx) = find_matching_delim(part, brace_idx, '{', '}') {
                parse_use_tree(&part[brace_idx + 1..close_idx], items, has_glob, glob_mods);
            }
            continue;
        }
        if part.last() == Some(&Tok::Punct('*')) {
            *has_glob = true;
            // Capture `<mod>::*` or `self::<mod>::*` for local glob re-export traversal.
            let idents: Vec<&str> = part
                .iter()
                .filter_map(|t| match t {
                    Tok::Ident(id) => Some(id.as_str()),
                    _ => None,
                })
                .collect();
            match idents.as_slice() {
                [name] => glob_mods.push((*name).to_owned()),
                ["self", name] => glob_mods.push((*name).to_owned()),
                _ => {}
            }
            continue;
        }
        if part.len() >= 2
            && let Some(Tok::Ident(kw)) = part.get(part.len() - 2)
            && kw == "as"
            && let Some(Tok::Ident(alias)) = part.last()
        {
            if alias != "_" {
                items.insert(alias.clone());
            }
            continue;
        }
        if let Some(Tok::Ident(name)) = part.last()
            && !matches!(name.as_str(), "self" | "super" | "crate")
        {
            items.insert(name.clone());
        }
    }
}

#[derive(Debug, Clone)]
struct ChildMod {
    name: String,
    is_pub: bool,
    base_dir: String,
    explicit_path: Option<String>,
}

struct ModuleSurface {
    is_cfg_test: bool,
    items: BTreeSet<String>,
    entrypoint_symbols: BTreeSet<String>,
    has_glob: bool,
    glob_reexports: Vec<String>,
    child_mods: Vec<ChildMod>,
    inline_sub_mods: BTreeMap<String, ModuleSurface>,
}

impl ModuleSurface {
    fn empty() -> Self {
        Self {
            is_cfg_test: false,
            items: BTreeSet::new(),
            entrypoint_symbols: BTreeSet::new(),
            has_glob: false,
            glob_reexports: Vec::new(),
            child_mods: Vec::new(),
            inline_sub_mods: BTreeMap::new(),
        }
    }

    fn merge(&mut self, other: ModuleSurface) {
        self.items.extend(other.items);
        self.entrypoint_symbols.extend(other.entrypoint_symbols);
        self.has_glob |= other.has_glob;
        self.glob_reexports.extend(other.glob_reexports);
        self.child_mods.extend(other.child_mods);
        self.inline_sub_mods.extend(other.inline_sub_mods);
    }
}

fn extract_items(source: &str, include_restricted_pub: bool) -> (BTreeSet<String>, bool) {
    let surface = parse_module_surface(source, include_restricted_pub, true, "", "");
    (surface.items, surface.has_glob)
}

fn parse_module_surface(
    source: &str,
    include_restricted_pub: bool,
    is_public_module: bool,
    base_dir: &str,
    path_attr_base_dir: &str,
) -> ModuleSurface {
    let toks = tokenize_rust_source(source);
    let mut surface = ModuleSurface::empty();
    extract_module_surface(
        &toks,
        include_restricted_pub,
        is_public_module,
        base_dir,
        path_attr_base_dir,
        &mut surface,
    );
    surface
}

fn join_rel_dir(base_dir: &str, child: &str) -> String {
    if base_dir.is_empty() {
        child.to_owned()
    } else {
        format!("{base_dir}/{child}")
    }
}

fn extract_module_surface(
    toks: &[Tok],
    include_restricted_pub: bool,
    is_public_module: bool,
    base_dir: &str,
    path_attr_base_dir: &str,
    surface: &mut ModuleSurface,
) {
    let mut i = 0usize;
    let mut pending_cfg_skip = false;
    let mut pending_path: Option<String> = None;

    while i < toks.len() {
        // Attributes: #[...] or #![...]
        if toks[i] == Tok::Punct('#') {
            let is_inner = toks.get(i + 1) == Some(&Tok::Punct('!'));
            let bracket_idx = if is_inner { i + 2 } else { i + 1 };
            if toks.get(bracket_idx) == Some(&Tok::Punct('['))
                && let Some(close) = find_matching_delim(toks, bracket_idx, '[', ']')
            {
                let attr_slice = &toks[bracket_idx + 1..close];
                let skipped = attr_is_cfg_test(attr_slice);
                if is_inner && skipped {
                    // File/module itself is gated under #![cfg(test)] or #![cfg(any())].
                    surface.is_cfg_test = true;
                    surface.items.clear();
                    surface.entrypoint_symbols.clear();
                    surface.has_glob = false;
                    surface.glob_reexports.clear();
                    surface.child_mods.clear();
                    surface.inline_sub_mods.clear();
                    return;
                }
                if !is_inner {
                    if skipped {
                        pending_cfg_skip = true;
                    } else if let Some(path_val) = attr_path_value(attr_slice) {
                        pending_path = Some(path_val);
                    }
                }
                i = close + 1;
                continue;
            }
            i += 1;
            continue;
        }

        if toks[i] == Tok::Punct(';') {
            pending_cfg_skip = false;
            pending_path = None;
            i += 1;
            continue;
        }

        // Skip entire item/module annotated with #[cfg(test)] or #[cfg(any())].
        if pending_cfg_skip {
            pending_cfg_skip = false;
            pending_path = None;
            i = skip_item(toks, i);
            continue;
        }

        // `pub` visibility
        if let Tok::Ident(word) = &toks[i]
            && word == "pub"
        {
            let mut j = i + 1;
            let mut is_restricted = false;
            if toks.get(j) == Some(&Tok::Punct('('))
                && let Some(close) = find_matching_delim(toks, j, '(', ')')
            {
                is_restricted = true;
                j = close + 1;
            }
            let vis_ok = !is_restricted || include_restricted_pub;
            let truly_public = !is_restricted && is_public_module;

            // Optional function modifiers before `fn`: async, const, unsafe, extern
            // (ABI string literals like "C" become `Tok::Str`).
            let mut fn_mod_idx = j;
            let mut saw_fn_mod = false;
            while let Some(tok) = toks.get(fn_mod_idx) {
                match tok {
                    Tok::Ident(mod_kw)
                        if matches!(mod_kw.as_str(), "async" | "const" | "unsafe" | "extern") =>
                    {
                        saw_fn_mod = true;
                        fn_mod_idx += 1;
                    }
                    Tok::Str(_)
                        if saw_fn_mod
                            && matches!(toks.get(fn_mod_idx.saturating_sub(1)), Some(Tok::Ident(k)) if k == "extern") =>
                    {
                        fn_mod_idx += 1;
                    }
                    _ => break,
                }
            }
            if saw_fn_mod && matches!(toks.get(fn_mod_idx), Some(Tok::Ident(next)) if next == "fn")
            {
                j = fn_mod_idx;
            }

            if let Some(Tok::Ident(kind)) = toks.get(j) {
                match kind.as_str() {
                    "use" => {
                        pending_path = None;
                        let start = j + 1;
                        let end = toks[start..]
                            .iter()
                            .position(|t| *t == Tok::Punct(';'))
                            .map_or(toks.len(), |off| start + off);
                        if vis_ok {
                            let mut reexported = BTreeSet::new();
                            let mut local_glob = false;
                            let mut local_glob_mods = Vec::new();
                            parse_use_tree(
                                &toks[start..end],
                                &mut reexported,
                                &mut local_glob,
                                &mut local_glob_mods,
                            );
                            if truly_public {
                                surface
                                    .entrypoint_symbols
                                    .extend(reexported.iter().cloned());
                                surface.glob_reexports.extend(local_glob_mods);
                            }
                            surface.items.extend(reexported);
                            surface.has_glob |= local_glob;
                        }
                        i = (end + 1).min(toks.len());
                        continue;
                    }
                    "mod" => {
                        let explicit_path = pending_path.take();
                        if let Some(Tok::Ident(name)) = toks.get(j + 1) {
                            if vis_ok {
                                surface.items.insert(name.clone());
                            }
                            if toks.get(j + 2) == Some(&Tok::Punct('{'))
                                && let Some(close) = find_matching_delim(toks, j + 2, '{', '}')
                            {
                                let child_dir = join_rel_dir(base_dir, name);
                                let mut child_surface = ModuleSurface::empty();
                                extract_module_surface(
                                    &toks[j + 3..close],
                                    include_restricted_pub,
                                    truly_public,
                                    &child_dir,
                                    &child_dir,
                                    &mut child_surface,
                                );
                                // Do not let `#![cfg(test)]` inside an inline `pub mod` wipe the parent.
                                if !child_surface.is_cfg_test {
                                    if !truly_public {
                                        surface.items.extend(child_surface.items.clone());
                                        surface.has_glob |= child_surface.has_glob;
                                        surface.inline_sub_mods.insert(name.clone(), child_surface);
                                    } else {
                                        surface.merge(child_surface);
                                    }
                                }
                                i = close + 1;
                                continue;
                            } else if toks.get(j + 2) == Some(&Tok::Punct(';')) {
                                let resolved_base = if explicit_path.is_some() {
                                    path_attr_base_dir
                                } else {
                                    base_dir
                                };
                                surface.child_mods.push(ChildMod {
                                    name: name.clone(),
                                    is_pub: truly_public,
                                    base_dir: resolved_base.to_owned(),
                                    explicit_path,
                                });
                                i = j + 3;
                                continue;
                            }
                        }
                        i = skip_item(toks, j);
                        continue;
                    }
                    "fn" => {
                        pending_path = None;
                        if let Some(Tok::Ident(name)) = toks.get(j + 1) {
                            if vis_ok {
                                surface.items.insert(name.clone());
                            }
                            if truly_public {
                                surface.entrypoint_symbols.insert(name.clone());
                            }
                        }
                        i = skip_item(toks, j);
                        continue;
                    }
                    "struct" | "enum" | "trait" | "const" | "static" | "type" => {
                        pending_path = None;
                        if let Some(Tok::Ident(name)) = toks.get(j + 1)
                            && vis_ok
                        {
                            surface.items.insert(name.clone());
                        }
                        i = skip_item(toks, j);
                        continue;
                    }
                    _ => {}
                }
            }
        }

        // Non-pub `mod foo { ... }` is private unless re-exported via `pub use foo::*;`.
        if let Tok::Ident(word) = &toks[i]
            && word == "mod"
            && let Some(Tok::Ident(name)) = toks.get(i + 1)
        {
            let explicit_path = pending_path.take();
            if toks.get(i + 2) == Some(&Tok::Punct('{'))
                && let Some(close) = find_matching_delim(toks, i + 2, '{', '}')
            {
                let child_dir = join_rel_dir(base_dir, name);
                let mut inner = ModuleSurface::empty();
                // Parse with `is_public_module = true` only inside `inline_sub_mods`
                // so `pub use foo::*;` can surface its `pub fn` items cleanly.
                extract_module_surface(
                    &toks[i + 3..close],
                    include_restricted_pub,
                    true,
                    &child_dir,
                    &child_dir,
                    &mut inner,
                );
                if !inner.is_cfg_test {
                    surface.items.extend(inner.items.clone());
                    surface.has_glob |= inner.has_glob;
                    surface.inline_sub_mods.insert(name.clone(), inner);
                }
                i = close + 1;
                continue;
            } else if toks.get(i + 2) == Some(&Tok::Punct(';')) {
                let resolved_base = if explicit_path.is_some() {
                    path_attr_base_dir
                } else {
                    base_dir
                };
                surface.child_mods.push(ChildMod {
                    name: name.clone(),
                    is_pub: false,
                    base_dir: resolved_base.to_owned(),
                    explicit_path,
                });
                i += 3;
                continue;
            }
        }

        pending_path = None;
        // Skip fn / impl / trait / struct / enum bodies so inner items are ignored.
        i = skip_item(toks, i);
    }
}

fn make_invalid_plugin_entry(
    id: String,
    kind: PluginKind,
    kind_valid: bool,
    is_template: bool,
    error: String,
    skill_file_present: bool,
    entrypoint_ref: String,
) -> PluginEntry {
    PluginEntry {
        id,
        kind,
        kind_valid,
        is_template,
        manifest_valid: false,
        manifest_error: Some(error),
        registered_in_rust: false,
        config_section: String::new(),
        config_section_segments: Vec::new(),
        referenced_keys: Vec::new(),
        plugin_schema_keys: Vec::new(),
        skill_declared: false,
        skill_file_present,
        entrypoint_ref,
        entrypoint_registered: false,
        ontology_capabilities: Vec::new(),
    }
}

fn load_plugins(
    root: &Path,
    policy: DriftPolicy,
    crate_names: &BTreeMap<String, String>,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<(Vec<PluginEntry>, BTreeSet<String>, Vec<String>)> {
    let mut entries = Vec::new();
    let mut symbols = BTreeSet::new();
    let mut warnings = Vec::new();
    let mut per_plugin_errors = false;

    let plugins_path = root.join("plugins");
    let plugins_meta = match fs::symlink_metadata(&plugins_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Ok((entries, symbols, warnings));
        }
        Err(err) => {
            return Err(io::Error::other(format!("plugins: {err}")));
        }
    };
    if plugins_meta.file_type().is_symlink() {
        entries.push(make_invalid_plugin_entry(
            "plugins".to_owned(),
            PluginKind::Harness,
            true,
            false,
            "unsafe_symlink: refusing to follow symlink 'plugins'".to_owned(),
            false,
            "rust_symbol:unknown::symlink".to_owned(),
        ));
        return Ok((entries, symbols, warnings));
    }
    if !plugins_meta.file_type().is_dir() {
        entries.push(make_invalid_plugin_entry(
            "plugins".to_owned(),
            PluginKind::Harness,
            true,
            false,
            "invalid_file_type: 'plugins' must be a directory".to_owned(),
            false,
            "rust_symbol:unknown::invalid".to_owned(),
        ));
        return Ok((entries, symbols, warnings));
    }

    let mut top_names: Vec<String> = fs::read_dir(&plugins_path)?
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_owned))
        .filter(|name| !name.starts_with('.'))
        .collect();
    top_names.sort();

    let mut sdk_registry = tixology_plugin_sdk::PluginRegistry::new();

    for top in top_names {
        let rel_top = format!("plugins/{top}");
        let top_meta = match fs::symlink_metadata(root.join(&rel_top)) {
            Ok(m) => m,
            Err(err) => {
                per_plugin_errors = true;
                entries.push(make_invalid_plugin_entry(
                    top.clone(),
                    PluginKind::Harness,
                    true,
                    top == "_template",
                    format!("io_error: {rel_top}: {err}"),
                    false,
                    "rust_symbol:unknown::io_error".to_owned(),
                ));
                continue;
            }
        };

        if top == "_template" {
            if top_meta.file_type().is_symlink() {
                per_plugin_errors = true;
                entries.push(make_invalid_plugin_entry(
                    "_template".to_owned(),
                    PluginKind::Harness,
                    true,
                    true,
                    "unsafe_symlink: refusing to follow symlink 'plugins/_template'".to_owned(),
                    false,
                    "rust_symbol:unknown::symlink".to_owned(),
                ));
            } else if top_meta.file_type().is_dir() {
                let (entry, plugin_syms, mut warns) = inspect_plugin_dir(
                    root,
                    "plugins/_template",
                    PluginKind::Harness,
                    true,
                    policy,
                    &mut sdk_registry,
                    crate_names,
                    input_hashes,
                );
                if !entry.manifest_valid || !entry.registered_in_rust {
                    per_plugin_errors = true;
                }
                symbols.extend(plugin_syms);
                warnings.append(&mut warns);
                entries.push(entry);
            } else {
                per_plugin_errors = true;
                entries.push(make_invalid_plugin_entry(
                    "_template".to_owned(),
                    PluginKind::Harness,
                    true,
                    true,
                    "invalid_file_type: 'plugins/_template' must be a directory".to_owned(),
                    false,
                    "rust_symbol:unknown::invalid".to_owned(),
                ));
            }
            continue;
        }

        let Some((_, expected_kind)) = KIND_DIRS.iter().find(|(dir, _)| *dir == top) else {
            per_plugin_errors = true;
            if top_meta.file_type().is_symlink() {
                entries.push(make_invalid_plugin_entry(
                    top.clone(),
                    PluginKind::Harness,
                    false,
                    false,
                    format!(
                        "unsafe_symlink: unknown plugin kind directory '{rel_top}' is a symlink"
                    ),
                    false,
                    "rust_symbol:unknown::symlink".to_owned(),
                ));
            } else if top_meta.file_type().is_dir() {
                let mut sub_names: Vec<String> = fs::read_dir(root.join(&rel_top))
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter_map(|e| e.file_name().to_str().map(str::to_owned))
                    .filter(|n| !n.starts_with('.'))
                    .collect();
                sub_names.sort();
                if sub_names.is_empty() {
                    entries.push(make_invalid_plugin_entry(
                        top.clone(),
                        PluginKind::Harness,
                        false,
                        false,
                        format!("unknown_plugin_kind: unsupported directory '{rel_top}'"),
                        false,
                        "rust_symbol:unknown::unsupported_kind".to_owned(),
                    ));
                } else {
                    for sub in sub_names {
                        entries.push(make_invalid_plugin_entry(
                            format!("{top}/{sub}"),
                            PluginKind::Harness,
                            false,
                            false,
                            format!("unknown_plugin_kind: unsupported plugin directory '{rel_top}/{sub}'"),
                            false,
                            "rust_symbol:unknown::unsupported_kind".to_owned(),
                        ));
                    }
                }
            } else {
                entries.push(make_invalid_plugin_entry(
                    top.clone(),
                    PluginKind::Harness,
                    false,
                    false,
                    format!("unknown_plugin_kind: unexpected entry '{rel_top}' under plugins/"),
                    false,
                    "rust_symbol:unknown::unsupported_kind".to_owned(),
                ));
            }
            continue;
        };

        if top_meta.file_type().is_symlink() {
            per_plugin_errors = true;
            entries.push(make_invalid_plugin_entry(
                top.clone(),
                *expected_kind,
                true,
                false,
                format!("unsafe_symlink: refusing to follow symlink '{rel_top}'"),
                false,
                "rust_symbol:unknown::symlink".to_owned(),
            ));
            continue;
        }
        if !top_meta.file_type().is_dir() {
            per_plugin_errors = true;
            entries.push(make_invalid_plugin_entry(
                top.clone(),
                *expected_kind,
                true,
                false,
                format!("invalid_file_type: '{rel_top}' must be a directory"),
                false,
                "rust_symbol:unknown::invalid".to_owned(),
            ));
            continue;
        }

        let mut children: Vec<String> = fs::read_dir(root.join(&rel_top))?
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_owned))
            .filter(|name| !name.starts_with('.') && name != "_template")
            .collect();
        children.sort();

        for folder in children {
            let rel_plugin = format!("{rel_top}/{folder}");
            let child_meta = match fs::symlink_metadata(root.join(&rel_plugin)) {
                Ok(m) => m,
                Err(err) => {
                    per_plugin_errors = true;
                    entries.push(make_invalid_plugin_entry(
                        folder,
                        *expected_kind,
                        true,
                        false,
                        format!("io_error: {rel_plugin}: {err}"),
                        false,
                        "rust_symbol:unknown::io_error".to_owned(),
                    ));
                    continue;
                }
            };
            if child_meta.file_type().is_symlink() {
                per_plugin_errors = true;
                entries.push(make_invalid_plugin_entry(
                    folder,
                    *expected_kind,
                    true,
                    false,
                    format!("unsafe_symlink: refusing to follow symlink '{rel_plugin}'"),
                    false,
                    "rust_symbol:unknown::symlink".to_owned(),
                ));
                continue;
            }
            if !child_meta.file_type().is_dir() {
                per_plugin_errors = true;
                entries.push(make_invalid_plugin_entry(
                    folder,
                    *expected_kind,
                    true,
                    false,
                    format!("invalid_file_type: '{rel_plugin}' must be a directory"),
                    false,
                    "rust_symbol:unknown::invalid".to_owned(),
                ));
                continue;
            }

            let (entry, plugin_syms, mut warns) = inspect_plugin_dir(
                root,
                &rel_plugin,
                *expected_kind,
                false,
                policy,
                &mut sdk_registry,
                crate_names,
                input_hashes,
            );
            if !entry.manifest_valid || !entry.registered_in_rust {
                per_plugin_errors = true;
            }
            symbols.extend(plugin_syms);
            warnings.append(&mut warns);
            entries.push(entry);
        }
    }

    // Cross-check the SDK directory loader when all individual entries loaded cleanly.
    if !per_plugin_errors && let Err(err) = load_registry_from_dir(&plugins_path) {
        warnings.push(format!(
            "SDK plugin registry loader rejected plugins/: {}: {}",
            err.code, err.message
        ));
        entries.push(make_invalid_plugin_entry(
            "plugins".to_owned(),
            PluginKind::Harness,
            true,
            false,
            format!("{}: {}", err.code, err.message),
            false,
            "rust_symbol:unknown::sdk_load_error".to_owned(),
        ));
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
    sdk_registry: &mut tixology_plugin_sdk::PluginRegistry,
    crate_names: &BTreeMap<String, String>,
    input_hashes: &mut BTreeMap<String, String>,
) -> (PluginEntry, Vec<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let folder = Path::new(rel_dir)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(rel_dir)
        .to_owned();
    let manifest_rel = format!("{rel_dir}/plugin.toml");
    let raw = match read_bounded_config_text(root, &manifest_rel, input_hashes) {
        Ok(text) => text,
        Err(err) => {
            return (
                make_invalid_plugin_entry(
                    folder,
                    expected_kind,
                    true,
                    is_template,
                    format!("{err}"),
                    is_non_symlink_regular_file(root, &format!("{rel_dir}/SKILL.md")),
                    "rust_symbol:unknown::missing".to_owned(),
                ),
                Vec::new(),
                warnings,
            );
        }
    };

    let manifest = match parse_manifest_toml(&raw) {
        Ok(m) => m,
        Err(err) => {
            return (
                make_invalid_plugin_entry(
                    folder,
                    expected_kind,
                    true,
                    is_template,
                    format!("{}: {}", err.code, err.message),
                    is_non_symlink_regular_file(root, &format!("{rel_dir}/SKILL.md")),
                    "rust_symbol:unknown::invalid".to_owned(),
                ),
                Vec::new(),
                warnings,
            );
        }
    };

    let kind = PluginKind::from_sdk(manifest.kind);
    let kind_matches_dir = is_template || kind == expected_kind;
    let id_matches_dir = is_template || manifest.id == folder;
    let mut manifest_error: Option<String> = None;
    let mut manifest_valid = kind_matches_dir && id_matches_dir;
    if !kind_matches_dir {
        manifest_error = Some(format!(
            "plugin_kind_directory_mismatch: manifest kind '{}' does not match directory",
            manifest.kind
        ));
    } else if !id_matches_dir {
        manifest_error = Some(format!(
            "plugin_id_directory_mismatch: manifest id '{}' does not match folder '{folder}'",
            manifest.id
        ));
    }

    let plugin_abs = root.join(rel_dir);
    for optional_rel in [
        &manifest.skill_path,
        &manifest.mappings_dir,
        &manifest.conformance_dir,
    ]
    .into_iter()
    .flatten()
    {
        if let Err(err) = check_optional_relative_member(&plugin_abs, optional_rel) {
            manifest_valid = false;
            manifest_error.get_or_insert_with(|| format!("{}: {}", err.code, err.message));
        }
    }

    let mut plugin_schema_keys = BTreeSet::new();
    let mut schema_val: Option<Value> = None;
    let mut schema_ok = true;
    if let Some(schema_rel) = &manifest.config.schema_path {
        if !is_safe_relative_path(schema_rel) {
            schema_ok = false;
            manifest_valid = false;
            manifest_error
                .get_or_insert_with(|| "invalid_relative_path: config.schema_path".to_owned());
        } else {
            let full_rel = format!("{rel_dir}/{schema_rel}");
            match read_bounded_config_text(root, &full_rel, input_hashes) {
                Ok(schema_raw) => match parse_json_unique(&schema_raw) {
                    Ok(val) => match validate_plugin_schema(&val) {
                        Ok(()) => {
                            collect_plugin_schema_keys(
                                &val,
                                &mut Vec::new(),
                                &mut plugin_schema_keys,
                            );
                            schema_val = Some(val);
                        }
                        Err(err) => {
                            schema_ok = false;
                            manifest_valid = false;
                            manifest_error
                                .get_or_insert_with(|| format!("{}: {}", err.code, err.message));
                        }
                    },
                    Err(err) => {
                        schema_ok = false;
                        manifest_valid = false;
                        manifest_error
                            .get_or_insert_with(|| format!("{}: {}", err.code, err.message));
                    }
                },
                Err(err) => {
                    schema_ok = false;
                    manifest_valid = false;
                    manifest_error.get_or_insert_with(|| format!("missing_plugin_schema: {err}"));
                }
            }
        }
    }

    let registered_in_rust = if !manifest_valid || !schema_ok {
        false
    } else if is_template {
        let mut temp = tixology_plugin_sdk::PluginRegistry::new();
        match temp.register(manifest.clone(), schema_val) {
            Ok(()) => true,
            Err(err) => {
                manifest_error.get_or_insert_with(|| format!("{}: {}", err.code, err.message));
                false
            }
        }
    } else {
        match sdk_registry.register(manifest.clone(), schema_val) {
            Ok(()) => true,
            Err(err) => {
                manifest_error.get_or_insert_with(|| format!("{}: {}", err.code, err.message));
                false
            }
        }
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

    let skill_declared = manifest.skill_path.is_some();
    let skill_file_present = match &manifest.skill_path {
        Some(rel) => {
            if is_safe_relative_path(rel) {
                let skill_rel = format!("{rel_dir}/{rel}");
                if let Ok(text) = read_source_text_hashed(root, &skill_rel, input_hashes) {
                    if policy.require_plugin_skills {
                        has_required_skill_markdown_structure(&text)
                    } else {
                        true
                    }
                } else {
                    false
                }
            } else {
                false
            }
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
    let is_pinned_template_placeholder = is_template
        && manifest.entrypoint.crate_name == TEMPLATE_PLACEHOLDER_CRATE
        && manifest.entrypoint.symbol == TEMPLATE_PLACEHOLDER_SYMBOL
        && !symbol_in_workspace;
    let entrypoint_registered = if is_pinned_template_placeholder {
        true
    } else {
        crate_has_pub_symbol(
            root,
            crate_names,
            &manifest.entrypoint.crate_name,
            &manifest.entrypoint.symbol,
            input_hashes,
        )
        .unwrap_or(false)
    };

    let mut plugin_symbols = Vec::new();
    if registered_in_rust {
        plugin_symbols.push(if is_template {
            format!("plugin_template:{}", manifest.id)
        } else {
            format!("plugin:{}", manifest.id)
        });
        if is_pinned_template_placeholder {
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
            kind_valid: true,
            is_template,
            manifest_valid,
            manifest_error,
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

fn has_required_skill_markdown_structure(markdown: &str) -> bool {
    let mut has_h1 = false;
    let mut has_h2 = false;
    let mut in_fence = false;
    for line in markdown.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence {
            continue;
        }
        if line.starts_with("# ") && !line[2..].trim().is_empty() {
            has_h1 = true;
        } else if line.starts_with("## ") && !line[3..].trim().is_empty() {
            has_h2 = true;
        }
    }
    !markdown.trim().is_empty() && has_h1 && has_h2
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

fn harness_hook_manifest_path(harness_id: &str) -> &'static str {
    match harness_id {
        "agy" => "integrations/agent-turn/hooks.json",
        "claude" | "codex" | "opencode" => "integrations/agent-turn/hooks/hooks.json",
        _ => "",
    }
}

fn load_hooks(
    root: &Path,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<(Vec<HookManifestEntry>, BTreeSet<String>, Vec<String>)> {
    let mut events: BTreeMap<(String, String), (bool, bool)> = BTreeMap::new();
    let mut symbols = BTreeSet::new();
    let mut warnings = Vec::new();

    for (rel, wrapper_key) in [
        ("integrations/agent-turn/hooks/hooks.json", "hooks"),
        ("integrations/agent-turn/hooks.json", "tixology-turn"),
    ] {
        let raw = match read_bounded_config_text(root, rel, input_hashes) {
            Ok(text) => text,
            Err(err) => {
                warnings.push(format!(
                    "missing or unreadable hook manifest '{rel}': {err}"
                ));
                continue;
            }
        };
        let json: Value = match serde_json::from_str(&raw) {
            Ok(v) => v,
            Err(err) => {
                warnings.push(format!("invalid JSON in hook manifest '{rel}': {err}"));
                continue;
            }
        };
        let Some(table) = json.get(wrapper_key).and_then(Value::as_object) else {
            warnings.push(format!(
                "hook manifest '{rel}' is missing wrapper object '{wrapper_key}'"
            ));
            continue;
        };
        let mut manifest_ok = !table.is_empty();
        for (event_name, handlers) in table {
            let mut scripts = Vec::new();
            collect_hook_commands(handlers, &mut scripts);
            let has_scripts = !scripts.is_empty();
            let all_exist = scripts.iter().all(|cmd| {
                extract_hook_script_path(cmd).is_some_and(|script_rel| {
                    if let Ok(text) = read_source_text_hashed(root, &script_rel, input_hashes) {
                        let _ = text;
                        true
                    } else {
                        false
                    }
                })
            });
            if !has_scripts || !all_exist {
                manifest_ok = false;
            }
            let entry = events
                .entry((rel.to_owned(), event_name.clone()))
                .or_insert((false, true));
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
            |((manifest_path, event_name), (has_scripts, all_scripts_exist))| HookManifestEntry {
                manifest_path,
                event_name,
                has_scripts,
                all_scripts_exist,
            },
        )
        .collect();
    Ok((hooks, symbols, warnings))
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

fn load_harness_mappings(
    root: &Path,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<Vec<HarnessMappingEntry>> {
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
        let Ok(raw) = read_bounded_config_text(root, &rel, input_hashes) else {
            mappings.push(HarnessMappingEntry {
                hook_manifest_path: harness_hook_manifest_path(&fallback_id).to_owned(),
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
                    hook_manifest_path: harness_hook_manifest_path(&parsed.harness_id).to_owned(),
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
                    hook_manifest_path: harness_hook_manifest_path(&fallback_id).to_owned(),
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

fn load_agent_turn_skills(
    root: &Path,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<Vec<AgentTurnSkillEntry>> {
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
        let skill_md_rel = format!("{skill_dir_rel}/SKILL.md");
        let skill_file_present = read_source_text_hashed(root, &skill_md_rel, input_hashes).is_ok();
        skills.push(AgentTurnSkillEntry {
            name,
            skill_file_present,
        });
    }
    Ok(skills)
}

fn load_code_links(
    root: &Path,
    input_hashes: &mut BTreeMap<String, String>,
) -> io::Result<Vec<CodeLinkEntry>> {
    let rel = "docs/ontology/code-links.json";
    let raw = read_bounded_config_text(root, rel, input_hashes)?;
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
                "      {{ id := {}, kind := {}, kindValid := {}, isTemplate := {}, manifestValid := {}, registeredInRust := {}, configSection := {}, configSectionSegments := {}, referencedKeys := {}, pluginSchemaKeys := {}, skillDeclared := {}, skillFilePresent := {}, entrypointRef := {}, entrypointRegistered := {}, ontologyCapabilities := {} }}",
                lean_str(&p.id),
                p.kind.lean_ctor(),
                lean_bool(p.kind_valid),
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
                "      {{ manifestPath := {}, eventName := {}, hasScripts := {}, allScriptsExist := {} }}",
                lean_str(&h.manifest_path),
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
                "      {{ harnessId := {}, hookManifestPath := {}, valid := {}, events := {} }}",
                lean_str(&m.harness_id),
                lean_str(&m.hook_manifest_path),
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
    use tixology_config_core::CENTRAL_CONFIG_SCHEMA_JSON;
    use tixology_plugin_sdk::PLUGIN_MANIFEST_SCHEMA_JSON;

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
        let strict_policy = DriftPolicy {
            require_plugin_skills: true,
            require_enabled_plugins_registered: true,
        };
        let first = render_bundle(&root, strict_policy).unwrap();
        let second = render_bundle(&root, strict_policy).unwrap();
        assert!(
            first.diagnostics.is_empty(),
            "unexpected drift diagnostics: {:?}",
            first.diagnostics
        );
        assert!(
            first.warnings.is_empty(),
            "unexpected drift warnings: {:?}",
            first.warnings
        );
        assert_eq!(first.lean, second.lean);
        assert_eq!(first.manifest, second.manifest);
        assert!(first.snapshot.ontology.capability_count > 0);
        assert!(!first.snapshot.capabilities.is_empty());
        assert!(!first.snapshot.hooks.is_empty());
        assert_eq!(first.snapshot.harness_mappings.len(), 4);
        assert!(!first.snapshot.agent_turn_skills.is_empty());
        assert!(
            first.snapshot.plugins.len() >= 13,
            "expected at least 12 built-in plugins plus _template, got {}",
            first.snapshot.plugins.len()
        );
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

        // 2b. Empty and heading-less declared SKILL.md fail when --require-plugin-skills is set.
        for (label, content) in [
            ("empty", ""),
            ("whitespace", "   \n\t\n"),
            ("no_headings", "Plain prose without any Markdown heading.\n"),
            ("h1_only", "# Demo Skill\nNo second-level heading.\n"),
            ("h2_only", "## Purpose\nNo top-level heading.\n"),
            ("fenced_only", "```md\n# Fake\n## Fake\n```\n"),
        ] {
            let bad_skill = FixtureRepo::new_minimal();
            bad_skill.write("plugins/harness/demo/SKILL.md", content);
            let res = render_bundle(
                &bad_skill.0,
                DriftPolicy {
                    require_plugin_skills: true,
                    require_enabled_plugins_registered: false,
                },
            )
            .unwrap();
            assert!(
                res.diagnostics
                    .iter()
                    .any(|e| e.code == "missing_plugin_skill" && e.subject == "demo"),
                "case '{label}' must fail missing_plugin_skill under require_plugin_skills: {:?}",
                res.diagnostics
            );
        }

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

        // 7. Schema-vs-Rust parity mismatch (renaming pids_limit in central schema
        //    AND renaming supports_health_check in plugin schema).
        let bad_central_schema = FixtureRepo::new_minimal();
        let schema = fs::read_to_string(
            bad_central_schema
                .0
                .join("schemas/central-config/v1/schema.json"),
        )
        .unwrap()
        .replace("\"pids_limit\"", "\"pid_limit\"");
        bad_central_schema.write("schemas/central-config/v1/schema.json", &schema);
        let d = render_bundle(&bad_central_schema.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "schema_parity_mismatch"),
            "{d:?}"
        );
        assert!(
            d.iter().any(|e| e.code == "central_config_invalid"),
            "expected .tixology/config.toml using pids_limit to fail JSON schema validation: {d:?}"
        );

        let bad_plugin_schema = FixtureRepo::new_minimal();
        let p_schema = fs::read_to_string(
            bad_plugin_schema
                .0
                .join("schemas/plugin-manifest/v1/schema.json"),
        )
        .unwrap()
        .replace("\"supports_health_check\"", "\"health_check\"");
        bad_plugin_schema.write("schemas/plugin-manifest/v1/schema.json", &p_schema);
        let d = render_bundle(&bad_plugin_schema.0, DriftPolicy::default())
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

        // 9. Per-harness hook manifest scoping: removing Stop from hooks.json
        //    must fail agy even when hooks/hooks.json still defines Stop.
        let missing_agy_hook = FixtureRepo::new_minimal();
        missing_agy_hook.write(
            "integrations/agent-turn/hooks.json",
            r#"{
  "tixology-turn": {
    "SessionStart": [{ "type": "command", "command": "./scripts/hook.py" }]
  }
}
"#,
        );
        let d = render_bundle(&missing_agy_hook.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_hook_event" && e.subject == "agy"),
            "{d:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn plugin_directory_symlinks_unknown_kinds_and_isolated_malformed_plugins() {
        // Symlinked plugin directory fails with unsafe_symlink detail.
        let sym_repo = FixtureRepo::new_minimal();
        let target = sym_repo.0.join("outside-plugin");
        fs::create_dir_all(&target).unwrap();
        std::os::unix::fs::symlink(&target, sym_repo.0.join("plugins/harness/evil")).unwrap();
        let d = render_bundle(&sym_repo.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "invalid_plugin_manifest"
                && e.subject == "evil"
                && e.detail.contains("unsafe_symlink")),
            "{d:?}"
        );

        // Unknown plugin kind directory fails with unsupported_plugin_kind.
        let unknown_kind = FixtureRepo::new_minimal();
        unknown_kind.write("plugins/widgets/foo/plugin.toml", "broken = true\n");
        let d = render_bundle(&unknown_kind.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unsupported_plugin_kind" && e.subject == "widgets/foo"),
            "{d:?}"
        );

        // One malformed plugin must NOT cause valid sibling 'demo' to report unregistered_plugin.
        let malformed_sibling = FixtureRepo::new_minimal();
        malformed_sibling.write("plugins/harness/broken/plugin.toml", "not valid toml = [\n");
        let d = render_bundle(&malformed_sibling.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "invalid_plugin_manifest" && e.subject == "broken"),
            "{d:?}"
        );
        assert!(
            !d.iter()
                .any(|e| e.code == "unregistered_plugin" && e.subject == "demo"),
            "valid sibling plugin must not suffer spurious unregistered_plugin: {d:?}"
        );
    }

    #[test]
    fn stripping_all_implemented_by_links_fails_completeness_instead_of_dropping_scope() {
        let stripped = FixtureRepo::new_minimal();
        stripped.write(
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
        let d = render_bundle(&stripped.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "incomplete_capability"
                    && e.subject == "tx:leanOntologyDriftGate"),
            "{d:?}"
        );
    }

    #[test]
    fn rust_symbol_and_module_scanning_rejects_decoys_and_empty_lib_and_accepts_async_and_reexport()
    {
        // Decoy pub fn inside raw string, comment, and #[cfg(test)] must be rejected.
        let decoy = r##"
// pub fn register_demo() {}
/* pub fn register_demo() {} */
pub const RAW: &str = r#"pub fn register_demo() {}"#;
pub const LIT: &str = "pub fn register_demo() {}";
#[cfg(test)]
mod tests {
    pub fn register_demo() {}
}
#[cfg(test)]
pub fn register_demo() {}
"##;
        assert!(!source_defines_pub_symbol(decoy, "register_demo"));

        // Valid `pub async fn` and `pub use` re-exports must be accepted.
        assert!(source_defines_pub_symbol(
            "pub async fn register_demo() {}\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "pub use inner::register_demo;\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "pub use inner::{other, orig as register_demo};\n",
            "register_demo"
        ));
        // pub(crate) is NOT publicly exported.
        assert!(!source_defines_pub_symbol(
            "pub(crate) fn register_demo() {}\n",
            "register_demo"
        ));

        // Emptying a linked crate's src/lib.rs must fail rust_module symbol check.
        let empty_lib = FixtureRepo::new_minimal();
        empty_lib.write(
            "docs/ontology/specification.ttl",
            r#"@prefix tx: <urn:tixology:repo:> .
tx:specification a tx:Specification .
tx:demoCap a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/plugin.toml>,
        <https://github.com/Epiphytic/tixology/blob/main/crates/demo/src/lib.rs>,
        <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/hooks/hooks.json> ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
"#,
        );
        empty_lib.write("crates/demo/src/lib.rs", "// emptied file\n");
        let d = render_bundle(&empty_lib.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_implementation_symbol"
                    && e.detail
                        .contains("rust_module:tixology-plugin-demo::src/lib.rs")),
            "{d:?}"
        );
    }

    #[test]
    fn missing_inputs_and_unpinned_template_placeholder_fail() {
        // Missing code-links.json must error instead of returning clean.
        let no_links = FixtureRepo::new_minimal();
        fs::remove_file(no_links.0.join("docs/ontology/code-links.json")).unwrap();
        assert!(render_bundle(&no_links.0, DriftPolicy::default()).is_err());

        // Missing runtime-profiles.json must fail central_config_valid.
        let no_profiles = FixtureRepo::new_minimal();
        fs::remove_file(
            no_profiles
                .0
                .join("schemas/profiles/v1/runtime-profiles.json"),
        )
        .unwrap();
        let d = render_bundle(&no_profiles.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "central_config_invalid"),
            "{d:?}"
        );

        // Template with a non-pinned nonexistent crate must fail entrypoint check.
        let bad_template = FixtureRepo::new_minimal();
        let tmpl = include_str!("../../../plugins/_template/plugin.toml")
            .replace("tixology-plugin-example", "tixology-plugin-bogus")
            .replace("tx:unifiedPluginArchitectureSdk", "tx:demoCap");
        bad_template.write("plugins/_template/plugin.toml", &tmpl);
        bad_template.write(
            "plugins/_template/schema.json",
            include_str!("../../../plugins/_template/schema.json"),
        );
        bad_template.write(
            "plugins/_template/SKILL.md",
            include_str!("../../../plugins/_template/SKILL.md"),
        );
        let d = render_bundle(&bad_template.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_implementation_symbol"
                    && e.subject == "example-plugin"),
            "{d:?}"
        );
    }

    #[test]
    fn manifest_records_input_hashes_and_bundle_verification_detects_tampering() {
        let repo = FixtureRepo::new_minimal();
        let bundle = render_bundle(&repo.0, DriftPolicy::default()).unwrap();
        let manifest: Value = serde_json::from_str(&bundle.manifest).unwrap();
        let hashes = manifest["input_hashes"].as_object().unwrap();
        for required in [
            "schemas/central-config/v1/schema.json",
            "schemas/plugin-manifest/v1/schema.json",
            "schemas/profiles/v1/runtime-profiles.json",
            ".tixology/config.toml",
            "docs/ontology/code-links.json",
            "integrations/agent-turn/hooks.json",
            "integrations/agent-turn/hooks/hooks.json",
        ] {
            assert!(
                hashes.contains_key(required),
                "missing input hash for {required}: {:?}",
                hashes.keys().collect::<Vec<_>>()
            );
        }

        let out_dir = repo.0.join("exported-bundle");
        write_bundle(&bundle, &out_dir).unwrap();
        verify_bundle_dir(&bundle, &out_dir).unwrap();

        // Unexpected extra file inside bundle dir must fail verification (L5).
        let extra = out_dir.join("unexpected.txt");
        fs::write(&extra, "sneaky\n").unwrap();
        assert!(verify_bundle_dir(&bundle, &out_dir).is_err());
        fs::remove_file(&extra).unwrap();

        let tampered = fs::read_to_string(out_dir.join("GeneratedDrift.lean")).unwrap() + "\n";
        fs::write(out_dir.join("GeneratedDrift.lean"), tampered).unwrap();
        assert!(verify_bundle_dir(&bundle, &out_dir).is_err());
    }

    #[test]
    fn v2_remediation_covers_repointing_nested_schema_module_reachability_and_char_lexing() {
        // M3: Repointing tx:implementedBy to tx:specification or blob/deadbeef/nope.rs must fail.
        for bad_target in [
            "tx:specification",
            "<https://github.com/Epiphytic/tixology/blob/deadbeef/nope.rs>",
        ] {
            let repo = FixtureRepo::new_minimal();
            repo.write(
                "docs/ontology/specification.ttl",
                &format!(
                    r#"@prefix tx: <urn:tixology:repo:> .
tx:specification a tx:Specification .
tx:demoCap a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/plugin.toml>,
        <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/hooks/hooks.json> ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
tx:leanOntologyDriftGate a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy {bad_target} ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
"#
                ),
            );
            let d = render_bundle(&repo.0, DriftPolicy::default())
                .unwrap()
                .diagnostics;
            assert!(
                d.iter().any(|e| e.code == "incomplete_capability"
                    && e.subject == "tx:leanOntologyDriftGate"),
                "expected incomplete_capability for {bad_target}: {d:?}"
            );
        }

        // M4: Removing additionalProperties: false from nested object (listeners) fails parity.
        let bad_nested = FixtureRepo::new_minimal();
        let central = fs::read_to_string(
            bad_nested.0.join("schemas/central-config/v1/schema.json"),
        )
        .unwrap()
        .replace(
            "\"listeners\": {\n      \"type\": \"object\",\n      \"additionalProperties\": false,",
            "\"listeners\": {\n      \"type\": \"object\",",
        );
        bad_nested.write("schemas/central-config/v1/schema.json", &central);
        let d = render_bundle(&bad_nested.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "schema_parity_mismatch"),
            "expected schema_parity_mismatch when nested additionalProperties removed: {d:?}"
        );

        // M4: Changing preflight_timeout_seconds type in plugin schema fails parity.
        let bad_type = FixtureRepo::new_minimal();
        let p_schema =
            fs::read_to_string(bad_type.0.join("schemas/plugin-manifest/v1/schema.json"))
                .unwrap()
                .replace(
                    "\"preflight_timeout_seconds\": {\n          \"type\": \"integer\",",
                    "\"preflight_timeout_seconds\": {\n          \"type\": \"string\",",
                );
        bad_type.write("schemas/plugin-manifest/v1/schema.json", &p_schema);
        let d = render_bundle(&bad_type.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "schema_parity_mismatch"),
            "expected schema_parity_mismatch when preflight_timeout_seconds type changed: {d:?}"
        );

        // M5 + L1 + L2: entrypoint surface & lexer checks.
        assert!(!source_defines_pub_symbol(
            "pub struct register_demo;\n",
            "register_demo"
        ));
        assert!(!source_defines_pub_symbol(
            "#[cfg(any())]\npub fn register_demo() {}\n",
            "register_demo"
        ));
        assert!(!source_defines_pub_symbol(
            "#![cfg(test)]\npub fn register_demo() {}\n",
            "register_demo"
        ));
        assert!(!source_defines_pub_symbol(
            "mod internal { pub fn register_demo() {} }\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "mod internal { pub fn register_demo() {} }\npub use internal::register_demo;\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "pub extern \"C\" fn register_demo() {}\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "pub unsafe extern \"C\" fn register_demo() {}\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "pub const unsafe fn register_demo() {}\n",
            "register_demo"
        ));
        assert!(source_defines_pub_symbol(
            "const Q: [char; 2] = ['\\'', '\"'];\npub fn register_demo() {}\n",
            "register_demo"
        ));

        // M5: #[cfg(test)] mod t; and undeclared src/orphan.rs must not satisfy entrypoint check.
        let unlinked_mod = FixtureRepo::new_minimal();
        unlinked_mod.write(
            "crates/demo/src/lib.rs",
            "#[cfg(test)]\nmod t;\npub fn unrelated() {}\n",
        );
        unlinked_mod.write("crates/demo/src/t.rs", "pub fn register_demo() {}\n");
        unlinked_mod.write("crates/demo/src/orphan.rs", "pub fn register_demo() {}\n");
        let d = render_bundle(&unlinked_mod.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_implementation_symbol" && e.subject == "demo"),
            "expected unregistered_implementation_symbol for test-gated/undeclared modules: {d:?}"
        );

        // M1: Binary root src/main.rs with no pub items must still register as rust_module symbol.
        let bin_repo = FixtureRepo::new_minimal();
        bin_repo.write(
            "docs/ontology/specification.ttl",
            r#"@prefix tx: <urn:tixology:repo:> .
tx:specification a tx:Specification .
tx:demoCap a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/plugin.toml>,
        <https://github.com/Epiphytic/tixology/blob/main/crates/demo/src/main.rs>,
        <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/hooks/hooks.json> ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
"#,
        );
        bin_repo.write(
            "crates/demo/src/main.rs",
            "fn helper() {}\nfn main() { helper(); }\n",
        );
        let d = render_bundle(&bin_repo.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            !d.iter().any(|e| e.detail.contains("src/main.rs")),
            "binary root src/main.rs should not require pub items: {d:?}"
        );
    }

    #[test]
    fn v3_remediation_covers_mod_layouts_inline_cfg_test_bounds_and_mixed_bad_evidence() {
        // 1a. `#[path = "imp/entry_v1.rs"] pub mod entry;` resolves explicit path and never falls back.
        let path_mod = FixtureRepo::new_minimal();
        path_mod.write(
            "crates/demo/src/lib.rs",
            "#[path = \"imp/entry_v1.rs\"]\npub mod entry;\n",
        );
        path_mod.write(
            "crates/demo/src/imp/entry_v1.rs",
            "pub fn register_demo() {}\n",
        );
        path_mod.write("crates/demo/src/entry.rs", "pub fn wrong_fallback() {}\n");
        let d = render_bundle(&path_mod.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(d.is_empty(), "expected clean #[path] mod resolution: {d:?}");

        let path_mod_no_fallback = FixtureRepo::new_minimal();
        path_mod_no_fallback.write(
            "crates/demo/src/lib.rs",
            "#[path = \"imp/missing.rs\"]\npub mod entry;\n",
        );
        path_mod_no_fallback.write("crates/demo/src/entry.rs", "pub fn register_demo() {}\n");
        let d = render_bundle(&path_mod_no_fallback.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_implementation_symbol" && e.subject == "demo"),
            "#[path] must NOT fall back to entry.rs: {d:?}"
        );

        // 1b. `mod entry; pub use entry::*;` glob re-export into private file module.
        let glob_file = FixtureRepo::new_minimal();
        glob_file.write("crates/demo/src/lib.rs", "mod entry;\npub use entry::*;\n");
        glob_file.write("crates/demo/src/entry.rs", "pub fn register_demo() {}\n");
        let d = render_bundle(&glob_file.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(d.is_empty(), "expected clean file glob re-export: {d:?}");

        // 1c. `mod entry { pub fn register_demo() {} } pub use entry::*;` inline glob re-export.
        assert!(source_defines_pub_symbol(
            "mod entry { pub fn register_demo() {} }\npub use entry::*;\n",
            "register_demo"
        ));

        // 1d. `pub mod outer { pub mod entry; }` carries inline module subdirectory `src/outer/`.
        let inline_outer = FixtureRepo::new_minimal();
        inline_outer.write(
            "crates/demo/src/lib.rs",
            "pub mod outer { pub mod entry; }\n",
        );
        inline_outer.write(
            "crates/demo/src/outer/entry.rs",
            "pub fn register_demo() {}\n",
        );
        let d = render_bundle(&inline_outer.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.is_empty(),
            "expected clean inline outer mod resolution: {d:?}"
        );

        // 2. Bidirectional bound comparison catches adding a bound where contract says None
        //    and catches changing exclusiveMinimum.
        let added_bound = FixtureRepo::new_minimal();
        let central = fs::read_to_string(added_bound.0.join("schemas/central-config/v1/schema.json"))
            .unwrap()
            .replace(
                "\"model\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 128 },",
                "\"model\": { \"type\": \"string\", \"minLength\": 1, \"maxLength\": 128, \"minimum\": 1 },",
            );
        added_bound.write("schemas/central-config/v1/schema.json", &central);
        let d = render_bundle(&added_bound.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "schema_parity_mismatch"),
            "expected schema_parity_mismatch when unexpected bound added: {d:?}"
        );

        let bad_ex_min = FixtureRepo::new_minimal();
        let central =
            fs::read_to_string(bad_ex_min.0.join("schemas/central-config/v1/schema.json"))
                .unwrap()
                .replace("\"exclusiveMinimum\": 0", "\"exclusiveMinimum\": 1");
        bad_ex_min.write("schemas/central-config/v1/schema.json", &central);
        let d = render_bundle(&bad_ex_min.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter().any(|e| e.code == "schema_parity_mismatch"),
            "expected schema_parity_mismatch when exclusiveMinimum changed: {d:?}"
        );

        // 3. Inner `#![cfg(test)]` inside inline `pub mod` must NOT wipe parent's symbols.
        assert!(source_defines_pub_symbol(
            "pub fn register_demo() {}\npub mod t { #![cfg(test)] }\n",
            "register_demo"
        ));

        // 4. Invalid implementedBy link beside a valid blob/main link must fail.
        for bad_target in [
            "<https://github.com/Epiphytic/tixology/blob/deadbeef/nope.rs>",
            "tx:specification",
        ] {
            let mixed = FixtureRepo::new_minimal();
            mixed.write(
                "docs/ontology/specification.ttl",
                &format!(
                    r#"@prefix tx: <urn:tixology:repo:> .
tx:specification a tx:Specification .
tx:demoCap a tx:Capability ;
    tx:partOf tx:specification ;
    tx:implementedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/plugin.toml>,
        <https://github.com/Epiphytic/tixology/blob/main/integrations/agent-turn/hooks/hooks.json>,
        {bad_target} ;
    tx:verifiedBy <https://github.com/Epiphytic/tixology/blob/main/plugins/harness/demo/schema.json> .
"#
                ),
            );
            let d = render_bundle(&mixed.0, DriftPolicy::default())
                .unwrap()
                .diagnostics;
            assert!(
                d.iter()
                    .any(|e| e.code == "incomplete_capability" && e.subject == "tx:demoCap"),
                "expected incomplete_capability for mixed valid + {bad_target}: {d:?}"
            );
        }
    }

    #[test]
    fn path_attribute_uses_rustc_base_directory_rules() {
        // 1. In src/foo.rs, `#[path = "bar.rs"] pub mod entry;` resolves to src/bar.rs.
        let repo_ok = FixtureRepo::new_minimal();
        repo_ok.write("crates/demo/src/lib.rs", "pub mod foo;\n");
        repo_ok.write(
            "crates/demo/src/foo.rs",
            "#[path = \"bar.rs\"]\npub mod entry;\n",
        );
        repo_ok.write("crates/demo/src/bar.rs", "pub fn register_demo() {}\n");
        let d = render_bundle(&repo_ok.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(d.is_empty(), "expected src/bar.rs to resolve: {d:?}");

        // 2. Stale src/foo/bar.rs must NOT satisfy `#[path = "bar.rs"]` in src/foo.rs.
        let repo_stale = FixtureRepo::new_minimal();
        repo_stale.write("crates/demo/src/lib.rs", "pub mod foo;\n");
        repo_stale.write(
            "crates/demo/src/foo.rs",
            "#[path = \"bar.rs\"]\npub mod entry;\n",
        );
        repo_stale.write("crates/demo/src/bar.rs", "pub fn unrelated() {}\n");
        repo_stale.write("crates/demo/src/foo/bar.rs", "pub fn register_demo() {}\n");
        let d = render_bundle(&repo_stale.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(
            d.iter()
                .any(|e| e.code == "unregistered_implementation_symbol" && e.subject == "demo"),
            "must NOT resolve stale src/foo/bar.rs: {d:?}"
        );

        // 3. In `#[path = "imp/e.rs"] pub mod entry;`, child `pub mod child;` resolves to imp/child.rs.
        let repo_nested = FixtureRepo::new_minimal();
        repo_nested.write(
            "crates/demo/src/lib.rs",
            "#[path = \"imp/e.rs\"]\npub mod entry;\n",
        );
        repo_nested.write("crates/demo/src/imp/e.rs", "pub mod child;\n");
        repo_nested.write(
            "crates/demo/src/imp/child.rs",
            "pub fn register_demo() {}\n",
        );
        let d = render_bundle(&repo_nested.0, DriftPolicy::default())
            .unwrap()
            .diagnostics;
        assert!(d.is_empty(), "expected imp/child.rs to resolve: {d:?}");
    }
}
