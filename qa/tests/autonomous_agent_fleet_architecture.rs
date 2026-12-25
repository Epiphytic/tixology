//! Conformance checks for the AAF-01 autonomous agent fleet role architecture,
//! cryptographic separation boundaries, controlling-session scope, and Rust
//! crate reuse map.

use std::{fs, path::Path};

const ARCH_DOC: &str = "docs/architecture/autonomous-agent-fleet-v2.md";

const REQUIRED_ROLE_TOKENS: [&str; 7] = [
    "Builder",
    "Independent Reviewer",
    "Review-Fix",
    "Detached-Review Integrator",
    "Isolated Release Agent",
    "Fleet Orchestrator",
    "Agent Doctor",
];

const REQUIRED_BOUNDARY_AND_CONTRACT_TOKENS: [&str; 32] = [
    "BIP-340",
    "detached-review-v1",
    "secret://roles/",
    "READ",
    "CLAIM",
    "APPROVE",
    "WRITE",
    "APPEND",
    "SECRETS_MANAGE",
    "ReviewRecord",
    "sign_review_record_deterministic",
    "close_detached_review",
    "assert_publication_target",
    "PRODUCTION_REPOSITORY_ID",
    "hourly_watchdog",
    "deterministic-state backstop",
    "external_failure",
    "harness_bug",
    "pcr-04",
    "pcr-05",
    "AGENTS.md",
    "ticket/ontology ingestion",
    "controlling session",
    "crates/reviewer",
    "AAF-01",
    "AAF-02",
    "AAF-03",
    "AAF-04",
    "AAF-05",
    "AAF-06",
    "AAF-07",
    "307e6aa36bbf76106de3bc593b5e3f1617f05d7a",
];

const REQUIRED_PLATFORM_CRATES: [&str; 44] = [
    "crates/config-core",
    "crates/plugin-sdk",
    "crates/turn-policy",
    "crates/code-search",
    "crates/ontology",
    "crates/identity",
    "crates/workflow",
    "crates/domain",
    "crates/ticket-archive",
    "crates/turn-runtime",
    "crates/ci-ops",
    "crates/ontology-ops",
    "crates/pool-ops",
    "crates/plugin-harness",
    "crates/plugin-cloud-gcp",
    "crates/plugin-cloud-cloudflare",
    "crates/plugin-sandbox-devcontainer",
    "crates/plugin-sandbox-localvm",
    "crates/plugin-sandbox-kubernetes",
    "crates/agentd",
    "crates/agent-supervisor",
    "crates/agent-supervisor-broker",
    "crates/agent-pool",
    "crates/agent-host",
    "crates/agent-router",
    "crates/agent-adapters",
    "crates/agent-session",
    "crates/agent-environment",
    "crates/agent-capture",
    "crates/agent-journal",
    "crates/agent-rollout",
    "crates/agent-upgrade",
    "crates/agent-services",
    "crates/agent-transport",
    "crates/agent-provider",
    "crates/agent-cloud",
    "crates/agent-localvm",
    "crates/agent-kubernetes",
    "crates/agent-terraform",
    "crates/cli",
    "crates/dashboard-web",
    "crates/worker",
    "crates/native",
    "crates/workflow-lean",
];

const REQUIRED_DECISION_LABELS: [&str; 3] = ["Reuse as-is", "Extend", "Replace"];

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

fn read_arch_doc() -> String {
    let path = repo_root().join(ARCH_DOC);
    fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", path.display()))
}

fn collect_backticked_rust_source_paths(markdown: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut rest = markdown;
    while let Some(start) = rest.find('`') {
        let after_open = &rest[start + 1..];
        let Some(end) = after_open.find('`') else {
            break;
        };
        let token = &after_open[..end];
        if token.starts_with("crates/")
            && token.contains("/src/")
            && token.ends_with(".rs")
            && !token.contains('*')
            && !token.contains('{')
            && !token.contains(' ')
        {
            paths.push(token.to_owned());
        }
        rest = &after_open[end + 1..];
    }
    paths.sort();
    paths.dedup();
    paths
}

#[test]
fn autonomous_fleet_architecture_defines_roles_boundaries_and_controlling_session_scope() {
    let doc = read_arch_doc();

    let missing_roles: Vec<_> = REQUIRED_ROLE_TOKENS
        .iter()
        .copied()
        .filter(|token| !doc.contains(token))
        .collect();
    assert!(
        missing_roles.is_empty(),
        "{ARCH_DOC} is missing required roles: {missing_roles:?}"
    );

    let missing_tokens: Vec<_> = REQUIRED_BOUNDARY_AND_CONTRACT_TOKENS
        .iter()
        .copied()
        .filter(|token| !doc.contains(token))
        .collect();
    assert!(
        missing_tokens.is_empty(),
        "{ARCH_DOC} is missing required boundary/contract tokens: {missing_tokens:?}"
    );
}

#[test]
fn autonomous_fleet_reuse_map_covers_every_platform_crate_and_verifies_paths_on_disk() {
    let root = repo_root();
    let doc = read_arch_doc();

    let mut missing_from_doc = Vec::new();
    let mut missing_on_disk = Vec::new();
    for crate_path in REQUIRED_PLATFORM_CRATES {
        if !doc.contains(crate_path) {
            missing_from_doc.push(crate_path);
        }
        if !root.join(crate_path).join("Cargo.toml").is_file() {
            missing_on_disk.push(crate_path);
        }
    }
    assert!(
        missing_from_doc.is_empty(),
        "{ARCH_DOC} is missing required platform crates in reuse map: {missing_from_doc:?}"
    );
    assert!(
        missing_on_disk.is_empty(),
        "required platform crates are missing Cargo.toml on disk: {missing_on_disk:?}"
    );

    let missing_decisions: Vec<_> = REQUIRED_DECISION_LABELS
        .iter()
        .copied()
        .filter(|label| !doc.contains(label))
        .collect();
    assert!(
        missing_decisions.is_empty(),
        "{ARCH_DOC} is missing required reuse decisions: {missing_decisions:?}"
    );
}

#[test]
fn autonomous_fleet_architecture_cited_rust_source_paths_exist() {
    let root = repo_root();
    let doc = read_arch_doc();
    let paths = collect_backticked_rust_source_paths(&doc);

    assert!(
        !paths.is_empty(),
        "{ARCH_DOC} must cite verified backticked crates/<crate>/src/...rs paths"
    );

    let missing: Vec<_> = paths
        .into_iter()
        .filter(|rel| !root.join(rel).is_file())
        .collect();
    assert!(
        missing.is_empty(),
        "{ARCH_DOC} cites Rust source paths that do not exist on disk: {missing:?}"
    );
}
