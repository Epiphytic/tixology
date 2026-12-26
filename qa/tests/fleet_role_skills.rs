//! Structural, ASD-STE100, signer-separation, CLI-command, and inventory tests
//! for the 7 standardized AAF-07 autonomous fleet role skills under
//! `integrations/agent-turn/skills/fleet-*/SKILL.md`.

use std::{collections::BTreeSet, fs, path::Path};

const REQUIRED_HEADINGS: [&str; 5] = [
    "## Purpose",
    "## Signer boundary and grants",
    "## Common usage",
    "## Preflight checks",
    "## Escalation and troubleshooting",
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

struct RoleSkillSpec {
    dir_name: &'static str,
    primary_signer_ref: &'static str,
    extra_signer_refs: &'static [&'static str],
    required_commands: &'static [&'static str],
}

const ROLE_SKILLS: [RoleSkillSpec; 7] = [
    RoleSkillSpec {
        dir_name: "fleet-builder",
        primary_signer_ref: "secret://roles/builder/slot-<N>",
        extra_signer_refs: &[],
        required_commands: &[
            "tix claim",
            "tix status",
            "tix pool fleet verify-grants --role builder-slot",
            "tix turn-update --stdin",
            "prepare-review-handoff",
        ],
    },
    RoleSkillSpec {
        dir_name: "fleet-reviewer",
        primary_signer_ref: "secret://roles/reviewer",
        extra_signer_refs: &[],
        required_commands: &[
            "tix ci review resolve",
            "tix ci review tick",
            "tix ci review detached-tick",
            "tix ci review sign",
            "tix ci review verify",
        ],
    },
    RoleSkillSpec {
        dir_name: "fleet-review-fixer",
        primary_signer_ref: "secret://roles/review-fixer",
        extra_signer_refs: &[],
        required_commands: &[
            "tix ci review-fix resolve",
            "tix ci review-fix classify",
            "tix ci review-fix verify-grants",
            "tix ci review-fix verify-verdict",
            "tix ci review-fix tick",
            "tix ci review-fix ledger-status",
        ],
    },
    RoleSkillSpec {
        dir_name: "fleet-integrator",
        primary_signer_ref: "secret://roles/detached-integrator",
        extra_signer_refs: &[],
        required_commands: &[
            "tix ci integrator resolve",
            "tix ci integrator verify-separation",
            "tix ci integrator verify-grants",
            "tix ci integrator tick",
            "tix ci integrator ledger-status",
            "tix review closeout",
            "tix review inspect",
            "tix ontology batch status",
            "tix ontology batch tick",
            "tix ontology batch flush",
        ],
    },
    RoleSkillSpec {
        dir_name: "fleet-release-agent",
        primary_signer_ref: "secret://roles/release-agent",
        extra_signer_refs: &["secret://roles/release-agent/tag-signing"],
        required_commands: &[
            "tix ci release-agent resolve",
            "tix ci release-agent verify-grants",
            "tix ci release-agent verify-enrollment",
            "tix ci release-agent verify-cli-install",
            "tix ci release-agent ledger-status",
            "tix ci release-agent tick",
        ],
    },
    RoleSkillSpec {
        dir_name: "fleet-orchestrator",
        primary_signer_ref: "secret://roles/fleet-orchestrator",
        extra_signer_refs: &[],
        required_commands: &[
            "tix pool fleet resolve",
            "tix pool fleet verify-grants --role orchestrator",
            "tix pool fleet route",
            "tix pool fleet status",
            "tix pool fleet drain",
            "tix pool fleet resume",
            "tix pool fleet reconcile",
            "tix pool fleet provision-slot",
            "tix pool fleet assign-slot",
            "tix pool fleet heartbeat-slot",
            "tix pool fleet release-slot",
            "tix pool fleet quarantine-slot",
            "tix pool fleet revoke-slot",
            "tix pool fleet enqueue-release-notes",
            "tix pool fleet revoke-handoff",
            "tix pool fleet tick",
            "tix pool fleet broker",
            "tix-agentd --root /path/to/daemon fleet-status",
            "tix-agentd --root /path/to/daemon fleet-drain",
            "tix-agentd --root /path/to/daemon fleet-resume",
            "tix-agentd --root /path/to/daemon fleet-reconcile",
        ],
    },
    RoleSkillSpec {
        dir_name: "fleet-agent-doctor",
        primary_signer_ref: "secret://roles/agent-doctor",
        extra_signer_refs: &[],
        required_commands: &[
            "tix pool doctor resolve",
            "tix pool doctor verify-grants",
            "tix pool doctor verify-signers",
            "tix pool doctor diagnose",
            "tix pool doctor tick",
            "tix pool doctor status",
            "tix pool doctor render-timer",
            "tix-agentd --root /path/to/daemon doctor-status",
            "tix-agentd --root /path/to/daemon doctor-tick",
            "tix-agentd --root /path/to/daemon render-doctor-timer",
        ],
    },
];

fn repo_root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap()
}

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

fn parse_frontmatter(content: &str) -> Result<(&str, &str, &str), String> {
    let rest = content
        .strip_prefix("---\n")
        .ok_or_else(|| "missing opening YAML frontmatter delimiter".to_owned())?;
    let (fm, body) = rest
        .split_once("\n---\n")
        .ok_or_else(|| "missing closing YAML frontmatter delimiter".to_owned())?;
    let mut name = None;
    let mut desc = None;
    for line in fm.lines() {
        if let Some(v) = line.strip_prefix("name:") {
            name = Some(v.trim());
        } else if let Some(v) = line.strip_prefix("description:") {
            desc = Some(v.trim());
        }
    }
    Ok((
        name.ok_or_else(|| "missing `name:` in frontmatter".to_owned())?,
        desc.ok_or_else(|| "missing `description:` in frontmatter".to_owned())?,
        body,
    ))
}

fn validate_skill(
    spec: &RoleSkillSpec,
    content: &str,
    inventory: &str,
    seen_signers: &mut BTreeSet<String>,
) -> Vec<String> {
    let mut failures = Vec::new();
    let label = spec.dir_name;

    let body = match parse_frontmatter(content) {
        Ok((name, desc, body)) => {
            if name != spec.dir_name {
                failures.push(format!(
                    "{label}: frontmatter name `{name}` != `{}`",
                    spec.dir_name
                ));
            }
            if desc.len() < 16 {
                failures.push(format!("{label}: frontmatter description too short"));
            }
            body
        }
        Err(err) => {
            failures.push(format!("{label}: {err}"));
            content
        }
    };

    let h2_lines: Vec<&str> = body
        .lines()
        .filter(|line| line.starts_with("## "))
        .collect();
    if h2_lines != REQUIRED_HEADINGS {
        failures.push(format!(
            "{label}: expected H2 headings {REQUIRED_HEADINGS:?}, got {h2_lines:?}"
        ));
    }

    let prose = strip_markdown_code(body).to_ascii_lowercase();
    for term in FORBIDDEN_CONTRACTIONS {
        if contains_whole_phrase(&prose, term) {
            failures.push(format!("{label}: forbidden contraction `{term}`"));
        }
    }
    for term in FORBIDDEN_STE_WORDS {
        if contains_whole_phrase(&prose, term) {
            failures.push(format!("{label}: forbidden non-STE word `{term}`"));
        }
    }

    for signer in std::iter::once(&spec.primary_signer_ref).chain(spec.extra_signer_refs.iter()) {
        if !content.contains(signer) {
            failures.push(format!("{label}: missing signer ref `{signer}`"));
        }
        if !seen_signers.insert((*signer).to_owned()) {
            failures.push(format!("{label}: duplicate signer ref `{signer}`"));
        }
    }

    if !content.contains("secret://") {
        failures.push(format!("{label}: missing secret:// non-echoing rule"));
    }
    if !content.contains("[record-findings](../record-findings/SKILL.md)") {
        failures.push(format!(
            "{label}: missing `[record-findings](../record-findings/SKILL.md)` link"
        ));
    }
    for cmd in spec.required_commands {
        if !content.contains(cmd) {
            failures.push(format!("{label}: missing required command `{cmd}`"));
        }
    }

    let inv_key = format!("| `skill/{}` | Adapter |", spec.dir_name);
    if !inventory.contains(&inv_key) {
        failures.push(format!(
            "{label}: missing operating-inventory row `{inv_key}`"
        ));
    }

    failures
}

#[test]
fn fleet_role_skills_are_complete_ste_compliant_and_disjoint() {
    let root = repo_root();
    let inventory = fs::read_to_string(root.join("crates/workflow/operating-inventory.md"))
        .expect("read operating-inventory.md");
    let readme = fs::read_to_string(root.join("integrations/agent-turn/README.md"))
        .expect("read agent-turn README.md");

    let mut seen_signers = BTreeSet::new();
    let mut failures = Vec::new();

    for spec in &ROLE_SKILLS {
        let path = root
            .join("integrations/agent-turn/skills")
            .join(spec.dir_name)
            .join("SKILL.md");
        match fs::read_to_string(&path) {
            Ok(content) => {
                failures.extend(validate_skill(
                    spec,
                    &content,
                    &inventory,
                    &mut seen_signers,
                ));
            }
            Err(err) => {
                failures.push(format!(
                    "{}: cannot read {}: {err}",
                    spec.dir_name,
                    path.display()
                ));
            }
        }
        let readme_link = format!("`agent-turn:{}`", spec.dir_name);
        if !readme.contains(&readme_link) {
            failures.push(format!(
                "{}: missing README link {readme_link}",
                spec.dir_name
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "fleet role skill checks failed:\n{}",
        failures.join("\n")
    );
}

#[test]
fn validator_rejects_invalid_fleet_role_skill_mutations() {
    let spec = &ROLE_SKILLS[0];
    let inventory = "| `skill/fleet-builder` | Adapter | Build assigned tasks. |\n";
    let base = "---\nname: fleet-builder\ndescription: Operate the autonomous fleet builder role within strict grant limits.\n---\n\n\
        ## Purpose\nBuild assigned tasks.\n\n\
        ## Signer boundary and grants\nUse `secret://roles/builder/slot-<N>`.\n\n\
        ## Common usage\nRun `tix claim`, `tix status`, `tix pool fleet verify-grants --role builder-slot`, `tix turn-update --stdin`, and `prepare-review-handoff`.\n\n\
        ## Preflight checks\nNever echo secret values referenced by `secret://` paths.\n\n\
        ## Escalation and troubleshooting\nUse [record-findings](../record-findings/SKILL.md).\n"
        .to_string();

    let mut signers = BTreeSet::new();
    assert!(validate_skill(spec, &base, inventory, &mut signers).is_empty());

    // 1. Missing heading.
    let mut s = BTreeSet::new();
    let bad = base.replace("## Preflight checks", "## Checks");
    assert!(!validate_skill(spec, &bad, inventory, &mut s).is_empty());

    // 2. Contraction in prose.
    let mut s = BTreeSet::new();
    let bad = base.replace("Build assigned tasks.", "Don't skip tests.");
    assert!(!validate_skill(spec, &bad, inventory, &mut s).is_empty());

    // 3. Forbidden STE word in prose.
    let mut s = BTreeSet::new();
    let bad = base.replace("Build assigned tasks.", "Simply run the build via CLI.");
    assert!(!validate_skill(spec, &bad, inventory, &mut s).is_empty());

    // 4. Duplicate signer ref across roles.
    let mut s = BTreeSet::from(["secret://roles/builder/slot-<N>".to_owned()]);
    assert!(!validate_skill(spec, &base, inventory, &mut s).is_empty());

    // 5. Missing record-findings link.
    let mut s = BTreeSet::new();
    let bad = base.replace(
        "[record-findings](../record-findings/SKILL.md)",
        "record findings",
    );
    assert!(!validate_skill(spec, &bad, inventory, &mut s).is_empty());
}
