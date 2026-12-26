//! Structural, ASD-STE100, signer-separation, CLI-command, and inventory tests
//! for the 7 standardized AAF-07 autonomous fleet role skills under
//! `integrations/agent-turn/skills/fleet-*/SKILL.md`.

use std::{
    collections::BTreeSet,
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    time::{Duration, Instant},
};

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

fn extract_fenced_cli_commands(content: &str) -> Vec<Vec<String>> {
    let mut commands = Vec::new();
    let mut in_fence = false;
    let mut logical = String::new();
    let flush = |logical: &mut String, out: &mut Vec<Vec<String>>| {
        let trimmed = logical.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            logical.clear();
            return;
        }
        let mut tokens = Vec::new();
        let mut current = String::new();
        let mut quote: Option<char> = None;
        for ch in trimmed.chars() {
            match quote {
                Some(q) if ch == q => quote = None,
                Some(_) => current.push(ch),
                None if ch == '"' || ch == '\'' => quote = Some(ch),
                None if ch == '<' || ch == '>' => break,
                None if ch.is_whitespace() => {
                    if !current.is_empty() {
                        tokens.push(std::mem::take(&mut current));
                    }
                }
                None => current.push(ch),
            }
        }
        if !current.is_empty() {
            tokens.push(current);
        }
        if let Some(first) = tokens.first()
            && matches!(first.as_str(), "tix" | "tix-agentd")
        {
            out.push(tokens);
        }
        logical.clear();
    };
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("```") {
            if in_fence {
                flush(&mut logical, &mut commands);
            }
            in_fence = !in_fence;
            continue;
        }
        if !in_fence {
            continue;
        }
        let trimmed_end = line.trim_end();
        if let Some(prefix) = trimmed_end.strip_suffix('\\') {
            logical.push_str(prefix);
            logical.push(' ');
        } else {
            logical.push_str(trimmed_end);
            flush(&mut logical, &mut commands);
        }
    }
    flush(&mut logical, &mut commands);
    commands
}

fn normalize_placeholder_token(tok: &str) -> String {
    let replaced = match tok {
        "PR_NUMBER" | "PR_NUM" | "REVISION" | "GEN" => "1".to_owned(),
        "EPOCH" => "1700000000".to_owned(),
        "PORT" => "8080".to_owned(),
        "ACCEPTED_SHA" | "MERGE_SHA" | "FULL_GIT_SHA" | "HEAD_SHA" => "0".repeat(40),
        other => other.replace(":PORT", ":8080"),
    };
    // V2-S1: Rewrite remote production origins to a closed loopback endpoint so
    // parser-validation runs never initiate external network calls.
    replaced.replace("https://tix.dev.epiphytic.org", "http://127.0.0.1:9")
}

fn target_binary_path(crate_dir: &str, bin_name: &str) -> PathBuf {
    let target_dir = env::var_os("CARGO_TARGET_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo_root().join("target"));
    // V2-B1: Always pass explicit --target-dir and invoke cargo build so standalone
    // crates/cli and crates/agentd workspaces never read missing or stale binaries.
    let status = Command::new("cargo")
        .current_dir(repo_root())
        .args([
            "build",
            "--locked",
            "--manifest-path",
            &format!("{crate_dir}/Cargo.toml"),
            "--target-dir",
            target_dir.to_str().expect("UTF-8 target dir"),
            "--bin",
            bin_name,
        ])
        .status()
        .expect("build CLI binary");
    assert!(status.success(), "failed to build {bin_name}");
    target_dir.join("debug").join(bin_name)
}

fn run_with_timeout(bin: &Path, args: &[String], sandbox: &Path, timeout: Duration) -> Output {
    let home = sandbox.join("home");
    let xdg_config = sandbox.join("xdg-config");
    let xdg_state = sandbox.join("xdg-state");
    let tmp = sandbox.join("tmp");
    for dir in [&home, &xdg_config, &xdg_state, &tmp] {
        fs::create_dir_all(dir).expect("create isolated test dir");
    }
    let path_env = env::var_os("PATH").unwrap_or_default();
    let mut child = Command::new(bin)
        .args(args)
        .current_dir(&tmp)
        .env_clear()
        .env("PATH", path_env)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", &xdg_config)
        .env("XDG_STATE_HOME", &xdg_state)
        .env("TMPDIR", &tmp)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn CLI binary");
    let start = Instant::now();
    loop {
        if child.try_wait().expect("wait CLI binary").is_some() {
            return child.wait_with_output().expect("collect CLI output");
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "documented command hung unexpectedly: {} {}",
                bin.display(),
                args.join(" ")
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn is_clap_parse_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    lower.contains("error: unexpected argument")
        || lower.contains("error: the following required arguments were not provided")
        || lower.contains("error: unrecognized subcommand")
        || lower.contains("error: invalid value")
        || lower.contains("error: a value is required for")
        || lower.contains("error: the argument")
}

#[test]
fn all_documented_fenced_cli_commands_parse_against_real_binaries() {
    let tix_bin = target_binary_path("crates/cli", "tix");
    let agentd_bin = target_binary_path("crates/agentd", "tix-agentd");
    let root = repo_root();
    let sandbox = env::temp_dir().join(format!("tix-fleet-role-skills-{}", std::process::id()));
    let _ = fs::remove_dir_all(&sandbox);
    fs::create_dir_all(&sandbox).expect("create sandbox dir");

    struct SandboxGuard(PathBuf);
    impl Drop for SandboxGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = SandboxGuard(sandbox.clone());

    let mut total_checked = 0usize;
    let mut failures = Vec::new();
    for spec in &ROLE_SKILLS {
        let path = root
            .join("integrations/agent-turn/skills")
            .join(spec.dir_name)
            .join("SKILL.md");
        let content = fs::read_to_string(&path).expect("read SKILL.md");
        let cmds = extract_fenced_cli_commands(&content);
        assert!(
            !cmds.is_empty(),
            "{}: expected at least one fenced CLI command",
            spec.dir_name
        );
        for cmd in cmds {
            let bin = match cmd[0].as_str() {
                "tix" => &tix_bin,
                "tix-agentd" => &agentd_bin,
                _ => continue,
            };
            let args: Vec<String> = cmd[1..]
                .iter()
                .map(|t| normalize_placeholder_token(t))
                .collect();
            let out = run_with_timeout(bin, &args, &sandbox, Duration::from_secs(5));
            let stderr = String::from_utf8_lossy(&out.stderr);
            total_checked += 1;
            if is_clap_parse_error(&stderr) {
                failures.push(format!(
                    "{}: `{}` rejected by parser:\n{stderr}",
                    spec.dir_name,
                    cmd.join(" ")
                ));
            }
            // Also verify B3 runtime-required flags explicitly for commands that fail
            // before side effects only when those flags are present.
            if cmd.starts_with(&["tix".into(), "pool".into(), "fleet".into(), "broker".into()]) {
                if !args.iter().any(|a| a == "--allow-loopback-http") {
                    failures.push(format!(
                        "{}: `tix pool fleet broker` missing `--allow-loopback-http`",
                        spec.dir_name
                    ));
                }
                if args.iter().any(|a| a == "--issuer-key-file")
                    && !args.iter().any(|a| a == "--tix-origin")
                {
                    failures.push(format!(
                        "{}: `tix pool fleet broker --issuer-key-file` missing `--tix-origin`",
                        spec.dir_name
                    ));
                }
            }
            if cmd.starts_with(&["tix".into(), "ci".into(), "review".into(), "tick".into()])
                && args
                    .windows(2)
                    .any(|w| w[0] == "--issuer-endpoint" && w[1].starts_with("http://127.0.0.1"))
                && !args.iter().any(|a| a == "--allow-loopback-issuer-http")
            {
                failures.push(format!(
                    "{}: `tix ci review tick` loopback HTTP missing `--allow-loopback-issuer-http`",
                    spec.dir_name
                ));
            }
            if cmd.starts_with(&[
                "tix".into(),
                "ci".into(),
                "review-fix".into(),
                "tick".into(),
            ]) && (!args.iter().any(|a| a == "--key-file")
                || !args.iter().any(|a| a == "--project" || a == "--enrollment"))
            {
                failures.push(format!(
                    "{}: `tix ci review-fix tick` missing `--key-file` or `--project`/`--enrollment`",
                    spec.dir_name
                ));
            }
            if cmd.starts_with(&[
                "tix".into(),
                "ci".into(),
                "integrator".into(),
                "tick".into(),
            ]) && !args.iter().any(|a| a == "--work-item")
            {
                failures.push(format!(
                    "{}: `tix ci integrator tick` missing `--work-item`",
                    spec.dir_name
                ));
            }
            if cmd.starts_with(&[
                "tix".into(),
                "ci".into(),
                "release-agent".into(),
                "tick".into(),
            ]) && (!args.iter().any(|a| a == "--placement-attestation")
                || !args
                    .iter()
                    .any(|a| a == "--prepare-inputs" || a == "--publish-inputs"))
            {
                failures.push(format!(
                    "{}: `tix ci release-agent tick` missing `--placement-attestation` or `--prepare-inputs`/`--publish-inputs`",
                    spec.dir_name
                ));
            }
            if cmd.starts_with(&[
                "tix".into(),
                "pool".into(),
                "doctor".into(),
                "diagnose".into(),
            ]) && args.iter().any(|a| a == "--safe-prune")
                && (!args.iter().any(|a| a == "--repo-root")
                    || !args.iter().any(|a| a == "--pool-root")
                    || !args.iter().any(|a| a == "--fleet-state-dir"))
            {
                failures.push(format!(
                    "{}: `tix pool doctor diagnose --safe-prune` missing `--repo-root`/`--pool-root`/`--fleet-state-dir`",
                    spec.dir_name
                ));
            }
        }
    }

    assert!(
        total_checked >= 40,
        "expected >=40 CLI commands, checked {total_checked}"
    );
    assert!(
        failures.is_empty(),
        "documented CLI command checks failed ({total_checked} checked):\n{}",
        failures.join("\n")
    );
}
