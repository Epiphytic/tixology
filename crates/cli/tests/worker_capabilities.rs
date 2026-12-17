use serde_json::{Value, json};
use std::process::{Command, Output};

fn cli(args: &[&str]) -> Output {
    let home = tempfile::tempdir().unwrap();
    Command::new(env!("CARGO_BIN_EXE_tix"))
        .args(args)
        .current_dir(home.path())
        .env_clear()
        .env("HOME", home.path())
        .env("PRIVATE_API_KEY", "not-public")
        .env("HOSTNAME", "private-host")
        .output()
        .unwrap()
}

#[test]
fn discovery_publishes_only_platform_and_explicit_configuration() {
    let output = cli(&["worker-capabilities"]);
    assert!(output.status.success(), "{:?}", output);
    let discovery = json!({"host.os":std::env::consts::OS,"host.arch":std::env::consts::ARCH});
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        discovery
    );

    let output = cli(&[
        "worker-capabilities",
        "--capabilities",
        r#"{"harness":"codex","llm":["gpt-6","opus"],"sandbox":"workspace-write","network":"restricted","project.renderer":"metal"}"#,
    ]);
    assert!(output.status.success(), "{:?}", output);
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["llm"], json!(["gpt-6", "opus"]));
    assert_eq!(result["harness"], "codex");
    assert_eq!(result["sandbox"], "workspace-write");
    assert_eq!(result["network"], "restricted");
    assert_eq!(result["project.renderer"], "metal");
    assert_eq!(result["host.os"], discovery["host.os"]);
    assert_eq!(result["host.arch"], discovery["host.arch"]);
    assert_eq!(result.as_object().unwrap().len(), 7);

    let output = cli(&[
        "worker-capabilities",
        "--capabilities",
        r#"{"host.arch":"x86_64","host.os":"linux"}"#,
    ]);
    assert!(output.status.success(), "{:?}", output);
    assert_eq!(
        serde_json::from_slice::<Value>(&output.stdout).unwrap(),
        json!({"host.arch":"x86_64","host.os":"linux"})
    );
    for malformed in [
        r#"{"network":["restricted","restricted"]}"#,
        r#"{"network":"restricted","network":"enabled"}"#,
    ] {
        let output = cli(&["worker-capabilities", "--capabilities", malformed]);
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
    }
}

#[test]
fn template_round_trips_optional_requirements() {
    let default = cli(&["template", "task"]);
    assert!(default.status.success(), "{:?}", default);
    let default: Value = serde_json::from_slice(&default.stdout).unwrap();
    assert!(default.get("execution_requirements").is_none());

    let requirements = r#"{"host.os":"linux","harness":["codex","claude"]}"#;
    let output = cli(&["template", "task", "--execution-requirements", requirements]);
    assert!(output.status.success(), "{:?}", output);
    let template: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        template["execution_requirements"],
        serde_json::from_str::<Value>(requirements).unwrap()
    );

    let output = cli(&[
        "template",
        "task",
        "--execution-requirements",
        r#"{"network":[]}"#,
    ]);
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}

#[test]
fn configured_requirements_lint_rule_keeps_template_valid() {
    let root = tempfile::tempdir().unwrap();
    let rules = root.path().join("rules.json");
    std::fs::write(&rules, r#"{"project":"local","types":{"task":[{"field":"execution_requirements","format":"text","fix":"Set the required capabilities."}]}}"#).unwrap();
    let output = cli(&["template", "task", "--rules", rules.to_str().unwrap()]);
    assert!(output.status.success(), "{:?}", output);
    let template: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(template.get("execution_requirements").is_none());
}
