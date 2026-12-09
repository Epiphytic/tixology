use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use tixology_workflow::{OFFICIAL_PACKAGE_SOURCES, Package};

fn inventory_keys(document: &str) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    for row in document.lines().filter_map(|line| line.strip_prefix("| `")) {
        let (key, mapping) = row.split_once("` | ").expect("inventory row");
        let (kind, description) = mapping.split_once(" | ").expect("inventory mapping");
        assert!(
            matches!(kind, "Package" | "Adapter" | "Human decision"),
            "{key}"
        );
        assert!(
            !description.trim_end_matches('|').trim().is_empty(),
            "{key}"
        );
        assert!(
            keys.insert(key.to_owned()),
            "duplicate inventory key: {key}"
        );
    }
    keys
}

#[test]
fn reviewed_workflow_inventory_covers_repository_entry_points() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut expected = BTreeSet::new();

    for source in OFFICIAL_PACKAGE_SOURCES {
        let package = Package::parse_turtle(source).unwrap();
        let package_name = package.id().rsplit('/').next().unwrap();
        for transition in package.transitions() {
            let transition_name = transition.id().rsplit('#').next().unwrap();
            let operation = transition.operation().unwrap().name();
            expected.insert(format!("{package_name}/{transition_name}/{operation}"));
        }
    }

    let plugin = root.join("integrations/agent-turn");
    for entry in fs::read_dir(plugin.join("skills")).unwrap() {
        let entry = entry.unwrap();
        if entry.path().join("SKILL.md").is_file() {
            expected.insert(format!("skill/{}", entry.file_name().to_str().unwrap()));
        }
    }

    for (host, file, group) in [
        ("native", "hooks.json", "tixology-turn"),
        ("claude", "hooks/hooks.json", "hooks"),
    ] {
        let config: Value =
            serde_json::from_str(&fs::read_to_string(plugin.join(file)).unwrap()).unwrap();
        for (event, entries) in config[group].as_object().unwrap() {
            for entry in entries.as_array().unwrap() {
                let commands = entry["hooks"]
                    .as_array()
                    .map_or(std::slice::from_ref(entry), Vec::as_slice);
                for command in commands {
                    let script = command["command"].as_str().unwrap();
                    let script = script.split("scripts/").nth(1).unwrap();
                    let script = script.replace('"', "");
                    expected.insert(format!("hook/{host}/{event}/{script}"));
                }
            }
        }
    }

    let task_loop = fs::read_to_string(root.join("docs/task-loop.md")).unwrap();
    for heading in task_loop.lines().filter_map(|line| {
        line.strip_prefix("## ")
            .or_else(|| line.strip_prefix("### "))
    }) {
        expected.insert(format!("loop/{heading}"));
    }

    let document =
        fs::read_to_string(root.join("crates/workflow/operating-inventory.md")).unwrap_or_default();
    let actual = inventory_keys(&document);
    let missing: Vec<_> = expected.difference(&actual).collect();
    let obsolete: Vec<_> = actual.difference(&expected).collect();
    assert!(
        missing.is_empty() && obsolete.is_empty(),
        "missing: {missing:?}; obsolete: {obsolete:?}"
    );
}
