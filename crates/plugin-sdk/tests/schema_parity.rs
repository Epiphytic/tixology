use serde_json::{Value, json};
use tixology_plugin_sdk::{PLUGIN_MANIFEST_SCHEMA_JSON, SecretRef, parse_manifest_json};

fn valid_manifest_json() -> Value {
    json!({
        "schema_version": 1,
        "id": "parity-demo",
        "kind": "harness",
        "version": "1.0.0",
        "display_name": "Parity Demo",
        "description": "Manifest used for schema and Rust parity checks.",
        "entrypoint": {
            "crate": "tixology-plugin-parity",
            "symbol": "register_plugin",
            "execution_mode": "in_process"
        },
        "platforms": ["macos", "linux"],
        "capabilities": ["harness.execute", "lifecycle.health"],
        "permissions": {
            "filesystem": "workspace_read",
            "network": "none",
            "process_exec": false,
            "env_read": ["HOME"],
            "secret_scopes": ["secret://plugins/parity-demo"]
        },
        "config": {
            "section": "plugins.settings.parity-demo",
            "required_keys": ["mode"],
            "optional_keys": ["timeout_seconds"],
            "secret_refs": [
                {
                    "config_key": "api_key_ref",
                    "required": false,
                    "default_ref": "secret://plugins/parity-demo/api-key"
                }
            ],
            "schema_path": "schema.json"
        },
        "lifecycle": {
            "preflight_timeout_seconds": 15,
            "shutdown_timeout_seconds": 10,
            "supports_replay_idempotency": true,
            "supports_health_check": true
        },
        "skill_path": "SKILL.md",
        "mappings_dir": "mappings",
        "conformance_dir": "conformance",
        "ontology_capabilities": ["tx:unifiedPluginArchitectureSdk"]
    })
}

fn schema_doc() -> Value {
    serde_json::from_str(PLUGIN_MANIFEST_SCHEMA_JSON).unwrap()
}

#[test]
fn b7_explicit_null_optional_string_paths_rejected_in_rust() {
    for field in ["skill_path", "mappings_dir", "conformance_dir"] {
        let mut doc = valid_manifest_json();
        doc[field] = Value::Null;
        assert!(
            parse_manifest_json(&doc.to_string()).is_err(),
            "explicit null for '{field}' must be rejected"
        );
    }

    let mut doc = valid_manifest_json();
    doc["config"]["schema_path"] = Value::Null;
    assert!(
        parse_manifest_json(&doc.to_string()).is_err(),
        "explicit null for 'config.schema_path' must be rejected"
    );

    let mut doc = valid_manifest_json();
    doc["config"]["secret_refs"][0]["default_ref"] = Value::Null;
    assert!(
        parse_manifest_json(&doc.to_string()).is_err(),
        "explicit null for 'default_ref' must be rejected"
    );

    // Omitting optional fields still succeeds.
    let mut omitted = valid_manifest_json();
    let obj = omitted.as_object_mut().unwrap();
    obj.remove("skill_path");
    obj.remove("mappings_dir");
    obj.remove("conformance_dir");
    omitted["config"]
        .as_object_mut()
        .unwrap()
        .remove("schema_path");
    omitted["config"]["secret_refs"][0]
        .as_object_mut()
        .unwrap()
        .remove("default_ref");
    parse_manifest_json(&omitted.to_string()).expect("omitted optional fields must succeed");
}

#[test]
fn b7_secret_ref_length_and_segment_limits_match_schema() {
    let schema = schema_doc();
    let max_len = schema["$defs"]["secretRef"]["maxLength"].as_u64().unwrap() as usize;
    assert_eq!(max_len, 256);

    let pat = schema["$defs"]["secretRef"]["pattern"].as_str().unwrap();
    assert!(
        pat.contains("\\.\\."),
        "secretRef schema pattern must reject '..' segments: {pat}"
    );

    let exact_256 = format!("secret://{}", "a".repeat(256 - "secret://".len()));
    assert_eq!(exact_256.len(), 256);
    assert!(SecretRef::parse(&exact_256).is_ok());

    let over_256 = format!("secret://{}", "a".repeat(257 - "secret://".len()));
    assert_eq!(over_256.len(), 257);
    assert!(
        SecretRef::parse(&over_256).is_err(),
        "secret_ref > 256 chars must be rejected"
    );

    for bad in [
        "secret://",
        "secret://.",
        "secret://..",
        "secret://a/../b",
        "secret://a/./b",
        "secret://a//b",
    ] {
        assert!(
            SecretRef::parse(bad).is_err(),
            "bad secret_ref '{bad}' must be rejected"
        );
    }

    // Valid dot-containing non-traversal segments remain allowed.
    for ok in ["secret://a", "secret://a.b/c..d/e_f-g"] {
        assert!(
            SecretRef::parse(ok).is_ok(),
            "valid secret_ref '{ok}' must be accepted"
        );
    }
}

#[test]
fn b7_semver_whitespace_config_paths_roots_timeouts_and_kind_rules_match() {
    let schema = schema_doc();

    // SemVer pattern rejects 1.0.0-a..b in both Rust and schema definition.
    let semver_pat = schema["properties"]["version"]["pattern"].as_str().unwrap();
    assert!(
        !semver_pat.contains("[0-9A-Za-z.-]+"),
        "SemVer pattern must disallow empty dot segments like a..b: {semver_pat}"
    );
    for bad_ver in ["1.0.0-a..b", "1.0.0-.a", "1.0.0-a.", "01.0.0", "1.0.0+a..b"] {
        let mut doc = valid_manifest_json();
        doc["version"] = json!(bad_ver);
        assert!(
            parse_manifest_json(&doc.to_string()).is_err(),
            "bad SemVer '{bad_ver}' must be rejected"
        );
    }
    for ok_ver in [
        "1.0.0",
        "1.2.3-alpha.1",
        "1.2.3+build.45",
        "1.2.3-rc.1+sha.ab",
    ] {
        let mut doc = valid_manifest_json();
        doc["version"] = json!(ok_ver);
        assert!(
            parse_manifest_json(&doc.to_string()).is_ok(),
            "valid SemVer '{ok_ver}' must be accepted"
        );
    }

    // Whitespace-only display_name/description/symbol rejected by both schema and Rust.
    assert_eq!(schema["properties"]["display_name"]["pattern"], "\\S");
    assert_eq!(schema["properties"]["description"]["pattern"], "\\S");
    assert_eq!(
        schema["properties"]["entrypoint"]["properties"]["symbol"]["pattern"],
        "\\S"
    );
    let mut ws = valid_manifest_json();
    ws["display_name"] = json!("   \t  ");
    assert!(parse_manifest_json(&ws.to_string()).is_err());

    // Config key pattern rejects a..b and trailing dots, and config.section constrains roots.
    let cfg_key_ref = schema["$defs"]["configPath"]["pattern"].as_str().unwrap();
    assert!(!cfg_key_ref.contains("[a-z0-9_.-]"), "{cfg_key_ref}");
    assert_eq!(
        schema["properties"]["config"]["properties"]["required_keys"]["items"]["$ref"],
        "#/$defs/configPath"
    );
    assert_eq!(
        schema["properties"]["config"]["properties"]["optional_keys"]["items"]["$ref"],
        "#/$defs/configPath"
    );
    assert_eq!(
        schema["$defs"]["secretRefBinding"]["properties"]["config_key"]["$ref"],
        "#/$defs/configPath"
    );
    let section_pat = schema["properties"]["config"]["properties"]["section"]["pattern"]
        .as_str()
        .unwrap();
    for root in [
        "agents",
        "placement",
        "clouds",
        "sandboxes",
        "listeners",
        "plugins",
        "pool",
        "search",
    ] {
        assert!(
            section_pat.contains(root),
            "config.section pattern missing root '{root}': {section_pat}"
        );
    }
    for bad_section in ["unknown.root", "plugins..a", "plugins.a.", "plugins_other"] {
        let mut doc = valid_manifest_json();
        doc["config"]["section"] = json!(bad_section);
        assert!(
            parse_manifest_json(&doc.to_string()).is_err(),
            "bad config.section '{bad_section}' must be rejected"
        );
    }
    for bad_key in ["a..b", "a.", ".a"] {
        let mut doc = valid_manifest_json();
        doc["config"]["optional_keys"] = json!([bad_key]);
        assert!(
            parse_manifest_json(&doc.to_string()).is_err(),
            "bad config key '{bad_key}' must be rejected"
        );
    }

    // Floating-point timeout 10.0 rejected consistently.
    assert_eq!(
        schema["properties"]["lifecycle"]["properties"]["preflight_timeout_seconds"]["type"],
        "integer"
    );
    assert_eq!(
        schema["properties"]["lifecycle"]["properties"]["shutdown_timeout_seconds"]["type"],
        "integer"
    );
    let mut float_timeout = valid_manifest_json();
    float_timeout["lifecycle"]["preflight_timeout_seconds"] = json!(10.0);
    assert!(
        parse_manifest_json(&float_timeout.to_string()).is_err(),
        "float timeout 10.0 must be rejected"
    );

    // if/then capability rules present for all 4 kinds in schema.json and match Rust.
    let all_of = schema["allOf"]
        .as_array()
        .expect("schema.json must include allOf if/then capability rules");
    assert_eq!(all_of.len(), 4);
    for (kind, required_prefix, foreign_cap) in [
        ("harness", "harness.execute", "cloud.provision"),
        ("cloud", "cloud.provision", "sandbox.exec"),
        ("sandbox", "sandbox.exec", "bridge.ingest"),
        ("bridge", "bridge.ingest", "harness.execute"),
    ] {
        assert!(
            all_of
                .iter()
                .any(|entry| entry["if"]["properties"]["kind"]["const"] == kind),
            "missing if/then capability rule for kind '{kind}'"
        );
        let mut wrong_cap = valid_manifest_json();
        wrong_cap["kind"] = json!(kind);
        wrong_cap["capabilities"] = json!([required_prefix, foreign_cap]);
        assert!(
            parse_manifest_json(&wrong_cap.to_string()).is_err(),
            "kind '{kind}' must reject foreign capability '{foreign_cap}'"
        );
    }

    // Schema $comment documents Rust-only invariants.
    let comment = schema["$comment"]
        .as_str()
        .expect("schema.json must document Rust-only invariants in $comment");
    assert!(comment.contains("required_keys") && comment.contains("optional_keys"));
}
