//! Canonical Rust type contract metadata for `schemas/plugin-manifest/v1/schema.json`.
//!
//! Unit tests in this module verify every object's properties, required keys,
//! and enum variants directly against `serde_json` serialization and
//! deserialization of the `#[serde(deny_unknown_fields)]` Rust types in `manifest.rs`.

use tixology_config_core::schema_contract::{
    SchemaConstContract, SchemaEnumContract, SchemaObjectContract, SchemaTypeContract,
};

use crate::SUPPORTED_MANIFEST_SCHEMA_VERSION;

pub const PLUGIN_MANIFEST_OBJECTS: &[SchemaObjectContract] = &[
    SchemaObjectContract {
        path: "",
        properties: &[
            "schema_version",
            "id",
            "kind",
            "version",
            "display_name",
            "description",
            "entrypoint",
            "platforms",
            "capabilities",
            "permissions",
            "config",
            "lifecycle",
            "skill_path",
            "mappings_dir",
            "conformance_dir",
            "ontology_capabilities",
        ],
        required: &[
            "schema_version",
            "id",
            "kind",
            "version",
            "display_name",
            "description",
            "entrypoint",
            "platforms",
            "capabilities",
            "permissions",
            "config",
            "lifecycle",
        ],
    },
    SchemaObjectContract {
        path: "entrypoint",
        properties: &["crate", "symbol", "execution_mode"],
        required: &["crate", "symbol", "execution_mode"],
    },
    SchemaObjectContract {
        path: "permissions",
        properties: &[
            "filesystem",
            "network",
            "process_exec",
            "env_read",
            "secret_scopes",
        ],
        required: &[
            "filesystem",
            "network",
            "process_exec",
            "env_read",
            "secret_scopes",
        ],
    },
    SchemaObjectContract {
        path: "config",
        properties: &[
            "section",
            "required_keys",
            "optional_keys",
            "secret_refs",
            "schema_path",
        ],
        required: &["section", "required_keys", "optional_keys", "secret_refs"],
    },
    SchemaObjectContract {
        path: "config.secret_refs[]",
        properties: &["config_key", "required", "default_ref"],
        required: &["config_key", "required"],
    },
    SchemaObjectContract {
        path: "lifecycle",
        properties: &[
            "preflight_timeout_seconds",
            "shutdown_timeout_seconds",
            "supports_replay_idempotency",
            "supports_health_check",
        ],
        required: &[
            "preflight_timeout_seconds",
            "shutdown_timeout_seconds",
            "supports_replay_idempotency",
            "supports_health_check",
        ],
    },
];

pub const PLUGIN_MANIFEST_ENUMS: &[SchemaEnumContract] = &[
    SchemaEnumContract {
        name: "kind",
        values: &["harness", "cloud", "sandbox", "bridge"],
    },
    SchemaEnumContract {
        name: "entrypoint.execution_mode",
        values: &["in_process", "subprocess", "wasm"],
    },
    SchemaEnumContract {
        name: "platforms[]",
        values: &["macos", "linux", "windows", "wasm32"],
    },
    SchemaEnumContract {
        name: "permissions.filesystem",
        values: &["none", "workspace_read", "workspace_write", "host_scoped"],
    },
    SchemaEnumContract {
        name: "permissions.network",
        values: &["none", "loopback", "outbound"],
    },
];

pub const PLUGIN_MANIFEST_CONSTS: &[SchemaConstContract] = &[SchemaConstContract {
    path: "schema_version",
    value: SUPPORTED_MANIFEST_SCHEMA_VERSION as u64,
}];

pub const PLUGIN_MANIFEST_TYPES: &[SchemaTypeContract] = &[
    SchemaTypeContract {
        path: "id",
        json_type: "string",
        minimum: None,
        maximum: None,
    },
    SchemaTypeContract {
        path: "version",
        json_type: "string",
        minimum: None,
        maximum: None,
    },
    SchemaTypeContract {
        path: "permissions.process_exec",
        json_type: "boolean",
        minimum: None,
        maximum: None,
    },
    SchemaTypeContract {
        path: "config.secret_refs[].required",
        json_type: "boolean",
        minimum: None,
        maximum: None,
    },
    SchemaTypeContract {
        path: "lifecycle.preflight_timeout_seconds",
        json_type: "integer",
        minimum: Some(1),
        maximum: Some(300),
    },
    SchemaTypeContract {
        path: "lifecycle.shutdown_timeout_seconds",
        json_type: "integer",
        minimum: Some(1),
        maximum: Some(300),
    },
    SchemaTypeContract {
        path: "lifecycle.supports_replay_idempotency",
        json_type: "boolean",
        minimum: None,
        maximum: None,
    },
    SchemaTypeContract {
        path: "lifecycle.supports_health_check",
        json_type: "boolean",
        minimum: None,
        maximum: None,
    },
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::Value;

    use super::*;
    use crate::manifest::{
        ExecutionMode, FilesystemPermission, NetworkPermission, PluginConfigBinding,
        PluginEntrypoint, PluginKind, PluginLifecycle, PluginManifest, PluginPermissions,
        PluginPlatform, SecretRefBinding,
    };

    fn populated_manifest() -> PluginManifest {
        PluginManifest {
            schema_version: SUPPORTED_MANIFEST_SCHEMA_VERSION,
            id: "demo".into(),
            kind: PluginKind::Harness,
            version: "0.1.0".into(),
            display_name: "Demo".into(),
            description: "Demo manifest".into(),
            entrypoint: PluginEntrypoint {
                crate_name: "tixology-plugin-demo".into(),
                symbol: "register_demo".into(),
                execution_mode: ExecutionMode::InProcess,
            },
            platforms: vec![PluginPlatform::Macos],
            capabilities: vec!["harness.execute".into()],
            permissions: PluginPermissions {
                filesystem: FilesystemPermission::WorkspaceRead,
                network: NetworkPermission::None,
                process_exec: false,
                env_read: vec!["HOME".into()],
                secret_scopes: vec!["secret://plugins/demo".into()],
            },
            config: PluginConfigBinding {
                section: "plugins.settings.demo".into(),
                required_keys: vec!["mode".into()],
                optional_keys: vec![],
                secret_refs: vec![SecretRefBinding {
                    config_key: "token_ref".into(),
                    required: false,
                    default_ref: Some("secret://plugins/demo/token".into()),
                }],
                schema_path: Some("schema.json".into()),
            },
            lifecycle: PluginLifecycle {
                preflight_timeout_seconds: 10,
                shutdown_timeout_seconds: 5,
                supports_replay_idempotency: true,
                supports_health_check: true,
            },
            skill_path: Some("SKILL.md".into()),
            mappings_dir: Some("mappings".into()),
            conformance_dir: Some("conformance".into()),
            ontology_capabilities: vec!["tx:demoCap".into()],
        }
    }

    fn value_at<'a>(root: &'a Value, path: &str) -> &'a Value {
        if path.is_empty() {
            return root;
        }
        let mut cur = root;
        for seg in path.split('.') {
            if let Some(array_key) = seg.strip_suffix("[]") {
                cur = cur
                    .get(array_key)
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .first()
                    .unwrap();
            } else {
                cur = cur.get(seg).unwrap();
            }
        }
        cur
    }

    #[test]
    fn plugin_manifest_contract_matches_serde_struct_fields_and_enums() {
        let populated = populated_manifest();
        let json = serde_json::to_value(&populated).unwrap();
        let decoded: PluginManifest = serde_json::from_value(json.clone()).unwrap();
        assert_eq!(decoded, populated);

        for obj in PLUGIN_MANIFEST_OBJECTS {
            let actual_keys: BTreeSet<&str> = value_at(&json, obj.path)
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            let contract_keys: BTreeSet<&str> = obj.properties.iter().copied().collect();
            assert_eq!(
                actual_keys, contract_keys,
                "field mismatch between Rust struct and contract at '{}'",
                obj.path
            );

            // Adding an unknown field must be rejected by #[serde(deny_unknown_fields)].
            let mut mutated = json.clone();
            let target = if obj.path.is_empty() {
                mutated.as_object_mut().unwrap()
            } else {
                let mut cur = &mut mutated;
                for seg in obj.path.split('.') {
                    if let Some(array_key) = seg.strip_suffix("[]") {
                        cur = cur
                            .get_mut(array_key)
                            .unwrap()
                            .as_array_mut()
                            .unwrap()
                            .first_mut()
                            .unwrap();
                    } else {
                        cur = cur.get_mut(seg).unwrap();
                    }
                }
                cur.as_object_mut().unwrap()
            };
            target.insert("__contract_unknown_field__".into(), Value::Bool(true));
            assert!(
                serde_json::from_value::<PluginManifest>(mutated).is_err(),
                "expected unknown field rejection at '{}'",
                obj.path
            );

            // Removing each required key must be rejected by serde.
            for req in obj.required {
                let mut missing = json.clone();
                let target = if obj.path.is_empty() {
                    missing.as_object_mut().unwrap()
                } else {
                    let mut cur = &mut missing;
                    for seg in obj.path.split('.') {
                        if let Some(array_key) = seg.strip_suffix("[]") {
                            cur = cur
                                .get_mut(array_key)
                                .unwrap()
                                .as_array_mut()
                                .unwrap()
                                .first_mut()
                                .unwrap();
                        } else {
                            cur = cur.get_mut(seg).unwrap();
                        }
                    }
                    cur.as_object_mut().unwrap()
                };
                target.remove(*req);
                assert!(
                    serde_json::from_value::<PluginManifest>(missing).is_err(),
                    "expected missing required field '{req}' rejection at '{}'",
                    obj.path
                );
            }
        }

        // Verify every enum variant exhaustively so adding a Rust variant fails to compile
        // until it is added to PLUGIN_MANIFEST_ENUMS.
        let kind_str = |k: PluginKind| match k {
            PluginKind::Harness => "harness",
            PluginKind::Cloud => "cloud",
            PluginKind::Sandbox => "sandbox",
            PluginKind::Bridge => "bridge",
        };
        let exec_str = |m: ExecutionMode| match m {
            ExecutionMode::InProcess => "in_process",
            ExecutionMode::Subprocess => "subprocess",
            ExecutionMode::Wasm => "wasm",
        };
        let plat_str = |p: PluginPlatform| match p {
            PluginPlatform::Macos => "macos",
            PluginPlatform::Linux => "linux",
            PluginPlatform::Windows => "windows",
            PluginPlatform::Wasm32 => "wasm32",
        };
        let fs_str = |f: FilesystemPermission| match f {
            FilesystemPermission::None => "none",
            FilesystemPermission::WorkspaceRead => "workspace_read",
            FilesystemPermission::WorkspaceWrite => "workspace_write",
            FilesystemPermission::HostScoped => "host_scoped",
        };
        let net_str = |n: NetworkPermission| match n {
            NetworkPermission::None => "none",
            NetworkPermission::Loopback => "loopback",
            NetworkPermission::Outbound => "outbound",
        };
        for e in PLUGIN_MANIFEST_ENUMS {
            let mut seen = BTreeSet::new();
            for val in e.values {
                let v = Value::String((*val).into());
                match e.name {
                    "kind" => {
                        let parsed: PluginKind = serde_json::from_value(v).unwrap();
                        assert_eq!(kind_str(parsed), *val);
                        assert_eq!(parsed.as_str(), *val);
                    }
                    "entrypoint.execution_mode" => {
                        let parsed: ExecutionMode = serde_json::from_value(v).unwrap();
                        assert_eq!(exec_str(parsed), *val);
                    }
                    "platforms[]" => {
                        let parsed: PluginPlatform = serde_json::from_value(v).unwrap();
                        assert_eq!(plat_str(parsed), *val);
                        assert_eq!(parsed.as_str(), *val);
                    }
                    "permissions.filesystem" => {
                        let parsed: FilesystemPermission = serde_json::from_value(v).unwrap();
                        assert_eq!(fs_str(parsed), *val);
                    }
                    "permissions.network" => {
                        let parsed: NetworkPermission = serde_json::from_value(v).unwrap();
                        assert_eq!(net_str(parsed), *val);
                    }
                    other => panic!("unhandled enum contract {other}"),
                }
                seen.insert(*val);
            }
            let expected: BTreeSet<&str> = match e.name {
                "kind" => [
                    PluginKind::Harness,
                    PluginKind::Cloud,
                    PluginKind::Sandbox,
                    PluginKind::Bridge,
                ]
                .into_iter()
                .map(kind_str)
                .collect(),
                "entrypoint.execution_mode" => [
                    ExecutionMode::InProcess,
                    ExecutionMode::Subprocess,
                    ExecutionMode::Wasm,
                ]
                .into_iter()
                .map(exec_str)
                .collect(),
                "platforms[]" => [
                    PluginPlatform::Macos,
                    PluginPlatform::Linux,
                    PluginPlatform::Windows,
                    PluginPlatform::Wasm32,
                ]
                .into_iter()
                .map(plat_str)
                .collect(),
                "permissions.filesystem" => [
                    FilesystemPermission::None,
                    FilesystemPermission::WorkspaceRead,
                    FilesystemPermission::WorkspaceWrite,
                    FilesystemPermission::HostScoped,
                ]
                .into_iter()
                .map(fs_str)
                .collect(),
                "permissions.network" => [
                    NetworkPermission::None,
                    NetworkPermission::Loopback,
                    NetworkPermission::Outbound,
                ]
                .into_iter()
                .map(net_str)
                .collect(),
                other => panic!("unhandled enum contract {other}"),
            };
            assert_eq!(seen, expected, "enum contract mismatch for {}", e.name);
        }
    }
}
