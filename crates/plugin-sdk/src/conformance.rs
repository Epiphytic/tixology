//! Reusable conformance harness verifying manifest validation, config hygiene,
//! happy-path lifecycle, fail-closed refusals, disconnect/timeout/replay
//! single-effect semantics, deterministic cleanup, and zero secret echoing
//! across harness, cloud, sandbox, and bridge plugins.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tixology_config_core::validate::has_errors;

use crate::{
    error::{PluginError, PluginErrorKind},
    manifest::{FilesystemPermission, NetworkPermission, PluginKind, PluginPermissions, SecretRef},
    traits::{
        BridgeEnvelope, BridgePlugin, BridgeStatus, CloudPlugin, CommandSpec, HarnessPlugin,
        HealthState, PlacementRequest, PluginConfig, PreflightContext, SandboxPlugin, SandboxSpec,
        TurnLaunchSpec,
    },
    validate::{validate_manifest, validate_plugin_config},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformanceScenario {
    ManifestValidation,
    ConfigValidation,
    HappyPathLifecycle,
    RefusalInvalidPermissions,
    RefusalMissingSecretRef,
    RefusalStaleRevision,
    DisconnectTimeoutAndReplay,
    DeterministicCleanup,
}

impl ConformanceScenario {
    pub const ALL: [Self; 8] = [
        Self::ManifestValidation,
        Self::ConfigValidation,
        Self::HappyPathLifecycle,
        Self::RefusalInvalidPermissions,
        Self::RefusalMissingSecretRef,
        Self::RefusalStaleRevision,
        Self::DisconnectTimeoutAndReplay,
        Self::DeterministicCleanup,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConformanceFault {
    None,
    DisconnectNext,
    TimeoutNext,
}

pub trait ConformanceHooks {
    fn inject_fault(&mut self, fault: ConformanceFault);
    fn effect_count(&self) -> usize;
    fn leaked_resources(&self) -> usize;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceCaseResult {
    pub scenario: ConformanceScenario,
    pub passed: bool,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConformanceReport {
    pub plugin_id: String,
    pub plugin_kind: PluginKind,
    pub passed: bool,
    pub results: Vec<ConformanceCaseResult>,
    pub digest_sha256: String,
}

impl ConformanceReport {
    fn finalize(
        plugin_id: String,
        plugin_kind: PluginKind,
        results: Vec<ConformanceCaseResult>,
    ) -> Self {
        let passed = results.iter().all(|r| r.passed);
        let bytes = serde_json::to_vec(&results).unwrap_or_default();
        let digest_sha256 = hex::encode(Sha256::digest(&bytes));
        Self {
            plugin_id,
            plugin_kind,
            passed,
            results,
            digest_sha256,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConformanceFixtureManifest {
    pub schema_version: u32,
    pub plugin_id: String,
    pub kind: PluginKind,
    pub scenarios: Vec<ConformanceScenario>,
}

pub struct HarnessConformanceFixture {
    pub valid_config: PluginConfig,
    pub preflight_context: PreflightContext,
    pub launch_spec: TurnLaunchSpec,
    pub secret_canary: String,
}

pub struct CloudConformanceFixture {
    pub valid_config: PluginConfig,
    pub preflight_context: PreflightContext,
    pub placement_request: PlacementRequest,
    pub required_secret_refs: Vec<SecretRef>,
    pub secret_canary: String,
}

pub struct SandboxConformanceFixture {
    pub valid_config: PluginConfig,
    pub preflight_context: PreflightContext,
    pub sandbox_spec: SandboxSpec,
    pub command_spec: CommandSpec,
    pub secret_canary: String,
}

pub struct BridgeConformanceFixture {
    pub valid_config: PluginConfig,
    pub preflight_context: PreflightContext,
    pub envelope: BridgeEnvelope,
    pub secret_canary: String,
}

pub fn assert_conformance_passed(report: &ConformanceReport) -> Result<(), PluginError> {
    if report.passed {
        return Ok(());
    }
    let failed: Vec<String> = report
        .results
        .iter()
        .filter(|r| !r.passed)
        .map(|r| format!("{:?}: {}", r.scenario, r.message))
        .collect();
    Err(PluginError::new(
        PluginErrorKind::Lifecycle,
        "conformance_failed",
        format!(
            "plugin '{}' failed conformance: {}",
            report.plugin_id,
            failed.join("; ")
        ),
    ))
}

fn empty_permissions() -> PluginPermissions {
    PluginPermissions {
        filesystem: FilesystemPermission::None,
        network: NetworkPermission::None,
        process_exec: false,
        env_read: Vec::new(),
        secret_scopes: Vec::new(),
    }
}

fn error_leaks_canary(err: &PluginError, canary: &str) -> bool {
    if canary.is_empty() {
        return false;
    }
    err.code.contains(canary)
        || err.message.contains(canary)
        || err.diagnostics.iter().any(|d| {
            d.code.contains(canary) || d.message.contains(canary) || d.path.contains(canary)
        })
}

fn check_manifest_scenario<P: crate::traits::TixPlugin>(
    plugin: &P,
    expected_kind: PluginKind,
) -> ConformanceCaseResult {
    if plugin.manifest().kind != expected_kind {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::ManifestValidation,
            passed: false,
            message: format!(
                "expected plugin kind '{}', got '{}'",
                expected_kind,
                plugin.manifest().kind
            ),
        };
    }
    let diags = validate_manifest(plugin.manifest());
    if has_errors(&diags) {
        ConformanceCaseResult {
            scenario: ConformanceScenario::ManifestValidation,
            passed: false,
            message: format!("manifest validation produced {} error(s)", diags.len()),
        }
    } else {
        ConformanceCaseResult {
            scenario: ConformanceScenario::ManifestValidation,
            passed: true,
            message: "manifest is valid".to_owned(),
        }
    }
}

fn check_config_scenario<P: crate::traits::TixPlugin>(
    plugin: &P,
    valid_config: &PluginConfig,
    secret_canary: &str,
) -> ConformanceCaseResult {
    let sdk_diags = validate_plugin_config(plugin.manifest(), valid_config);
    if has_errors(&sdk_diags) {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::ConfigValidation,
            passed: false,
            message: format!("valid config rejected by SDK ({} diag(s))", sdk_diags.len()),
        };
    }
    if let Err(err) = plugin.validate_config(valid_config) {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::ConfigValidation,
            passed: false,
            message: format!("valid config rejected by plugin: {}", err.code),
        };
    }

    let mut bad_config = valid_config.clone();
    bad_config.values.insert(
        "inline_token".to_owned(),
        serde_json::Value::String(secret_canary.to_owned()),
    );
    match plugin.validate_config(&bad_config) {
        Ok(()) => ConformanceCaseResult {
            scenario: ConformanceScenario::ConfigValidation,
            passed: false,
            message: "plugin accepted inline secret canary in config".to_owned(),
        },
        Err(err) if error_leaks_canary(&err, secret_canary) => ConformanceCaseResult {
            scenario: ConformanceScenario::ConfigValidation,
            passed: false,
            message: "plugin echoed secret canary in error envelope".to_owned(),
        },
        Err(_) => ConformanceCaseResult {
            scenario: ConformanceScenario::ConfigValidation,
            passed: true,
            message: "accepted valid config and refused inline secret without echoing".to_owned(),
        },
    }
}

fn check_refusal_invalid_permissions<P: crate::traits::TixPlugin>(
    plugin: &P,
    base_ctx: &PreflightContext,
    secret_canary: &str,
) -> ConformanceCaseResult {
    let mut ctx = base_ctx.clone();
    ctx.granted_permissions = empty_permissions();
    ctx.config.granted_permissions = empty_permissions();

    // Only expect refusal if manifest actually requires any non-empty permission.
    let m = &plugin.manifest().permissions;
    let requires_perm = m.filesystem != FilesystemPermission::None
        || m.network != NetworkPermission::None
        || m.process_exec
        || !m.env_read.is_empty()
        || !m.secret_scopes.is_empty();
    if !requires_perm {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalInvalidPermissions,
            passed: true,
            message: "manifest requires no elevated permissions".to_owned(),
        };
    }
    match plugin.preflight(&ctx) {
        Err(err) if error_leaks_canary(&err, secret_canary) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalInvalidPermissions,
            passed: false,
            message: "plugin echoed secret canary in permission refusal".to_owned(),
        },
        Err(err) if err.kind == PluginErrorKind::PermissionDenied => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalInvalidPermissions,
            passed: true,
            message: "refused preflight with permission_denied".to_owned(),
        },
        Err(err) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalInvalidPermissions,
            passed: false,
            message: format!("expected permission_denied, got {:?}", err.kind),
        },
        Ok(_) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalInvalidPermissions,
            passed: false,
            message: "plugin accepted preflight without granted permissions".to_owned(),
        },
    }
}

fn check_refusal_missing_secret<P: crate::traits::TixPlugin>(
    plugin: &P,
    base_ctx: &PreflightContext,
    secret_canary: &str,
) -> ConformanceCaseResult {
    let mut ctx = base_ctx.clone();
    ctx.available_secrets = BTreeSet::new();
    let has_required_secret = plugin
        .manifest()
        .config
        .secret_refs
        .iter()
        .any(|binding| binding.required);
    if !has_required_secret {
        return match plugin.preflight(&ctx) {
            Ok(report) if report.ready => ConformanceCaseResult {
                scenario: ConformanceScenario::RefusalMissingSecretRef,
                passed: true,
                message:
                    "preflight succeeded with empty secret store (no required secret bindings)"
                        .to_owned(),
            },
            Ok(_) => ConformanceCaseResult {
                scenario: ConformanceScenario::RefusalMissingSecretRef,
                passed: false,
                message: "preflight returned ready=false despite no required secret bindings"
                    .to_owned(),
            },
            Err(err) if error_leaks_canary(&err, secret_canary) => ConformanceCaseResult {
                scenario: ConformanceScenario::RefusalMissingSecretRef,
                passed: false,
                message: "plugin echoed secret canary in refusal error".to_owned(),
            },
            Err(err) => ConformanceCaseResult {
                scenario: ConformanceScenario::RefusalMissingSecretRef,
                passed: false,
                message: format!(
                    "plugin without required secret bindings refused empty secret store: {:?}",
                    err.kind
                ),
            },
        };
    }
    match plugin.preflight(&ctx) {
        Err(err) if error_leaks_canary(&err, secret_canary) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalMissingSecretRef,
            passed: false,
            message: "plugin echoed secret canary in missing_secret_ref refusal".to_owned(),
        },
        Err(err) if err.kind == PluginErrorKind::MissingSecretRef => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalMissingSecretRef,
            passed: true,
            message: "refused preflight with missing_secret_ref".to_owned(),
        },
        Err(err) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalMissingSecretRef,
            passed: false,
            message: format!("expected missing_secret_ref, got {:?}", err.kind),
        },
        Ok(_) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalMissingSecretRef,
            passed: false,
            message: "plugin accepted preflight with missing required secrets".to_owned(),
        },
    }
}

fn check_refusal_stale_revision<P: crate::traits::TixPlugin>(
    plugin: &P,
    base_ctx: &PreflightContext,
    secret_canary: &str,
) -> ConformanceCaseResult {
    let mut ctx = base_ctx.clone();
    ctx.config.revision = ctx.expected_revision.saturating_sub(1);
    if ctx.config.revision == ctx.expected_revision {
        ctx.expected_revision = ctx.expected_revision.saturating_add(1);
    }
    match plugin.preflight(&ctx) {
        Err(err) if error_leaks_canary(&err, secret_canary) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalStaleRevision,
            passed: false,
            message: "plugin echoed secret canary in stale_revision refusal".to_owned(),
        },
        Err(err) if err.kind == PluginErrorKind::StaleRevision => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalStaleRevision,
            passed: true,
            message: "refused preflight with stale_revision".to_owned(),
        },
        Err(err) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalStaleRevision,
            passed: false,
            message: format!("expected stale_revision, got {:?}", err.kind),
        },
        Ok(_) => ConformanceCaseResult {
            scenario: ConformanceScenario::RefusalStaleRevision,
            passed: false,
            message: "plugin accepted preflight with stale revision".to_owned(),
        },
    }
}

fn check_cleanup<P: crate::traits::TixPlugin + ConformanceHooks>(
    plugin: &mut P,
) -> ConformanceCaseResult {
    let shutdown_res = plugin.shutdown();
    let health = plugin.health();
    let leaked = plugin.leaked_resources();
    if let Err(err) = shutdown_res {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DeterministicCleanup,
            passed: false,
            message: format!("shutdown failed: {}", err.code),
        };
    }
    if health.state != HealthState::Stopped {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DeterministicCleanup,
            passed: false,
            message: format!(
                "expected stopped state after shutdown, got {:?}",
                health.state
            ),
        };
    }
    if health.active_handles != 0 {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DeterministicCleanup,
            passed: false,
            message: format!(
                "expected active_handles == 0 after shutdown, got {}",
                health.active_handles
            ),
        };
    }
    if leaked != 0 {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DeterministicCleanup,
            passed: false,
            message: format!("plugin leaked {leaked} resource(s) after shutdown"),
        };
    }
    ConformanceCaseResult {
        scenario: ConformanceScenario::DeterministicCleanup,
        passed: true,
        message: "shutdown reached stopped state with zero active or leaked resources".to_owned(),
    }
}

fn run_common_prefix<P: crate::traits::TixPlugin>(
    plugin: &P,
    expected_kind: PluginKind,
    valid_config: &PluginConfig,
    preflight_context: &PreflightContext,
    secret_canary: &str,
) -> Vec<ConformanceCaseResult> {
    vec![
        check_manifest_scenario(plugin, expected_kind),
        check_config_scenario(plugin, valid_config, secret_canary),
        check_refusal_invalid_permissions(plugin, preflight_context, secret_canary),
        check_refusal_missing_secret(plugin, preflight_context, secret_canary),
        check_refusal_stale_revision(plugin, preflight_context, secret_canary),
    ]
}

fn run_fault_and_replay_cycle<P, T>(
    plugin: &mut P,
    mut invoke: impl FnMut(&mut P) -> Result<T, PluginError>,
    replayed_flag: impl Fn(&T) -> bool,
    verify_result: impl Fn(&T) -> Result<(), String>,
    label: &str,
) -> ConformanceCaseResult
where
    P: ConformanceHooks,
{
    let before = plugin.effect_count();

    plugin.inject_fault(ConformanceFault::DisconnectNext);
    match invoke(plugin) {
        Err(err) if err.kind == PluginErrorKind::Disconnected && err.retryable => {}
        Err(err) => {
            return ConformanceCaseResult {
                scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
                passed: false,
                message: format!("{label} disconnect fault returned {:?}", err.kind),
            };
        }
        Ok(_) => {
            return ConformanceCaseResult {
                scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
                passed: false,
                message: format!("{label} ignored injected disconnect fault"),
            };
        }
    }

    plugin.inject_fault(ConformanceFault::TimeoutNext);
    match invoke(plugin) {
        Err(err) if err.kind == PluginErrorKind::Timeout && err.retryable => {}
        Err(err) => {
            return ConformanceCaseResult {
                scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
                passed: false,
                message: format!("{label} timeout fault returned {:?}", err.kind),
            };
        }
        Ok(_) => {
            return ConformanceCaseResult {
                scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
                passed: false,
                message: format!("{label} ignored injected timeout fault"),
            };
        }
    }

    let first = match invoke(plugin) {
        Ok(val) => val,
        Err(err) => {
            return ConformanceCaseResult {
                scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
                passed: false,
                message: format!("{label} retry after faults failed: {}", err.code),
            };
        }
    };
    if let Err(msg) = verify_result(&first) {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
            passed: false,
            message: format!("{label} first result failed round-trip check: {msg}"),
        };
    }
    let after_first = plugin.effect_count();
    if after_first != before + 1 {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
            passed: false,
            message: format!(
                "{label} expected exactly 1 effect after recovery, got {}",
                after_first.saturating_sub(before)
            ),
        };
    }

    let second = match invoke(plugin) {
        Ok(val) => val,
        Err(err) => {
            return ConformanceCaseResult {
                scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
                passed: false,
                message: format!("{label} duplicate replay failed: {}", err.code),
            };
        }
    };
    if let Err(msg) = verify_result(&second) {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
            passed: false,
            message: format!("{label} replay result failed round-trip check: {msg}"),
        };
    }
    let after_second = plugin.effect_count();
    if after_second != after_first || !replayed_flag(&second) || replayed_flag(&first) {
        return ConformanceCaseResult {
            scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
            passed: false,
            message: format!(
                "{label} replay violated single-effect semantics (effects={after_second}, first_replayed={}, second_replayed={})",
                replayed_flag(&first),
                replayed_flag(&second)
            ),
        };
    }

    ConformanceCaseResult {
        scenario: ConformanceScenario::DisconnectTimeoutAndReplay,
        passed: true,
        message: "disconnect, timeout, and duplicate replay preserved single-effect semantics"
            .to_owned(),
    }
}

fn verify_preflight_round_trip(
    report: &crate::traits::PreflightReport,
    expected_plugin_id: &str,
    expected_revision: u64,
) -> Result<(), String> {
    if !report.ready {
        return Err("preflight returned ready=false".to_owned());
    }
    if report.plugin_id != expected_plugin_id {
        return Err(format!(
            "preflight plugin_id mismatch: expected '{expected_plugin_id}', got '{}'",
            report.plugin_id
        ));
    }
    if report.revision != expected_revision {
        return Err(format!(
            "preflight revision mismatch: expected {expected_revision}, got {}",
            report.revision
        ));
    }
    Ok(())
}

pub fn run_harness_conformance<P: HarnessPlugin + ConformanceHooks>(
    plugin: &mut P,
    fixture: &HarnessConformanceFixture,
) -> ConformanceReport {
    let plugin_id = plugin.manifest().id.clone();
    let plugin_kind = plugin.manifest().kind;
    let mut results = run_common_prefix(
        plugin,
        PluginKind::Harness,
        &fixture.valid_config,
        &fixture.preflight_context,
        &fixture.secret_canary,
    );

    let happy = (|| -> Result<(), String> {
        let report = plugin
            .preflight(&fixture.preflight_context)
            .map_err(|e| format!("preflight failed: {}", e.code))?;
        verify_preflight_round_trip(
            &report,
            &plugin_id,
            fixture.preflight_context.expected_revision,
        )?;
        let bundle = plugin
            .render_hook_config(&fixture.valid_config)
            .map_err(|e| format!("render_hook_config failed: {}", e.code))?;
        if bundle.files.is_empty() || bundle.digest_sha256.is_empty() {
            return Err("hook bundle is empty or missing digest".to_owned());
        }
        let _ = plugin.event_mapping();
        let health = plugin.health();
        if !matches!(health.state, HealthState::Healthy | HealthState::Degraded) {
            return Err(format!("unexpected health state: {:?}", health.state));
        }
        if health.revision != fixture.preflight_context.expected_revision {
            return Err(format!(
                "health revision mismatch: expected {}, got {}",
                fixture.preflight_context.expected_revision, health.revision
            ));
        }
        Ok(())
    })();
    results.push(ConformanceCaseResult {
        scenario: ConformanceScenario::HappyPathLifecycle,
        passed: happy.is_ok(),
        message: happy
            .err()
            .unwrap_or_else(|| "happy-path lifecycle passed".to_owned()),
    });

    let expected_delivery_id = fixture.launch_spec.delivery_id.clone();
    results.push(run_fault_and_replay_cycle(
        plugin,
        |p| p.launch_command(&fixture.launch_spec),
        |plan| plan.replayed,
        |plan| {
            if plan.delivery_id != expected_delivery_id {
                Err(format!(
                    "delivery_id mismatch: expected '{expected_delivery_id}', got '{}'",
                    plan.delivery_id
                ))
            } else {
                Ok(())
            }
        },
        "harness launch_command",
    ));
    results.push(check_cleanup(plugin));

    ConformanceReport::finalize(plugin_id, plugin_kind, results)
}

pub fn run_cloud_conformance<P: CloudPlugin + ConformanceHooks>(
    plugin: &mut P,
    fixture: &CloudConformanceFixture,
) -> ConformanceReport {
    let plugin_id = plugin.manifest().id.clone();
    let plugin_kind = plugin.manifest().kind;
    let mut results = run_common_prefix(
        plugin,
        PluginKind::Cloud,
        &fixture.valid_config,
        &fixture.preflight_context,
        &fixture.secret_canary,
    );

    let happy = (|| -> Result<(), String> {
        let report = plugin
            .preflight(&fixture.preflight_context)
            .map_err(|e| format!("preflight failed: {}", e.code))?;
        verify_preflight_round_trip(
            &report,
            &plugin_id,
            fixture.preflight_context.expected_revision,
        )?;
        let readiness = plugin
            .check_secret_refs(&fixture.required_secret_refs)
            .map_err(|e| format!("check_secret_refs failed: {}", e.code))?;
        if !readiness.ready || !readiness.missing.is_empty() {
            return Err("secret readiness reported missing refs".to_owned());
        }
        let health = plugin.health();
        if !matches!(health.state, HealthState::Healthy | HealthState::Degraded) {
            return Err(format!("unexpected health state: {:?}", health.state));
        }
        if health.revision != fixture.preflight_context.expected_revision {
            return Err(format!(
                "health revision mismatch: expected {}, got {}",
                fixture.preflight_context.expected_revision, health.revision
            ));
        }
        Ok(())
    })();
    results.push(ConformanceCaseResult {
        scenario: ConformanceScenario::HappyPathLifecycle,
        passed: happy.is_ok(),
        message: happy
            .err()
            .unwrap_or_else(|| "happy-path lifecycle passed".to_owned()),
    });

    let expected_request_id = fixture.placement_request.request_id.clone();
    results.push(run_fault_and_replay_cycle(
        plugin,
        |p| p.resolve_placement(&fixture.placement_request),
        |spec| spec.replayed,
        |spec| {
            if spec.request_id != expected_request_id {
                Err(format!(
                    "request_id mismatch: expected '{expected_request_id}', got '{}'",
                    spec.request_id
                ))
            } else {
                Ok(())
            }
        },
        "cloud resolve_placement",
    ));
    results.push(check_cleanup(plugin));

    ConformanceReport::finalize(plugin_id, plugin_kind, results)
}

pub fn run_sandbox_conformance<P: SandboxPlugin + ConformanceHooks>(
    plugin: &mut P,
    fixture: &SandboxConformanceFixture,
) -> ConformanceReport {
    let plugin_id = plugin.manifest().id.clone();
    let plugin_kind = plugin.manifest().kind;
    let mut results = run_common_prefix(
        plugin,
        PluginKind::Sandbox,
        &fixture.valid_config,
        &fixture.preflight_context,
        &fixture.secret_canary,
    );

    let happy = (|| -> Result<(), String> {
        let report = plugin
            .preflight(&fixture.preflight_context)
            .map_err(|e| format!("preflight failed: {}", e.code))?;
        verify_preflight_round_trip(
            &report,
            &plugin_id,
            fixture.preflight_context.expected_revision,
        )?;
        let handle = plugin
            .prepare(&fixture.sandbox_spec)
            .map_err(|e| format!("prepare failed: {}", e.code))?;
        if handle.operation_id != fixture.sandbox_spec.operation_id {
            return Err(format!(
                "handle operation_id mismatch: expected '{}', got '{}'",
                fixture.sandbox_spec.operation_id, handle.operation_id
            ));
        }
        if handle.plugin_id != plugin_id {
            return Err(format!(
                "handle plugin_id mismatch: expected '{plugin_id}', got '{}'",
                handle.plugin_id
            ));
        }
        if handle.revision != fixture.sandbox_spec.revision {
            return Err(format!(
                "handle revision mismatch: expected {}, got {}",
                fixture.sandbox_spec.revision, handle.revision
            ));
        }
        let receipt = plugin
            .exec(&handle, &fixture.command_spec)
            .map_err(|e| format!("exec failed: {}", e.code))?;
        if receipt.command_id != fixture.command_spec.command_id {
            return Err(format!(
                "receipt command_id mismatch: expected '{}', got '{}'",
                fixture.command_spec.command_id, receipt.command_id
            ));
        }
        if receipt.exit_code != 0 {
            return Err(format!("unexpected exit code {}", receipt.exit_code));
        }
        let health = plugin.health();
        if !matches!(health.state, HealthState::Healthy | HealthState::Degraded) {
            return Err(format!("unexpected health state: {:?}", health.state));
        }
        if health.revision != fixture.preflight_context.expected_revision {
            return Err(format!(
                "health revision mismatch: expected {}, got {}",
                fixture.preflight_context.expected_revision, health.revision
            ));
        }
        plugin
            .teardown(&handle)
            .map_err(|e| format!("teardown failed: {}", e.code))?;
        if plugin.exec(&handle, &fixture.command_spec).is_ok() {
            return Err("exec succeeded after teardown; handle was not released".to_owned());
        }
        Ok(())
    })();
    results.push(ConformanceCaseResult {
        scenario: ConformanceScenario::HappyPathLifecycle,
        passed: happy.is_ok(),
        message: happy
            .err()
            .unwrap_or_else(|| "happy-path lifecycle passed".to_owned()),
    });

    let mut replay_spec = fixture.sandbox_spec.clone();
    replay_spec.operation_id = format!("{}-replay", fixture.sandbox_spec.operation_id);
    let expected_op_id = replay_spec.operation_id.clone();
    let expected_plugin_id = plugin_id.clone();
    let expected_rev = replay_spec.revision;
    results.push(run_fault_and_replay_cycle(
        plugin,
        |p| p.prepare(&replay_spec),
        |handle| handle.replayed,
        |handle| {
            if handle.operation_id != expected_op_id {
                return Err(format!(
                    "operation_id mismatch: expected '{expected_op_id}', got '{}'",
                    handle.operation_id
                ));
            }
            if handle.plugin_id != expected_plugin_id {
                return Err(format!(
                    "plugin_id mismatch: expected '{expected_plugin_id}', got '{}'",
                    handle.plugin_id
                ));
            }
            if handle.revision != expected_rev {
                return Err(format!(
                    "revision mismatch: expected {expected_rev}, got {}",
                    handle.revision
                ));
            }
            Ok(())
        },
        "sandbox prepare",
    ));
    results.push(check_cleanup(plugin));

    ConformanceReport::finalize(plugin_id, plugin_kind, results)
}

pub fn run_bridge_conformance<P: BridgePlugin + ConformanceHooks>(
    plugin: &mut P,
    fixture: &BridgeConformanceFixture,
) -> ConformanceReport {
    let plugin_id = plugin.manifest().id.clone();
    let plugin_kind = plugin.manifest().kind;
    let mut results = run_common_prefix(
        plugin,
        PluginKind::Bridge,
        &fixture.valid_config,
        &fixture.preflight_context,
        &fixture.secret_canary,
    );

    let happy = (|| -> Result<(), String> {
        let report = plugin
            .preflight(&fixture.preflight_context)
            .map_err(|e| format!("preflight failed: {}", e.code))?;
        verify_preflight_round_trip(
            &report,
            &plugin_id,
            fixture.preflight_context.expected_revision,
        )?;
        let health = plugin.health();
        if !matches!(health.state, HealthState::Healthy | HealthState::Degraded) {
            return Err(format!("unexpected health state: {:?}", health.state));
        }
        if health.revision != fixture.preflight_context.expected_revision {
            return Err(format!(
                "health revision mismatch: expected {}, got {}",
                fixture.preflight_context.expected_revision, health.revision
            ));
        }
        let _ = plugin
            .checkpoint()
            .map_err(|e| format!("checkpoint failed: {}", e.code))?;
        Ok(())
    })();
    results.push(ConformanceCaseResult {
        scenario: ConformanceScenario::HappyPathLifecycle,
        passed: happy.is_ok(),
        message: happy
            .err()
            .unwrap_or_else(|| "happy-path lifecycle passed".to_owned()),
    });

    let expected_delivery_id = fixture.envelope.delivery_id.clone();
    results.push(run_fault_and_replay_cycle(
        plugin,
        |p| p.ingest(&fixture.envelope),
        |disp| disp.status == BridgeStatus::DuplicateIgnored,
        |disp| {
            if disp.delivery_id != expected_delivery_id {
                Err(format!(
                    "delivery_id mismatch: expected '{expected_delivery_id}', got '{}'",
                    disp.delivery_id
                ))
            } else {
                Ok(())
            }
        },
        "bridge ingest",
    ));
    results.push(check_cleanup(plugin));

    ConformanceReport::finalize(plugin_id, plugin_kind, results)
}
