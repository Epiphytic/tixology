import assert from "node:assert/strict";
import test from "node:test";
import {
    PLATFORM_OPERATIONS,
    buildPlatformRequest,
    summarizeEnvelope,
} from "../../crates/dashboard-web/browser/platform.mjs";

test("platform operations list covers all 17 platform_bg.wasm exports", () => {
    const ids = new Set(PLATFORM_OPERATIONS.map(op => op.id));
    assert.equal(ids.size, 17);
    for (const expected of [
        "validate_central_config",
        "project_central_config",
        "resolve_central_config",
        "admit_local_placement",
        "validate_harness_mapping",
        "validate_runtime_profiles",
        "central_config_schema",
        "validate_plugin_manifest_toml",
        "validate_plugin_manifest_json",
        "project_plugin_registry",
        "validate_plugin_registry_startup",
        "plugin_manifest_schema",
        "evaluate_path_policy",
        "classify_tool_access",
        "resolve_hook_event",
        "verify_execution_brief",
        "project_role_guidance",
    ]) {
        assert.ok(ids.has(expected), `missing ${expected}`);
    }
});

test("buildPlatformRequest forwards malformed input unmodified without JS validation", () => {
    const badToml = "schema_version = 'not-a-number'\n[broken";
    assert.deepEqual(buildPlatformRequest("validate_central_config", { text: badToml }), {
        action: "platform",
        op: "validate_central_config",
        input: { toml: badToml },
    });

    assert.deepEqual(
        buildPlatformRequest("project_central_config", {
            text: "a = 1",
            overlay: "b = 2",
            overrides: "{bad",
        }),
        {
            action: "platform",
            op: "project_central_config",
            input: {
                repo_toml: "a = 1",
                overlay_toml: "b = 2",
                cli_overrides_json: "{bad",
            },
        },
    );

    assert.deepEqual(buildPlatformRequest("plugin_manifest_schema"), {
        action: "platform",
        op: "plugin_manifest_schema",
        input: {},
    });

    assert.throws(() => buildPlatformRequest("unknown_op", { text: "x" }));
});

test("summarizeEnvelope formats ok projections, errors, rendered text, and schemas verbatim", () => {
    const okProj = summarizeEnvelope("validate_central_config", {
        ok: true,
        data: { config_digest: "abc123" },
        diagnostics: [{ severity: "warning", code: "unknown_preset", path: "agents.profiles.w", message: "missing" }],
    });
    assert.equal(okProj.ok, true);
    assert.equal(okProj.digest, "abc123");
    assert.equal(okProj.diagnostics.length, 1);
    assert.match(okProj.statusText, /abc123/);

    const okGuidance = summarizeEnvelope("project_role_guidance", {
        ok: true,
        data: { guidance: "tix status task-1" },
    });
    assert.equal(okGuidance.ok, true);
    assert.equal(okGuidance.rendered, "tix status task-1");

    const errSummary = summarizeEnvelope("validate_plugin_manifest_toml", {
        ok: false,
        error: {
            code: "missing_plugin_schema",
            kind: "not_found",
            message: "schema missing",
            diagnostics: [{ severity: "error", code: "missing_plugin_schema", path: "config.schema_path", message: "missing" }],
        },
    });
    assert.equal(errSummary.ok, false);
    assert.match(errSummary.statusText, /missing_plugin_schema/);
    assert.match(errSummary.statusText, /not_found/);
    assert.equal(errSummary.diagnostics.length, 1);

    const schemaSummary = summarizeEnvelope("central_config_schema", {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        title: "Tixology Central Configuration v1",
    });
    assert.equal(schemaSummary.ok, true);
    assert.match(schemaSummary.statusText, /Tixology Central Configuration v1/);
});
