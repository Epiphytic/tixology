import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

function parseArgs(argv) {
    let assets;
    let tix;
    for (let i = 0; i < argv.length; i += 1) {
        if (argv[i] === "--assets") assets = argv[++i];
        else if (argv[i] === "--tix") tix = argv[++i];
        else throw new Error(`unexpected argument: ${argv[i]}`);
    }
    if (!assets || !tix) {
        throw new Error("usage: node qa/dashboard-web/platform_cli_parity.mjs --assets <dir> --tix <tix_bin>");
    }
    return { assets: resolve(assets), tix: resolve(tix) };
}

function runTix(tix, args, { cwd, input } = {}) {
    try {
        const stdout = execFileSync(tix, args, {
            cwd,
            input,
            encoding: "utf8",
            stdio: ["pipe", "pipe", "pipe"],
        });
        return { status: 0, stdout, stderr: "" };
    } catch (error) {
        return {
            status: error.status ?? 1,
            stdout: error.stdout ?? "",
            stderr: error.stderr ?? "",
        };
    }
}

function canonicalJson(value) {
    if (value === null || typeof value !== "object") return JSON.stringify(value);
    if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
    const keys = Object.keys(value).sort();
    return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
}

const { assets, tix } = parseArgs(process.argv.slice(2));
const repoRoot = resolve(import.meta.dirname, "../..");
const platform = await import(pathToFileURL(join(assets, "platform.js")).href);
await platform.default({ module_or_path: readFileSync(join(assets, "platform_bg.wasm")) });

const scratch = mkdtempSync(join(tmpdir(), "tix-platform-parity-"));
const checks = [];
const wasmOnlyChecks = [];
function passed(name) {
    checks.push(name);
}
function passedWasmOnly(name) {
    wasmOnlyChecks.push(name);
}

try {
    const emptySchemas = join(scratch, "empty-schemas");
    mkdirSync(emptySchemas, { mode: 0o700 });
    const repoConfigPath = join(repoRoot, ".tixology/config.toml");
    const repoToml = readFileSync(repoConfigPath, "utf8");
    const tmpConfig = join(scratch, "config.toml");
    writeFileSync(tmpConfig, repoToml, { mode: 0o600 });

    // 1. Valid central config validate (isolated cwd without .tixology/code-search.json)
    {
        const cliRes = runTix(tix, ["config", "validate", "--config", tmpConfig, "--no-overlay", "--schemas-dir", emptySchemas, "--json"], { cwd: scratch });
        assert.equal(cliRes.status, 0, cliRes.stderr || cliRes.stdout);
        const cliJson = JSON.parse(cliRes.stdout);
        const wasmJson = JSON.parse(platform.validate_central_config(repoToml));
        assert.deepEqual(wasmJson, cliJson);
        passed("config.validate.valid");
    }

    // 2. Merged config projection with 0600 overlay + CLI overrides
    {
        const overlayToml = "[agents]\ndefault_count = 2\n[listeners.review]\nharness = \"codex\"\n";
        const overlayPath = join(scratch, "overlay.toml");
        writeFileSync(overlayPath, overlayToml, { mode: 0o600 });
        const overrides = { default_count: 3, review_harness: "agy", placement: "local" };
        const cliRes = runTix(tix, [
            "config", "show",
            "--config", tmpConfig,
            "--overlay", overlayPath,
            "--schemas-dir", emptySchemas,
            "--default-count", "3",
            "--review-harness", "agy",
            "--placement", "local",
            "--json",
        ], { cwd: scratch });
        assert.equal(cliRes.status, 0, cliRes.stderr || cliRes.stdout);
        const cliJson = JSON.parse(cliRes.stdout);
        const wasmJson = JSON.parse(platform.project_central_config(repoToml, overlayToml, JSON.stringify(overrides)));
        assert.deepEqual(wasmJson, cliJson);
        passed("config.show.merged_projection");
    }

    // 3. Invalid central config + secret canary redaction
    {
        const canary = "sk-CANARY_DASHBOARD_CONFIG_987654321";
        const badToml = [
            "schema_version = 1",
            "unknown_field = true",
            "[agents]",
            "default_count = 99",
            "max_count = 4",
            "[clouds.gcp]",
            "enabled = true",
            'project_id = "placeholder-project"',
            'region = "us-central1"',
            `secret_ref = "${canary}"`,
        ].join("\n");
        const badPath = join(scratch, "bad.toml");
        writeFileSync(badPath, badToml, { mode: 0o600 });
        const cliRes = runTix(tix, ["config", "validate", "--config", badPath, "--no-overlay", "--schemas-dir", emptySchemas, "--json"], { cwd: scratch });
        assert.equal(cliRes.status, 2);
        const wasmRaw = platform.validate_central_config(badToml);
        assert.ok(!cliRes.stdout.includes(canary), "CLI output leaked secret canary");
        assert.ok(!wasmRaw.includes(canary), "WASM output leaked secret canary");
        assert.deepEqual(JSON.parse(wasmRaw), JSON.parse(cliRes.stdout));
        passed("config.validate.invalid_and_redacted");
    }

    // 4. Local placement admission (allow + deny)
    {
        const allowPolicy = { user: "u", tenant: "t", task: "k", generation: "g", provider: "codex", model: "m", host: "local", expires: 500, capacity: 2 };
        const claim = { user: "u", tenant: "t", task: "k", generation: "g", provider: "codex", model: "m", host: "local", expires: 500 };
        const cliAllow = runTix(tix, ["config", "check-placement", "--policy-json", JSON.stringify(allowPolicy), "--claim-json", JSON.stringify(claim), "--now", "100", "--active", "0", "--json"]);
        assert.equal(cliAllow.status, 0, cliAllow.stderr);
        const wasmAllow = JSON.parse(platform.admit_local_placement(JSON.stringify({ policy: allowPolicy, claim, now: 100, active: 0 })));
        assert.deepEqual(wasmAllow, JSON.parse(cliAllow.stdout));

        const cliDeny = runTix(tix, ["config", "check-placement", "--policy-json", JSON.stringify(allowPolicy), "--claim-json", JSON.stringify(claim), "--now", "100", "--active", "2", "--json"]);
        assert.equal(cliDeny.status, 2);
        const wasmDeny = JSON.parse(platform.admit_local_placement(JSON.stringify({ policy: allowPolicy, claim, now: 100, active: 2 })));
        assert.deepEqual(wasmDeny, JSON.parse(cliDeny.stdout));
        passed("config.check_placement.allow_and_deny");
    }

    // 5. Embedded central config schema byte equality
    {
        const cliSchema = runTix(tix, ["config", "schema", "--kind", "central-config"]);
        assert.equal(cliSchema.status, 0, cliSchema.stderr);
        assert.equal(platform.central_config_schema(), cliSchema.stdout);
        passed("config.schema.central_config");
    }

    // 6. All 4 harness mappings
    {
        for (const harness of ["agy", "claude", "codex", "opencode"]) {
            const raw = readFileSync(join(repoRoot, "schemas/harness-mappings/v1", `${harness}.json`), "utf8");
            const cliRes = runTix(tix, ["config", "mappings", "--harness", harness, "--json"], { cwd: repoRoot });
            assert.equal(cliRes.status, 0, cliRes.stderr);
            const cliJson = JSON.parse(cliRes.stdout);
            const wasmJson = JSON.parse(platform.validate_harness_mapping(raw));
            assert.equal(wasmJson.ok, true);
            assert.equal(cliJson.ok, true);
            assert.deepEqual(wasmJson.data, cliJson.data[0]);
        }
        passed("config.mappings.all_four_harnesses");
    }

    // 7. Plugin template check + round-trip JSON manifest validation
    {
        const templateToml = readFileSync(join(repoRoot, "plugins/_template/plugin.toml"), "utf8");
        const cliRes = runTix(tix, ["plugin", "check-template", "--json"], { cwd: repoRoot });
        assert.equal(cliRes.status, 0, cliRes.stderr);
        const cliJson = JSON.parse(cliRes.stdout);
        const wasmToml = JSON.parse(platform.validate_plugin_manifest_toml(templateToml));
        assert.equal(wasmToml.ok, true);
        assert.deepEqual(wasmToml.data, cliJson.data);
        const wasmRoundTrip = JSON.parse(platform.validate_plugin_manifest_json(JSON.stringify(wasmToml.data.manifest)));
        assert.deepEqual(wasmRoundTrip.data, cliJson.data);
        passed("plugin.check_template.and_json_roundtrip");
    }

    // 8. All 12 built-in plugins registry projection parity
    const registrations = [];
    for (const kind of ["harness", "cloud", "sandbox", "bridge"]) {
        const kindDir = join(repoRoot, "plugins", kind);
        for (const name of readdirSync(kindDir).sort()) {
            const manifestToml = readFileSync(join(kindDir, name, "plugin.toml"), "utf8");
            const parsed = JSON.parse(platform.validate_plugin_manifest_toml(manifestToml));
            assert.equal(parsed.ok, true, `manifest failed for ${kind}/${name}: ${JSON.stringify(parsed)}`);
            const schemaJson = JSON.parse(readFileSync(join(kindDir, name, "schema.json"), "utf8"));
            registrations.push({ manifest: parsed.data.manifest, plugin_schema: schemaJson });
        }
    }
    assert.equal(registrations.length, 12);
    {
        const cliList = runTix(tix, ["plugin", "list", "--json"], { cwd: repoRoot });
        assert.equal(cliList.status, 0, cliList.stderr);
        const cliJson = JSON.parse(cliList.stdout);
        const wasmJson = JSON.parse(platform.project_plugin_registry(JSON.stringify({ registrations })));
        assert.equal(wasmJson.ok, true, JSON.stringify(wasmJson));
        assert.equal(wasmJson.data.plugin_count, 12);
        assert.deepEqual(wasmJson.data, cliJson.data);
        passed("plugin.list.all_12_projection");
    }

    // 9. Plugin registry startup validation (valid + fail-closed missing plugin + invalid central config canary)
    const centralConfig = JSON.parse(platform.validate_central_config(repoToml)).data.effective;
    const macosPolicy = {
        platform: "macos",
        permission_ceiling: {
            filesystem: "host_scoped",
            network: "outbound",
            process_exec: true,
            env_read: { mode: "all" },
            secret_scopes: { mode: "all" },
        },
        require_enabled_registered: true,
        available_secrets: null,
    };
    {
        const cliVal = runTix(tix, ["plugin", "validate", "--no-overlay", "--platform", "macos", "--require-enabled", "--json"], { cwd: repoRoot });
        assert.equal(cliVal.status, 0, cliVal.stderr || cliVal.stdout);
        const cliJson = JSON.parse(cliVal.stdout);
        const wasmJson = JSON.parse(platform.validate_plugin_registry_startup(JSON.stringify({
            registrations,
            central_config: centralConfig,
            policy: macosPolicy,
        })));
        assert.equal(wasmJson.ok, true, JSON.stringify(wasmJson));
        assert.deepEqual(wasmJson.data, cliJson.data);

        const missingDir = join(scratch, "empty-plugins");
        mkdirSync(missingDir, { mode: 0o700 });
        const cliMissing = runTix(tix, ["plugin", "validate", "--plugins-dir", missingDir, "--no-overlay", "--platform", "macos", "--require-enabled", "--json"], { cwd: repoRoot });
        assert.equal(cliMissing.status, 2);
        const wasmMissing = JSON.parse(platform.validate_plugin_registry_startup(JSON.stringify({
            registrations: [],
            central_config: centralConfig,
            policy: macosPolicy,
        })));
        assert.equal(wasmMissing.ok, false);
        assert.deepEqual(wasmMissing.error, JSON.parse(cliMissing.stdout).error);

        const canary = "ghp_CANARY_PLUGIN_STARTUP_112233";
        const badCentralToml = [
            "schema_version = 1",
            "[agents]",
            'default_harness = "bogus"',
            "[plugins]",
            `enabled = ["${canary}"]`,
        ].join("\n");
        const badCentralPath = join(scratch, "bad-plugin-central.toml");
        writeFileSync(badCentralPath, badCentralToml, { mode: 0o600 });
        const cliBadCentral = runTix(tix, [
            "plugin", "validate",
            "--config", badCentralPath,
            "--no-overlay",
            "--platform", "macos",
            "--require-enabled",
            "--json",
        ], { cwd: repoRoot });
        assert.equal(cliBadCentral.status, 2);
        assert.ok(!cliBadCentral.stdout.includes(canary), "CLI plugin startup leaked secret canary");
        const cliBadCentralJson = JSON.parse(cliBadCentral.stdout);
        assert.equal(cliBadCentralJson.ok, false);

        const badCentral = structuredClone(centralConfig);
        badCentral.agents.default_harness = "bogus";
        badCentral.plugins.enabled = [canary];
        const wasmBadRaw = platform.validate_plugin_registry_startup(JSON.stringify({
            registrations,
            central_config: badCentral,
            policy: macosPolicy,
        }));
        assert.ok(!wasmBadRaw.includes(canary), "WASM plugin startup leaked secret canary");
        const wasmBad = JSON.parse(wasmBadRaw);
        assert.equal(wasmBad.ok, false);
        assert.equal(wasmBad.error.code, "invalid_central_config");
        assert.deepEqual(wasmBad.error.diagnostics, cliBadCentralJson.error.diagnostics);
        passed("plugin.validate.startup_and_refusals");
    }

    // 10. Embedded plugin manifest schema byte equality
    {
        const cliSchema = runTix(tix, ["plugin", "schema"]);
        assert.equal(cliSchema.status, 0, cliSchema.stderr);
        assert.equal(platform.plugin_manifest_schema(), cliSchema.stdout);
        passed("plugin.schema.byte_equal");
    }

    // 11. execution-brief-v1 verification (valid + tampered)
    {
        const generation = "c".repeat(64);
        const payload = {
            format: "execution-brief-v1",
            project: "p",
            generation,
            revision: 1,
            task: { id: "t", document: {} },
            progress: {},
            policy: { ready: true, requirements: [], conflicts: [], missing_permissions: [] },
            input_revisions: { pinned: 1 },
            rules: [],
            references: [],
            dependencies: [],
            pending_changes: [],
            workflow: {},
            state: null,
            review: "pending",
            blockers: null,
            verification: null,
        };
        const sha256 = createHash("sha256").update(canonicalJson(payload)).digest("hex");
        const envelope = { payload, sha256 };
        const briefPath = join(scratch, "brief.json");
        writeFileSync(briefPath, JSON.stringify(envelope), { mode: 0o600 });

        const cliOk = runTix(tix, ["turn", "verify-brief", "--project", "p", "--ticket", "t", "--generation", generation, "--revision", "1", "--file", briefPath, "--json"]);
        assert.equal(cliOk.status, 0, cliOk.stderr);
        const wasmOk = JSON.parse(platform.verify_execution_brief(JSON.stringify({ envelope, project: "p", ticket: "t", generation, revision: 1 })));
        assert.equal(wasmOk.ok, true, JSON.stringify(wasmOk));
        assert.deepEqual(wasmOk.data, JSON.parse(cliOk.stdout));

        const cliBad = runTix(tix, ["turn", "verify-brief", "--project", "p", "--ticket", "other", "--generation", generation, "--revision", "1", "--file", briefPath, "--json"]);
        assert.notEqual(cliBad.status, 0);
        const wasmBad = JSON.parse(platform.verify_execution_brief(JSON.stringify({ envelope, project: "p", ticket: "other", generation, revision: 1 })));
        assert.equal(wasmBad.ok, false);
        assert.equal(wasmBad.error.message, cliBad.stderr.trim());
        passed("turn.verify_brief.valid_and_tampered");
    }

    // 12. role-guidance projection across 4 valid roles + invalid role
    {
        for (const [role, extraArgs, reqExtra] of [
            ["approver", ["--proposal", "prop-1"], { proposal: "prop-1" }],
            ["reviewer", ["--task", "task-2"], { task: "task-2" }],
            ["integrator", ["--task", "task-3"], { task: "task-3" }],
            ["coordinator", ["--task", "task-4"], { task: "task-4" }],
        ]) {
            const cliRes = runTix(tix, ["turn", "role-guidance", role, ...extraArgs]);
            assert.equal(cliRes.status, 0, cliRes.stderr);
            const wasmRes = JSON.parse(platform.project_role_guidance(JSON.stringify({ role, ...reqExtra })));
            assert.equal(wasmRes.ok, true, JSON.stringify(wasmRes));
            assert.equal(wasmRes.data.guidance.trim(), cliRes.stdout.trim());
        }
        const cliBadRole = runTix(tix, ["turn", "role-guidance", "invalid-role"]);
        assert.equal(cliBadRole.status, 2);
        const wasmBadRole = JSON.parse(platform.project_role_guidance(JSON.stringify({ role: "invalid-role" })));
        assert.equal(wasmBadRole.ok, false);
        assert.equal(wasmBadRole.error.message, cliBadRole.stderr.trim());
        passed("turn.role_guidance.four_roles_and_error");
    }

    // 13. Path policy, tool access, hook events, and 64 KiB payload caps
    {
        for (const [harness, event, expected] of [
            ["agy", { hookEventName: "Stop" }, "Stop"],
            ["claude", { hook_event_name: "PreToolUse" }, "PreToolUse"],
            ["codex", { hook_event_name: "Stop" }, "Stop"],
            ["opencode", { type: "/api/experimental/session/{session}/wait" }, "PreToolUse"],
        ]) {
            const res = JSON.parse(platform.resolve_hook_event(JSON.stringify({ harness_id: harness, event })));
            assert.equal(res.ok, true, `${harness}: ${JSON.stringify(res)}`);
            assert.equal(res.data.canonical_event, expected);
        }

        const allowEdit = JSON.parse(platform.classify_tool_access(JSON.stringify({
            harness_id: "claude",
            cwd: "workspace",
            event: { tool_name: "Edit", tool_input: { file_path: "src/lib.rs" } },
        })));
        assert.equal(allowEdit.ok, true);
        assert.equal(allowEdit.data.access.kind, "edit");
        assert.deepEqual(allowEdit.data.access.paths, ["src/lib.rs"]);
        assert.equal(allowEdit.data.access.unknown, false);

        const escapeEdit = JSON.parse(platform.classify_tool_access(JSON.stringify({
            harness_id: "claude",
            cwd: "/w/repo",
            event: { tool_name: "Read", tool_input: { file_path: "../../etc/passwd" } },
        })));
        assert.equal(escapeEdit.ok, true);
        assert.equal(escapeEdit.data.access.unknown, true);
        assert.deepEqual(escapeEdit.data.access.paths, []);

        const policyOk = JSON.parse(platform.evaluate_path_policy(JSON.stringify({
            ledger: { session: "s1", tracked: [], announced: [], pending: [], reset: null },
            access: { kind: "edit", paths: ["src/a.rs"], unknown: false },
            policy_response: {
                format: "path-policy-v1",
                project: "p",
                ticket: "t",
                revision: 1,
                ready: true,
                unresolved_paths: false,
                paths: ["src/a.rs"],
                requirements: [],
                rules: [],
            },
            project: "p",
            ticket: "t",
            revision: 1,
            ack_token: "0123456789abcdef0123456789abcdef",
        })));
        assert.equal(policyOk.ok, true);
        assert.deepEqual(policyOk.data.output, {});

        const policyDeny = JSON.parse(platform.evaluate_path_policy(JSON.stringify({
            ledger: { session: "s1", tracked: [], announced: [], pending: [], reset: null },
            access: { kind: "edit", paths: ["src/a.rs"], unknown: false },
            policy_response: {
                format: "path-policy-v1",
                project: "p",
                ticket: "t",
                revision: 1,
                ready: false,
                unresolved_paths: false,
                paths: ["src/a.rs"],
                requirements: ["need approval"],
                rules: [],
            },
            project: "p",
            ticket: "t",
            revision: 1,
            ack_token: "0123456789abcdef0123456789abcdef",
        })));
        assert.equal(policyDeny.ok, true);
        assert.notDeepEqual(policyDeny.data.output, {});

        const oversized = " ".repeat(65537);
        for (const fn of [
            () => platform.validate_central_config(oversized),
            () => platform.validate_plugin_manifest_toml(oversized),
            () => platform.project_role_guidance(oversized),
        ]) {
            const resp = JSON.parse(fn());
            assert.equal(resp.ok, false);
            assert.equal(resp.error.code, "payload_too_large");
        }
        passedWasmOnly("turn.policy_access_hooks_and_64kib_limits");
    }

    console.log(
        `CLI-vs-WASM parity passed (${checks.length}/12): ${checks.join(", ")}; `
        + `WASM-only checks passed (${wasmOnlyChecks.length}): ${wasmOnlyChecks.join(", ")}`
    );
} finally {
    rmSync(scratch, { recursive: true, force: true });
}
