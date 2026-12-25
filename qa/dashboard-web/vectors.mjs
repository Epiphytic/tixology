import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";

const dir = resolve(process.argv[2]);
const load = name => import(pathToFileURL(resolve(dir, name + ".js")));
const wasm = name => readFile(resolve(dir, name + "_bg.wasm"));
const fixture = await load("fixture");
await fixture.default({ module_or_path: await wasm("fixture") });
const signed = JSON.parse(fixture.synthetic_vector());
const native = await readFile(new URL("../../crates/identity/tests/fixtures/browser-pair.header", import.meta.url), "utf8");
assert.equal(signed.header, native.trimEnd());
assert.equal(signed.method, "POST");
assert.equal(signed.url, "https://dashboard.example/projects/demo/dashboard/invitations/pair");
assert.equal(signed.body, JSON.stringify({ invitation_id: "11".repeat(16), secret: "22".repeat(32) }));
assert.equal("synthetic_vector" in await load("auth"), false);

const graph = await load("graph");
await graph.default({ module_or_path: await wasm("graph") });
const page = await readFile(new URL("../../crates/ontology/tests/fixtures/browser-phase.json", import.meta.url), "utf8");
assert.deepEqual(JSON.parse(graph.phase_graph(page, "phase", "/task/phase/")), {
    nodes: [
        { id: "phase", path: "/task/phase/", title: "Synthetic phase" },
        { id: "task", path: "/task/phase/one/", title: "Synthetic task" },
    ],
    edges: [{ task: "phase", prerequisite: "task" }],
});
assert.throws(() => graph.phase_graph(" ".repeat(65537), "phase", "/task/phase/"));

const platform = await load("platform");
await platform.default({ module_or_path: await wasm("platform") });
const configToml = await readFile(new URL("../../.tixology/config.toml", import.meta.url), "utf8");
const validConfig = JSON.parse(platform.validate_central_config(configToml));
assert.equal(validConfig.ok, true);
assert.equal(validConfig.data.schema_version, 1);
const invalidConfig = JSON.parse(platform.validate_central_config("schema_version = 1\nunknown_field = true\n"));
assert.equal(invalidConfig.ok, false);
assert.equal(invalidConfig.error.code, "schema_error");
const templateToml = await readFile(new URL("../../plugins/_template/plugin.toml", import.meta.url), "utf8");
const validTemplate = JSON.parse(platform.validate_plugin_manifest_toml(templateToml));
assert.equal(validTemplate.ok, true);
assert.match(validTemplate.data.digest_sha256, /^[0-9a-f]{64}$/);
const guidance = JSON.parse(platform.project_role_guidance(JSON.stringify({ role: "integrator", task: "task-9" })));
assert.equal(guidance.ok, true);
assert.ok(guidance.data.guidance.includes("tix request GET /tasks/task-9/detached-review"));
const tooLarge = JSON.parse(platform.validate_central_config(" ".repeat(65537)));
assert.equal(tooLarge.ok, false);
assert.equal(tooLarge.error.code, "payload_too_large");

console.log("Native and Wasm request, signature, graph, and platform vectors match");
