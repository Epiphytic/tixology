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
console.log("Native and Wasm request, signature and graph vectors match");
