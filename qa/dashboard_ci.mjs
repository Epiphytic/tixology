import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const source = readFileSync(new URL("../crates/cli/src/dashboard/dashboard.js", import.meta.url), "utf8")
    .split('phaseLink.addEventListener("click"')[0];
const requests = [];
const data = new Map();
let deny = false;
const context = vm.createContext({
    document: { querySelector: () => null },
    fetch: async path => {
        requests.push(path);
        const value = data.get(path);
        return { ok: !deny && value !== undefined, status: deny ? 404 : 200, json: async () => value };
    },
});
vm.runInContext(source, context);
const request = "a".repeat(64);
const requestPath = "api/ci/tasks/t/ci/requests";
const detail = `${requestPath}/${request}`;
data.set(`${requestPath}?limit=20`, {
    requests: Array.from({ length: 20 }, (_, index) => ({ request_id: index.toString(16).padStart(64, "0") })),
    next_cursor: 25,
});
data.set(`${requestPath}/latest`, { request_id: request });
data.set(`${detail}/dispatch`, { state: "blocked", checks: [] });
data.set(`${detail}/attempts?limit=20`, { attempts: [], next_cursor: 8 });
data.set(`${detail}/runs?limit=20`, { runs: [], next_cursor: 4 });
const loaded = await vm.runInContext('loadCi({id:"t"}, {})', context);
assert.equal(loaded.requests.next_cursor, 25);
assert.equal(loaded.attempts.next_cursor, 8);
assert.equal(loaded.runs.next_cursor, 4);
assert.deepEqual(requests, [`${requestPath}?limit=20`, `${requestPath}/latest`, `${detail}/dispatch`,
    `${detail}/attempts?limit=20`, `${detail}/runs?limit=20`]);

requests.length = 0;
deny = true;
await assert.rejects(vm.runInContext('loadCi({id:"t"}, {})', context), /404/);
assert.deepEqual(requests, [`${requestPath}?limit=20`]);

Object.assign(context, { atob, TextDecoder });
const frozen = {
    project: "p", ticket: "t", request_id: request, revision: 1, repository: "repo",
    head: "head", tree: "tree", plan_sha256: "plan", policy_sha256: "policy",
};
const predicate = {
    ...frozen, run_id: "run", check: { check_id: "build" }, attempt: 2, result_code: "passed",
    archive: { sha256: "archive", manifest: "manifest" },
};
const statement = {
    predicateType: "https://tixology.org/check/v1", predicate,
    subject: [{ name: "manifest", digest: { sha256: "archive" } }],
};
context.frozen = frozen;
context.receipt = {
    envelope: { payload: Buffer.from(JSON.stringify(statement)).toString("base64") },
    check_id: "build", attempt: 2, verified_outcome: "passed",
    archive_sha256: "archive", archive_name: "manifest",
};
assert.equal(vm.runInContext('ciReceipt(receipt, frozen, "run").check.check_id', context), "build");
assert.throws(() => vm.runInContext('ciReceipt(receipt, {...frozen, revision:2}, "run")', context), /scope/);

context.mutationButton = { disabled: false };
context.mutationNote = {};
context.restarts = 0;
context.extraRefreshes = 0;
data.set("api/fixture/cancel", {});
vm.runInContext('restart = () => restarts++; refresh = () => extraRefreshes++;', context);
deny = false;
await vm.runInContext('ciMutation(mutationButton, "fixture/cancel", {aborted:false}, {}, mutationNote)', context);
assert.equal(context.restarts, 1);
assert.equal(context.extraRefreshes, 0);
assert.equal(context.mutationButton.disabled, false);
deny = true;
await vm.runInContext('ciMutation(mutationButton, "fixture/cancel", {aborted:false}, {}, mutationNote)', context);
assert.equal(context.restarts, 1);
assert.match(context.mutationNote.textContent, /404/);
