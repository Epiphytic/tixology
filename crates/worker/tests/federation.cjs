// Run with: npx --yes --package=wrangler@4.170.0 -- node crates/worker/tests/federation.cjs
// Build the Worker first with worker-build --release --locked --out-dir build/test.
const assert = require("node:assert/strict");
const { generateKeyPairSync, sign } = require("node:crypto");
const { existsSync, readFileSync } = require("node:fs");
const { createRequire } = require("node:module");
const { delimiter, join, resolve } = require("node:path");
const { setTimeout: pause } = require("node:timers/promises");

const bin = process.env.PATH.split(delimiter).find((path) =>
    existsSync(join(path, "../wrangler/package.json")));
assert.ok(bin, "run with the pinned Wrangler package");
const { Miniflare } = createRequire(resolve(bin, "../wrangler/package.json"))("miniflare");

function identity(kid) {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const key = { ...publicKey.export({ format: "jwk" }), kid, use: "jwt-svid" };
    return {
        key,
        bearer(domain, audience) {
            const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
            const now = Math.floor(Date.now() / 1000);
            const part = encode({ alg: "ES256", typ: "JWT", kid }) + "." + encode({
                aud: [audience], sub: `spiffe://${domain}/agent`, iat: now, exp: now + 120,
            });
            const signature = sign("sha256", Buffer.from(part), { key: privateKey, dsaEncoding: "ieee-p1363" });
            return `Bearer ${part}.${signature.toString("base64url")}`;
        },
    };
}

async function main() {
    const origin = "https://tixology.test";
    const trustOrigin = "https://trust.test";
    const directory = resolve(__dirname, "../build/test");
    const original = identity("original");
    const rotated = identity("rotated");
    let active = original;
    let hits = 0;
    const name = "tixology-trust-conformance";
    const trust = { profiles: {
        primary: { kind: "jwt_svid", trust_domain: "first.test", audience: "first",
            bundle_url: `${trustOrigin}/first` },
        overlapping: { kind: "jwt_svid", trust_domain: "second.test", audience: "second",
            bundle_url: `${trustOrigin}/second` },
        redirect: { kind: "jwt_svid", trust_domain: "redirect.test", audience: "redirect",
            bundle_url: `${trustOrigin}/redirect` },
    } };
    const primary = {
        config: {
            name,
            compatibilityDate: "2026-07-17",
            manifest: {
                modulesRoot: directory,
                mainModule: "index.js",
                modules: {
                    "index.js": { type: "esm", contents: readFileSync(join(directory, "index.js"), "utf8") },
                    "index_bg.wasm": { type: "wasm", contents: readFileSync(join(directory, "index_bg.wasm")) },
                },
            },
            exports: { Project: { type: "durable-object", storage: "sqlite", state: "created" } },
            env: {
                PROJECTS: { type: "durable-object", worker: name, exportName: "Project" },
                TIXOLOGY_ORIGIN: { type: "text", value: origin },
                TIXOLOGY_OPERATOR: { type: "text", value: "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" },
                TIXOLOGY_FEDERATED_AUTH_CONFIG: { type: "json", value: trust },
            },
        },
        dev: { outboundService: { type: "fetcher", handler: async (request) => {
            const url = new URL(request.url);
            assert.equal(url.origin, trustOrigin);
            assert.ok(["/first", "/second", "/redirect"].includes(url.pathname));
            hits += 1;
            await pause(25);
            if (url.pathname === "/redirect") {
                return new Response("", { status: 302, headers: { Location: `${trustOrigin}/first` } });
            }
            return Response.json({ keys: [url.pathname === "/first" ? active.key : original.key] });
        } } },
    };
    const peerName = name + "-peer";
    const worker = new Miniflare({ workers: [
        primary,
        { config: { ...primary.config, name: peerName, exports: {} }, dev: primary.dev },
    ] });
    try {
        await worker.ready;
        const peer = await worker.getWorker(peerName);
        const send = async (profile, authorization, expected, project = "missing", fetcher = worker) => {
            const fetch = fetcher === worker ? worker.dispatchFetch : peer.fetch.bind(peer);
            const response = await fetch(`${origin}/projects/${project}/tasks/ready`, {
                headers: { "Tixology-Auth-Profile": profile, Authorization: authorization },
            });
            assert.equal(response.status, expected, `hits=${hits} ${await response.text()}`);
        };
        const old = original.bearer("first.test", "first");
        const start = performance.now();
        await send("primary", old, 404);
        const coldMs = performance.now() - start;
        assert.equal(hits, 1);
        for (let i = 0; i < 100; i += 1) {
            await send("primary", old, 404);
        }
        assert.equal(hits, 1, "warm requests fetch no documents");
        await send("overlapping", original.bearer("second.test", "second"), 401);
        assert.equal(hits, 2, "cross-source overlap is rejected after fetching");

        active = rotated;
        await pause(10_000);
        const renewal = rotated.bearer("first.test", "first");
        const rotationStart = performance.now();
        await Promise.all(Array.from({ length: 100 }, (_, index) =>
            send("primary", renewal, 404, `burst-${index}`, index % 2 === 0 ? worker : peer)));

        const rotationMs = performance.now() - rotationStart;
        assert.equal(hits, 3, "100 concurrent clients coalesce to one refresh");
        await send("primary", old, 401);
        assert.equal(hits, 3, "removed key cannot force another fetch");
        await send("overlapping", original.bearer("second.test", "second"), 401);
        assert.equal(hits, 4, "a prior snapshot reserves its still-warm keys");
        await send("redirect", rotated.bearer("redirect.test", "redirect"), 401);
        assert.equal(hits, 5, "redirect is not followed");
        console.log(`workerd remote trust: cold=${coldMs.toFixed(2)}ms/1 fetch; ` +
            `100-client rotation=${rotationMs.toFixed(2)}ms/1 fetch; 100 warm requests/0 fetches`);
    } finally {
        await worker.dispose();
    }
}

main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
