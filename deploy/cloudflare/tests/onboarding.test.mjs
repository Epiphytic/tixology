import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import test from "node:test";
import {serve} from "../onboarding.mjs";

const get = (path, method = "GET") => new Request("https://dev.example.com" + path, {method});
const assets = {
    "/dashboard/": ["text/html", btoa("<main>Review an invitation</main>")],
    "/dashboard/auth_bg.wasm": ["application/wasm", btoa("\0asm\xff")],
};

test("a fresh visitor can find both entry points and learn how to sign", async () => {
    const home = serve(get("/"), assets);
    assert.equal(home.status, 200);
    const html = await home.text();
    for (const path of ["/dashboard/", "/v1/deployment/request"]) {
        assert.ok(html.includes('href="' + path + '"'));
    }
    const page = readFileSync(new URL("../../../crates/domain/assets/access-request.html", import.meta.url), "utf8");
    assert.ok(!page.includes('href="/dashboard/"'), "native hosts lack the dashboard wrapper");
    for (const term of ["tix signup --profile", "Connect browser signer", 'href="/passkeys"', "tix passkey register-finish", "approval"]) {
        assert.ok(page.includes(term), term);
    }
});

test("serve only static content with restrictive headers and intact Wasm bytes", async () => {
    for (const [path, [type, encoded]] of Object.entries(assets)) {
        const response = serve(get(path), assets);
        assert.equal(response.headers.get("content-type"), type);
        assert.equal(response.headers.get("referrer-policy"), "no-referrer");
        assert.equal(response.headers.get("x-content-type-options"), "nosniff");
        assert.match(response.headers.get("cache-control"), /no-store/);
        assert.match(response.headers.get("content-security-policy"), /frame-ancestors 'none'/);
        assert.equal(Buffer.from(await response.arrayBuffer()).toString("base64"), encoded);
    }
});

test("delegate APIs, unknown paths, queries and writes to the existing Worker", () => {
    for (const path of ["/projects/demo/dashboard/read", "/v1/deployment/request", "/dashboard/fixture.js",
                        "/dashboard/?secret=bad", "/dashboard/%61uth_bg.wasm", "/tasks"]) {
        assert.equal(serve(get(path), assets), undefined);
    }
    for (const header of ["Authorization", "DPoP", "Tixology-Auth-Profile"]) {
        const request = get("/");
        request.headers.set(header, "test");
        assert.equal(serve(request, assets), undefined);
    }
    for (const method of ["POST", "HEAD", "OPTIONS"]) {
        assert.equal(serve(get("/dashboard/", method), assets), undefined);
    }
});
