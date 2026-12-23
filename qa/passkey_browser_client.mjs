import { createHash, webcrypto } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("../crates/domain/assets/passkeys.html", import.meta.url), "utf8");
const account = "a".repeat(64);
const credential = {id: "AQ", rawId: "AQ", type: "public-key", response: {clientDataJSON: "Ag"}};
const fields = new Map();
for (const id of ["account", "register", "handoff", "download", "handoff-panel", "fingerprint", "login", "logout", "status"]) {
  fields.set(id, {
    value: id === "account" ? account : "",
    addEventListener(_type, handler) { this.click = handler; },
  });
}
const requests = [];
const context = {
  atob, crypto: webcrypto,
  document: {getElementById: id => fields.get(id)},
  PublicKeyCredential: {parseCreationOptionsFromJSON: value => value, parseRequestOptionsFromJSON: value => value},
  navigator: {credentials: {
    create: async () => ({toJSON: () => credential}),
    get: async () => ({toJSON: () => credential}),
  }},
  fetch: async (route, options) => {
    requests.push([route, options]);
    return {ok: true, json: async () => ({account, challenge: "challenge", public_key: {challenge: "challenge"}})};
  },
};
vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1], context);
await fields.get("register").click();
const expected = {account, challenge: "challenge", credential};
assert.deepEqual(JSON.parse(fields.get("handoff").value), expected);
assert.equal(fields.get("fingerprint").textContent, createHash("sha256").update(Buffer.from([1])).digest("hex"));
assert.equal(requests.filter(([route]) => route.includes("register/finish")).length, 0);
await fields.get("login").click();
await fields.get("logout").click();
assert.deepEqual(JSON.parse(requests.find(([route]) => route.endsWith("login/finish"))[1].body), expected);
const logout = requests.find(([route]) => route.endsWith("/logout"))[1];
assert.equal(logout.method, "POST");
assert.equal(logout.body, undefined);
