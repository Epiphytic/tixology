import { createHash, webcrypto } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const html = readFileSync(new URL("../crates/domain/assets/passkeys.html", import.meta.url), "utf8");
const policy = readFileSync(new URL("../crates/domain/src/passkeys.rs", import.meta.url), "utf8");
for (const tag of ["script", "style"]) {
  const content = html.split(`<${tag}>`)[1].split(`</${tag}>`)[0];
  const hash = createHash("sha256").update(content).digest("base64");
  assert.ok(policy.includes(`${tag}-src 'sha256-${hash}'`));
}
const account = "a".repeat(64);
const other = "b".repeat(64);
let storageAvailable = true;
let saved = JSON.stringify([account, "invalid cached value"]);
const credential = {id: "AQ", rawId: "AQ", type: "public-key", response: {clientDataJSON: "Ag"}};
const fields = new Map();
for (const id of ["account", "register", "handoff", "download", "handoff-panel", "fingerprint", "login", "logout", "status", "remembered-accounts", "remember-account", "forget-account"]) {
  fields.set(id, {
    value: "",
    replaceChildren(...children) { this.children = children; this.value = ""; },
    addEventListener(type, handler) { this[type] = handler; },
  });
}
const requests = [];
const context = {
  atob, crypto: webcrypto,
  localStorage: {getItem: () => saved, setItem: (_key, value) => {
    if (!storageAvailable) throw new Error("storage denied");
    saved = value;
  }},
  Option: function (label, value) { Object.assign(this, {label, value}); },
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
const selection = fields.get("remembered-accounts");
assert.equal(selection.value, "");
assert.equal(fields.get("account").value, "");
assert.deepEqual(selection.children.map(option => option.value), ["", account]);
assert.deepEqual(requests.map(([route]) => route), ["/v1/passkeys/session"]);
assert.deepEqual(JSON.parse(saved), [account, "invalid cached value"]);
selection.value = account;
selection.change();
assert.equal(fields.get("account").value, account);
fields.get("account").value = other;
fields.get("remember-account").click();
assert.deepEqual(JSON.parse(saved), [account, other]);
selection.value = other;
fields.get("forget-account").click();
assert.deepEqual(JSON.parse(saved), [account]);
storageAvailable = false;
fields.get("account").value = other;
fields.get("remember-account").click();
assert.match(fields.get("status").textContent, /could not update/);
assert.deepEqual(JSON.parse(saved), [account]);
assert.deepEqual(requests.map(([route]) => route), ["/v1/passkeys/session"]);
selection.value = account;
selection.change();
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
