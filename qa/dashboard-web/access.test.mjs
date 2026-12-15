import assert from "node:assert/strict";
import test from "node:test";
import { DashboardSession, parseInvitation } from "../../crates/dashboard-web/browser/session.mjs";

const key = "a".repeat(64);
const otherKey = "b".repeat(64);
const project = "fixture";
const scope = "/task/selected/";
const target = {project, scope};
const invite = {project, invitation_id:"1".repeat(32), secret:"2".repeat(64)};
const allowed = {status:200, data:{version:1, project, scope, browser_key:key, valid_for:15}};
const rows = {status:200, data:{...allowed.data, items:[{id:"row", path:scope+"row/", title:"private"}], has_more:false}};

test("return authorizes before asking for protected rows and rechecks before rendering", async () => {
    const calls = [];
    const session = new DashboardSession(async message => {
        calls.push(message.operation?.op ?? message.action);
        if (message.action === "open") return {state:"ready", publicKey:key};
        if (message.operation.op === "access") return allowed;
        return rows;
    });
    assert.deepEqual(calls, []);
    assert.equal((await session.openTarget(target)).items[0].title, "private");
    assert.deepEqual(calls, ["open","access","read","access"]);
});

test("authorization failure and a missing identity never request protected rows", async () => {
    for (const state of ["ready", "missing"]) {
        const calls = [];
        const session = new DashboardSession(async message => {
            calls.push(message.operation?.op ?? message.action);
            if (message.action === "open") return {state, publicKey:key};
            return {status:403};
        });
        await assert.rejects(session.openTarget(target));
        assert.deepEqual(calls, state === "ready" ? ["open","access"] : ["open"]);
    }
});

test("revocation while a protected response is in flight prevents rendering", async () => {
    const started = Promise.withResolvers();
    const response = Promise.withResolvers();
    let authorized = true;
    const session = new DashboardSession(async message => {
        if (message.action === "open") return {state:"ready", publicKey:key};
        if (message.operation.op === "access") return authorized ? allowed : {status:403};
        started.resolve();
        return response.promise;
    });
    const pending = session.openTarget(target);
    await started.promise;
    authorized = false;
    response.resolve(rows);
    await assert.rejects(pending);
});

test("logout invalidates already authorized responses", async () => {
    const started = Promise.withResolvers();
    const response = Promise.withResolvers();
    let access = 0;
    const session = new DashboardSession(async message => {
        if (message.action === "open") return {state:"ready", publicKey:key};
        if (message.operation.op === "access") {
            if (++access === 2) {
                started.resolve();
                return response.promise;
            }
            return allowed;
        }
        return rows;
    });
    const pending = session.openTarget(target);
    await started.promise;
    session.clear();
    response.resolve(allowed);
    await assert.rejects(pending);
});

test("preview pins the exact browser key and requires a separate action to pair", async () => {
    const calls = [];
    const session = new DashboardSession(async message => {
        calls.push(message);
        if (message.action === "enroll") return {state:"ready", publicKey:key};
        if (message.operation.op === "preview") {
            return {status:200,data:{...allowed.data, invitation_id:invite.invitation_id}};
        }
        // The worker rejects if IndexedDB now holds another browser identity.
        assert.equal(message.expectedKey,key);
        return {status:200,data:{...allowed.data,browser_key:otherKey}};
    });
    const preview = await session.reviewInvitation(invite);
    assert.deepEqual(calls.map(message => message.operation?.op ?? message.action),["enroll","preview"]);
    assert.equal(preview.publicKey,key);
    await assert.rejects(session.pairInvitation());
    assert.equal(calls.at(-1).operation.op,"pair");
});

test("chat link requires its exact origin and rejects duplicate and malformed fields", () => {
    const origin = "https://dashboard.invalid";
    const fields = new URLSearchParams({origin,...invite});
    assert.deepEqual(parseInvitation("#"+fields,origin),invite);
    assert.throws(() => parseInvitation("#"+fields,"https://other.invalid"));
    assert.throws(() => parseInvitation("#"+fields+"&project=other",origin));
    assert.throws(() => parseInvitation("#"+fields+"&scope=/task/private/",origin));
});
