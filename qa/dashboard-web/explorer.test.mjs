import assert from "node:assert/strict";
import test from "node:test";
import {DashboardSession} from "../../crates/dashboard-web/browser/session.mjs";
import {queryFor, describePage, ticketFor} from "../../crates/dashboard-web/browser/explorer.mjs";

test("only an explicit bounded traversal asks for neighbors", () => {
    assert.deepEqual(queryFor("find", "memo"), {query:"memo", page_size:8});
    assert.deepEqual(queryFor("neighborhood", "urn:a", "urn:edge", 2),
        {root:"urn:a", predicates:["urn:edge"], depth:2, direction:"both", page_size:4});
    for (const depth of [-1, 3, 1.5]) assert.throws(() => queryFor("neighborhood", "urn:a", "urn:b", depth));
    assert.throws(() => queryFor("neighborhood", "urn:a", "", 2));
    assert.throws(() => queryFor("delete", "urn:a"));
});

test("links require a current visible ticket and exact project", () => {
    const items = [{id:"demo",path:"/task/demo/",title:"Demo"}];
    assert.equal(ticketFor("urn:tixology:node:p:demo", "p", [{id:"demo"}]), undefined);
    assert.equal(ticketFor("urn:tixology:node:p:demo", "p", items), items[0]);
    assert.equal(ticketFor("urn:tixology:node:x:demo", "p", items), undefined);
    assert.equal(ticketFor("urn:tixology:node:p:hidden", "p", items), undefined);
});

test("partial and bounded pages never imply a complete count", () => {
    assert.match(describePage({items:[], complete:true}), /No readable/);
    assert.match(describePage({items:[], complete:false}), /Partial/);
    assert.match(describePage({items:[{}], truncated:true, cursor:"next"}), /limit/);
    assert.match(describePage({entities:[{}],cursor:"next"}), /Next/);
});

test("require active grant before each operation, recheck after read, drop stale responses", async () => {
    const target = {project:"demo",scope:"/spec/"};
    const key = "2".repeat(64);
    const ok = {status:200,data:{version:1,...target,browser_key:key,valid_for:15,items:[],has_more:false}};
    let revoked = false;
    const calls = [];
    const session = new DashboardSession(async message => {
        if (message.action==="open") return {state:"ready",publicKey:key};
        calls.push(message.operation.op);
        if (message.operation.op==="rdf") {
            revoked = true;
            return {status:200,data:{items:[{iri:"urn:hidden"}]}};
        }
        return revoked ? {status:403} : ok;
    });
    await assert.rejects(session.rdf("find",queryFor("find","demo")));
    await session.openTarget(target);
    calls.length=0;
    await assert.rejects(session.rdf("find",queryFor("find","demo")));
    assert.deepEqual(calls,["access","rdf","access"]);
    session.clear();
    await assert.rejects(session.rdf("find",queryFor("find","demo")));
});
