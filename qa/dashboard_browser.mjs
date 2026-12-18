// Exercise the embedded dashboard in a disposable Chrome profile.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { access, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const candidates = process.env.A5_CHROME ? [process.env.A5_CHROME] : [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
];

async function findBrowser() {
    for (const candidate of candidates) {
        try {
            await access(candidate);
            return candidate;
        } catch {}
    }
    throw new Error("Chrome was not found. Set A5_CHROME to its executable.");
}

async function until(action, message) {
    const end = performance.now() + 12000;
    while (performance.now() < end) {
        const result = await action();
        if (result) return result;
        await delay(40);
    }
    throw new Error(message);
}

const buffers = [];
for await (const chunk of process.stdin) buffers.push(chunk);
const input = Buffer.concat(buffers).toString("utf8");
const browser = await findBrowser();
const profile = await mkdtemp(path.join(os.tmpdir(), "tix-dashboard-fixture-"));
const chrome = spawn(browser, [
    "--headless=new", "--remote-debugging-port=0", "--user-data-dir=" + profile,
    "--use-mock-keychain", "--password-store=basic", "--disable-breakpad",
    "--disable-background-networking", "--disable-component-update", "--no-proxy-server",
    "--disable-default-apps", "--disable-extensions",
    "--no-first-run", "--no-default-browser-check", "about:blank",
], { stdio: "ignore" });
const exited = once(chrome, "exit");
let socket;

try {
    const port = await until(async () => {
        try {
            return (await readFile(path.join(profile, "DevToolsActivePort"), "utf8")).split("\n")[0];
        } catch {
            return null;
        }
    }, "Chrome did not publish a debugger port.");
    const tabs = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
    const tab = tabs.find(item => item.type === "page");
    assert.ok(tab, "Chrome did not open a fixture tab.");
    socket = new WebSocket(tab.webSocketDebuggerUrl);
    await once(socket, "open");
    let sequence = 0;
    const pending = new Map();
    socket.addEventListener("message", ({ data }) => {
        const packet = JSON.parse(data);
        const callback = pending.get(packet.id);
        if (!callback) return;
        pending.delete(packet.id);
        callback(packet);
    });
    const call = (method, params = {}) => new Promise((resolve, reject) => {
        const id = ++sequence;
        const timeout = setTimeout(() => {
            pending.delete(id);
            reject(new Error(`Chrome timed out during ${method}.`));
        }, 10000);
        pending.set(id, packet => {
            clearTimeout(timeout);
            if (packet.error) reject(new Error(`Chrome rejected ${method}.`));
            else resolve(packet.result);
        });
        socket.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
        const result = await call("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
        if (result.exceptionDetails) throw new Error("Fixture page evaluation failed.");
        return result.result.value;
    };
    const click = label => evaluate(`Array.from(document.querySelectorAll("button")).find(button => button.textContent === ${JSON.stringify(label)})?.click()`);
    const read = expression => until(() => evaluate(expression), "The browser did not display the expected view.");
    const fixture = async action => assert.equal(
        await evaluate(`fetch("fixture/${action}").then(response => response.status)`), 204,
    );
    const commands = () => evaluate('Array.from(document.querySelectorAll(".command-history pre"), node => node.textContent)');
    const has = (selector, value) => `document.querySelector(${JSON.stringify(selector)})?.textContent.includes(${JSON.stringify(value)})`;
    const measure = async (action, expected) => {
        const start = performance.now();
        await action();
        await read(expected);
        return performance.now() - start;
    };

    const actions = { call, click, commands, evaluate, fixture, has, measure, read };
    if (process.argv[2] === "--managed") {
        await checkManaged(actions);
    } else if (input.startsWith("{")) {
        const qualification = JSON.parse(input);
        if (qualification.standalone) await checkStandaloneCommands(actions, qualification);
        else await checkQualifiedCommands(actions, qualification);
    } else {
        await checkDashboardFixture(actions, input);
    }
} finally {
    socket?.close();
    chrome.kill();
    await Promise.race([exited, delay(5000, undefined, { ref: false })]);
    await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}

async function checkStandaloneCommands({ call, click, evaluate, measure, read }, { launch, standalone }) {
    const { ticket, sibling, path, entries } = standalone;
    const api = route => evaluate(`fetch(${JSON.stringify("api/" + route)}).then(async response => {
        if (!response.ok) throw new Error("Dashboard API request failed.");
        return response.json();
    })`);
    const projectEntry = entry => [entry.command, entry.exit_code, entry.completed_at_ms];
    const outcome = entry => [entry[0], `Exit code ${entry[1]}`];
    const shown = selector => evaluate(`Array.from(document.querySelectorAll(${JSON.stringify(selector)}),
        row => [row.querySelector("pre")?.textContent, row.querySelector("strong")?.textContent])`);
    const msPhase = await measure(
        () => call("Page.navigate", { url: launch }),
        'document.querySelectorAll(".task-row .latest-command pre").length === 1',
    );
    assert.equal(await evaluate('location.search === "" && document.cookie === ""'), true);
    const phase = await api("phase");
    assert.equal(phase.root, ticket);
    assert.equal(phase.root_path, path);
    assert.deepEqual(phase.counts, { total: 1, open: 0, claimed: 0, completed: 1 });
    assert.deepEqual(phase.nodes.map(node => [node.id, node.status]), [[ticket, "completed"]]);
    const [node] = phase.nodes;
    assert.equal(node.latest_command_unavailable, false);
    assert.ok(JSON.stringify(projectEntry(node.latest_command)) === JSON.stringify(entries[0]),
        "Latest command differs from the receipt.");
    assert.ok(JSON.stringify(await shown(".latest-command")) === JSON.stringify([outcome(entries[0])]),
        "Latest command display differs from the receipt.");

    const msTask = await measure(
        () => click(node.title),
        'document.querySelectorAll(".command-history li pre").length > 0',
    );
    const detail = await api("task/" + ticket);
    assert.deepEqual([detail.task.id, detail.task.path, detail.task.status], [ticket, path, "completed"]);
    const history = detail.command_history;
    assert.equal(history.state, "ready");
    assert.equal(history.next_cursor, null);
    assert.ok(JSON.stringify(history.entries.map(projectEntry)) === JSON.stringify(entries),
        "Ordered command history differs from the receipt.");
    assert.ok(JSON.stringify(await shown(".command-history li")) === JSON.stringify(entries.map(outcome)),
        "Ordered command display differs from the receipt.");
    const marker = "sk-fixture-command-qualification-000000";
    assert.equal(JSON.stringify([phase, detail]).includes(marker), false);
    assert.equal(await evaluate(`document.body.innerText.includes(${JSON.stringify(marker)})`), false);
    const siblingStatus = await evaluate(
        `fetch(${JSON.stringify("api/task/" + sibling)}).then(response => response.status)`,
    );
    assert.equal(siblingStatus, 404);
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await read('document.documentElement.scrollWidth <= 390');
    console.log(JSON.stringify({
        rendered_commands: entries.length, sibling_http_status: siblingStatus,
        phase_ms: Math.round(msPhase), detail_ms: Math.round(msTask),
    }));
}

async function checkQualifiedCommands({ call, click, commands, evaluate, has, measure, read }, input) {
    const msPhase = await measure(
        () => call("Page.navigate", { url: input.launch }),
        has(".task-row .latest-command pre", "git [redacted]"),
    );
    assert.equal(await evaluate('document.querySelectorAll(".task-row").length'), 1);
    assert.equal(await evaluate(has(".latest-command", "Exit code 0")), true);
    const msTask = await measure(
        () => click("first"),
        'document.querySelectorAll(".command-history li").length === 9',
    );
    assert.deepEqual(await commands(), Array(9).fill("git [redacted]"));
    assert.deepEqual(
        await evaluate('Array.from(document.querySelectorAll(".command-history li strong"), node => node.textContent)'),
        [0, 7, 0, 0, 0, 0, 7, 0, 0].map(code => "Exit code " + code),
    );
    assert.equal(await evaluate('document.body.innerText.includes("sk-fixture-command-qualification-000000")'), false);
    assert.equal(await evaluate('fetch("api/task/second").then(response => response.status)'), 404);
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    await read('document.documentElement.scrollWidth <= 390');
    console.log(JSON.stringify({
        rendered_commands: 9, sibling_http_status: 404,
        phase_ms: Math.round(msPhase), detail_ms: Math.round(msTask),
    }));
}

async function checkDashboardFixture({ call, click, commands, evaluate, fixture, has, measure, read }, launch) {
    await call("Emulation.setDeviceMetricsOverride", { width: 1250, height: 850, deviceScaleFactor: 1, mobile: false });
    const msPhase = await measure(
        () => call("Page.navigate", { url: launch }),
        'document.querySelector(".stats dd")?.textContent === "52"',
    );
    const startup = await evaluate(`[
        ...performance.getEntriesByType("navigation"),
        ...performance.getEntriesByType("resource"),
    ].map(entry => ({
        resource: new URL(entry.name).pathname.split("/").at(-1) || "document",
        encoded_bytes: entry.encodedBodySize,
        transfer_bytes: entry.transferSize,
    }))`);
    console.log(JSON.stringify({ first_useful_phase_ms: msPhase, startup }));
    assert.equal(await evaluate('location.search === "" && document.cookie === ""'), true, "Launch query or cookie is visible.");
    assert.equal(await evaluate('document.querySelectorAll(".task-row").length'),52);
    assert.equal(await evaluate('document.body.innerText.includes("hidden")'),false);
    assert.equal(await evaluate('fetch("api/task/hidden").then(response => response.status)'),404);
    await read(has(".task-row .latest-command pre", "printf '<img src=x>' [REDACTED]"));
    assert.equal(await evaluate(has(".latest-command:has(pre)", "Exit code 7")), true);

    const msTask = await measure(
        () => click("inside"),
        'document.querySelector("h1")?.textContent === "inside" && [...document.querySelectorAll(".panel")].find(panel => panel.querySelector("h2")?.textContent === "Latest accepted comment")?.querySelector("pre")?.textContent === "<img src=x> accepted fixture"',
    );
    assert.equal(await evaluate('document.querySelectorAll("img").length'),0, "Untrusted comment became an element.");
    await click("Phase view");
    await read('document.querySelector("h1")?.textContent === "phase"');
    await click("history");
    await read('document.querySelector("h1")?.textContent === "history"');
    await read(has(".command-history", "42 ms"));
    assert.equal(await evaluate(`document.querySelector(".command-history .event-meta span").textContent
        === "Completed " + new Date(1700000000123).toLocaleString()`), true);
    assert.equal(await evaluate(has(".timeline", "Unknown action")), false);
    assert.equal(await evaluate(has(".timeline", "src/history.rs")), true);
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    assert.equal(await evaluate('document.documentElement.scrollWidth <= 390'), true);
    await call("Emulation.setDeviceMetricsOverride", { width: 1250, height: 850, deviceScaleFactor: 1, mobile: false });
    assert.equal(await evaluate(has(".command-history", "Exit code 7")), true);
    assert.equal(await evaluate('document.querySelectorAll("img").length'), 0, "Untrusted command became an element.");
    assert.deepEqual(await commands(), [
        "printf '<img src=x>' [REDACTED]",
        "x".repeat(1024),
        ...Array.from({ length: 18 }, (_, index) => `command ${String(19 - index).padStart(2, "0")}`),
    ]);
    await evaluate(`(() => {
        const button = [...document.querySelectorAll(".command-history button")]
            .find(button => button.textContent === "Older commands");
        button.focus();
        button.click();
    })()`);
    await read(has(".command-history", "Signal 15"));
    assert.deepEqual(await commands(), ["command 01", "command 00"]);
    assert.equal(await evaluate('document.activeElement === document.querySelector(".command-history h2")'), true);
    assert.equal(await evaluate(has(".command-history", "Older commands")), false);
    const olderReads = String.raw`performance.getEntriesByType("resource").filter(entry => /\/api\/task\/history\/[a-f0-9]{32}$/.test(entry.name)).length`;
    const beforeAppend = await evaluate(olderReads);
    await fixture("append");
    await read(`${olderReads} > ${beforeAppend}`);
    assert.deepEqual(await commands(), ["command 01", "command 00"]);
    await click("Newest commands");
    await read(has(".command-history pre", "live command 1"));
    assert.equal((await commands()).length, 20);
    await click("Phase view");
    await read(has(".latest-command pre", "live command 1"));
    await fixture("append");
    await read(has(".latest-command pre", "live command 2"));
    await click("history");
    await read(has(".command-history pre", "live command 2"));
    await fixture("append");
    await read(has(".command-history pre", "live command 3"));
    await click("Older commands");
    await read(has(".command-history", "Signal 15"));
    assert.deepEqual(await commands(), ["command 04", "command 03", "command 02", "command 01", "command 00"]);
    const cursor = await evaluate('fetch("api/task/history").then(response => response.json()).then(data => data.command_history.next_cursor)');
    for (const target of [
        `hidden/${cursor}`,
        `history/A${cursor.slice(1).toUpperCase()}`,
        `history/${cursor.slice(1)}`,
        "history/x?limit=1",
        `history/${cursor}/extra`,
    ]) {
        assert.equal(await evaluate(`fetch(${JSON.stringify("api/task/" + target)}).then(response => response.status)`), 404);
    }
    assert.deepEqual(await evaluate(`fetch("api/task/before/${cursor}").then(response => response.json()).then(data => data.command_history)`), { state: "expired" });
    await click("Phase view");
    await read('document.querySelector("h1")?.textContent === "phase"');
    await click("before");
    await read(has(".command-history", "No completed commands."));
    assert.equal(await evaluate(has(".command-history", "Newest commands")), false);
    await click("Phase view");
    await read(has(".latest-command pre", "live command 3"));
    await click("history");
    await read(has(".command-history pre", "live command 3"));
    await click("Older commands");
    await read(has(".command-history", "Signal 15"));
    await fixture("fail-history");
    await click("Newest commands");
    await read(has(".command-history", "Command history could not be read."));
    assert.equal(await evaluate(has(".command-history", "no longer available")), false);
    assert.deepEqual(await commands(), []);
    await fixture("restore-history");
    await read(has(".command-history pre", "live command 3"));
    await click("Older commands");
    await read(has(".command-history", "Signal 15"));
    await fixture("purge");
    await read(has(".command-history", "This command history page is no longer available."));
    assert.equal(await evaluate(has(".command-history", "Command history could not be read.")), false);
    assert.deepEqual(await commands(), []);
    await click("Newest commands");
    await read(has(".command-history", "No completed commands."));
    await click("Comments");
    await read('document.querySelector(\'[aria-pressed="true"]\')?.textContent === "Comments"');
    await click("Phase view");
    await read('document.querySelector("h1")?.textContent === "phase"');
    await click("before");
    await read('document.querySelector("h1")?.textContent === "before"');
    await read(has(".command-history", "No completed commands."));
    assert.equal(await evaluate('document.body.innerText.includes("live command")'), false);
    await click("Files");
    await read('document.querySelector(".timeline")?.innerText.includes("src/file-1.rs")');
    await click("Git");
    await read('document.body.innerText.includes("No matching evidence.")');
    const msAgents = await measure(
        () => click("Agent runs"),
        'document.querySelectorAll(".run").length === 2',
    );
    assert.equal(await evaluate('document.body.innerText.includes("Accepted run history")'),true);
    assert.equal(await evaluate('document.body.innerText.includes("Verified current claim")'),true);
    if (process.env.A5_SCREENSHOT) {
        const shot = await call("Page.captureScreenshot", { format: "png" });
        await writeFile(process.env.A5_SCREENSHOT, Buffer.from(shot.data, "base64"));
    }
    await call("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
    assert.equal(await evaluate('document.documentElement.scrollWidth <= 390'),true);
    console.log(`Fixture browser passed. Visible tix 52, comments 101, accepted runs 2, accepted actions 4. Phase ${msPhase.toFixed(1)} ms, task ${msTask.toFixed(1)} ms, agent ${msAgents.toFixed(1)} ms.`);
}

async function checkManaged({ evaluate }) {
    const script = await readFile(new URL("../crates/cli/src/dashboard/dashboard.js", import.meta.url), "utf8");
    const result = await evaluate(`(async () => {
        document.body.innerHTML = '<button id="phase-link"></button><div id="connection"></div><main id="view"></main>';
        let reply;
        const fetch = async () => ({ok: Boolean(reply), status: 404, json: async () => reply});
        ${script}
        controller.abort();
        selected = {kind:"task", id:"work"};
        const kinds = ["ticket","assignment","session","command","artifact","reviewer"];
        const nodes = kinds.map((kind,i) => ({kind,id:i ? "r"+i : "work"}));
        Object.assign(nodes[2], {observed:"stalled",desired:"running",holdReason:"capacity"});
        const relations = ["assigned","session","command","artifact","review"];
        const edges = nodes.slice(1).map((node,i) => ({from:nodes[i].id,to:node.id,kind:relations[i]}));
        nodes.push({kind:"host",id:"mac",capacity:{used:2,total:8}});
        edges.push({from:"mac",to:"r2",kind:"hosts"});
        const graph = {scope:"supervisor", observedAtMs:Date.now(), nodes, edges};
        const data = {task:{title:"Fixture",path:"/task/work/",id:"work"},comments:[],actions:[],
            command_history:{state:"ready",entries:[]},managedGraph:graph};
        async function show(value) {
            reply = value;
            await refresh(new AbortController().signal);
            clearTimeout(timer);
        }
        await show(data);
        const path = [];
        for (const i of [0,1,2,3,4,5,4,3,2,1,0]) {
            if (path.length) document.querySelector('.managed button[data-resource="'+nodes[i].id+'"]')?.click();
            path.push(document.querySelector(".managed h3")?.textContent);
            if (i === 2 && !["running","stalled","capacity"].every(x => view.textContent.includes(x))) return "missing state";
        }
        for (const id of ["r1","r2","mac"]) document.querySelector('.managed button[data-resource="'+id+'"]')?.click();
        if (!view.textContent.includes("2 of 8")) return "missing capacity";
        await show({...data,managedGraph:undefined});
        if (view.querySelector(".managed")) return "retained unavailable scope";
        await show({...data,managedGraph:{stale:true}});
        if (!view.textContent.includes("stale") || view.textContent.includes("r2")) return "stale graph";
        await show(data);
        if (!view.querySelector(".managed h3")) return "missing reconnect";
        await show(null);
        if (view.querySelector(".managed")) return "retained revoked graph";
        return path;
    })()`);
    assert.deepEqual(result, ["ticket work","assignment r1","session r2","command r3","artifact r4",
        "reviewer r5","artifact r4","command r3","session r2","assignment r1","ticket work"]);
}
