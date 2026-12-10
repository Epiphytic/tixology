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
    "--disable-background-networking", "--disable-default-apps", "--disable-extensions",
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
    if (input.startsWith("{")) {
        await checkQualifiedCommands(actions, JSON.parse(input));
    } else {
        await checkDashboardFixture(actions, input);
    }
} finally {
    socket?.close();
    chrome.kill();
    await Promise.race([exited, delay(5000, undefined, { ref: false })]);
    await rm(profile, { recursive: true, force: true, maxRetries: 3 });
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
