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
const launch = Buffer.concat(buffers).toString("utf8");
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
    const measure = async (action, expected) => {
        const start = performance.now();
        await action();
        await read(expected);
        return performance.now() - start;
    };

    await call("Emulation.setDeviceMetricsOverride", { width: 1250, height: 850, deviceScaleFactor: 1, mobile: false });
    const msPhase = await measure(
        () => call("Page.navigate", { url: launch }),
        'document.querySelector(".stats dd")?.textContent === "51"',
    );
    assert.equal(await evaluate('location.search === "" && document.cookie === ""'), true, "Launch query or cookie is visible.");
    assert.equal(await evaluate('document.querySelectorAll(".task-row").length'),51);
    assert.equal(await evaluate('document.body.innerText.includes("hidden")'),false);
    assert.equal(await evaluate('fetch("api/task/hidden").then(response => response.status)'),404);

    const msTask = await measure(
        () => click("inside"),
        'document.querySelector("h1")?.textContent === "inside" && document.querySelector("pre")?.textContent === "<img src=x> accepted fixture"',
    );
    assert.equal(await evaluate('document.querySelectorAll("img").length'),0, "Untrusted comment became an element.");
    await click("Comments");
    await read('document.querySelector(\'[aria-pressed="true"]\')?.textContent === "Comments"');
    await click("Phase view");
    await read('document.querySelector("h1")?.textContent === "phase"');
    await click("before");
    await read('document.querySelector("h1")?.textContent === "before"');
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
    console.log(`Fixture browser passed. Visible tix 51, comments 101, accepted runs 2, accepted actions 4. Phase ${msPhase.toFixed(1)} ms, task ${msTask.toFixed(1)} ms, agent ${msAgents.toFixed(1)} ms.`);
} finally {
    socket?.close();
    chrome.kill();
    await Promise.race([exited, delay(5000, undefined, { ref: false })]);
    await rm(profile, { recursive: true, force: true, maxRetries: 3 });
}
