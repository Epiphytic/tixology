// Disposable browser qualification driver. The worker owns the key and transport.
const query = new URLSearchParams(location.search);
const step = query.get("case");
const resultPath = "/result/" + query.get("result");
history.replaceState(null, "", "/");
const project = "dashboard-browser-proof";
const nodePath = `/projects/${project}/nodes/synthetic`;
const workers = [];
function browserClient(path = "/client-worker.mjs") {
    const worker = new Worker(path, { type: "module" });
    workers.push(worker);
    return (action, input = {}) => new Promise((resolve, reject) => {
        const id = crypto.randomUUID();
        const receive = ({ data }) => {
            if (data.id !== id) return;
            worker.removeEventListener("message", receive);
            if (data.error) reject(new Error(data.error));
            else resolve(data.value);
        };
        worker.addEventListener("message", receive);
        worker.postMessage({ action, id, ...input });
    });
}
const ask = browserClient();
const task = { project, operation: { op: "task", id: "synthetic" } };

async function refused(client) {
    try {
        await client("operation", task);
        return false;
    } catch {
        return true;
    }
}

function requestResult(request) {
    return new Promise((resolve, reject) => {
        request.onsuccess = () => resolve(request.result);
        request.onerror = () => reject(request.error);
        request.onblocked = () => reject(new Error("fixture storage blocked"));
    });
}

function enrollInTwoTabs() {
    const other = window.open("/?case=race-peer", "_blank");
    if (!other) throw new Error("fixture tab unavailable");
    const exchange = new Promise((resolve, reject) => {
        let local;
        const receive = ({ source, origin, data }) => {
            if (source !== other || origin !== location.origin) return;
            if (data === "ready") {
                other.postMessage("enroll", origin);
                local = ask("enroll");
            } else {
                window.removeEventListener("message", receive);
                if (data.error) reject(new Error(data.error));
                else resolve(Promise.all([local, data]));
            }
        };
        window.addEventListener("message", receive);
    });
    return exchange.finally(() => other.close());
}

async function lifecycle() {
    const missing = await ask("open", { create: true });
    const [left, right] = await enrollInTwoTabs();
    const fingerprint = left.publicKey;
    const db = await requestResult(indexedDB.open("tix-dashboard"));
    const record = await requestResult(db.transaction("keys").objectStore("keys").get("viewer"));
    db.close();

    const peer = browserClient();
    const opened = await peer("open");
    await ask("logout");
    const loggedOut = await refused(ask);
    const afterLogout = await ask("open");
    const stale = browserClient();
    await stale("open");
    const removed = await ask("removeDevice");
    const deniedAfterRemoval = await refused(peer);
    const afterRemoval = await ask("open");
    const replacement = await ask("enroll");
    const staleRemoval = await stale("removeDevice");
    const replacementUnchanged = (await browserClient()("open")).publicKey === replacement.publicKey;
    await requestResult(indexedDB.deleteDatabase("tix-dashboard"));
    const deniedAfterClear = await refused(ask);
    const afterClear = await ask("open");
    return {
        case: step,
        missing: missing.state,
        sameKey: fingerprint === right.publicKey && fingerprint === opened.publicKey,
        exactlyOneNew: left.existing !== right.existing,
        validFingerprint: /^[0-9a-f]{64}$/.test(fingerprint),
        encrypted: Object.keys(record).sort().join(",") === "iv,sealed,wrapping"
            && record.iv.length === 12 && record.sealed.byteLength === 48 && !record.wrapping.extractable,
        loggedOut,
        reopened: afterLogout.publicKey === fingerprint,
        removed: removed.state === "removed" && removed.publicKey === fingerprint,
        deniedAfterRemoval,
        requiresEnrollment: afterRemoval.state === "missing" && !!afterRemoval.guidance,
        changedKey: !!replacement.publicKey && replacement.publicKey !== fingerprint,
        staleRemovalRefused: staleRemoval.state === "missing" && replacementUnchanged,
        deniedAfterClear,
        cleared: afterClear.state === "missing",
    };
}

async function run() {
    if (step === "lifecycle") return lifecycle();
    if (step === "storage-denied") {
        const blocked = browserClient("/storage-denied-worker.mjs");
        const opened = await blocked("enroll");
        return { case: step, state: opened.state, guidance: !!opened.guidance,
            noKey: !opened.publicKey, refused: await refused(blocked) };
    }
    const start = performance.now();
    const creating = step === "new" || step === "private-enroll";
    const opened = await ask(creating ? "enroll" : "open");
    if (step === "private-enroll" || step === "private-restart") {
        return { case: step, state: opened.state, key: !!opened.publicKey };
    }
    const out = { case: step, stored: opened.existing };
    if (step === "other-port" || step === "fresh-profile") return out;
    out.key = opened.publicKey;
    if (step === "new") out.unsigned = (await fetch(nodePath)).status;
    const sent = performance.now();
    const read = operation => ask("operation", { project, operation });
    const reply = await read({ op: "task", id: "synthetic" });
    out.signed = reply.status;
    out.marker = reply.data?.title === "synthetic protected title";
    out.read_ms = Math.round(performance.now() - sent);
    out.startup_ms = Math.round(performance.now() - start);
    if (step === "return") {
        out.sibling = (await read({ op: "task", id: "sibling" })).status;
        out.signed_post = (await read({ op: "tasks", branch: "/task/visible/", limit: 1 })).status;
        const golden = await (await fetch("/golden-graph.json")).json();
        out.graph = await ask("graph", { page: JSON.stringify(golden),
            root: "phase", branch: "/task/phase/" });
    }
    return out;
}

if (step === "race-peer") {
    const parent = window.opener;
    window.addEventListener("message", async ({ source, origin, data }) => {
        if (source !== parent || origin !== location.origin || data !== "enroll") return;
        const enrollment = await ask("enroll").catch(error => ({ error: error.name }));
        parent.postMessage(enrollment, origin);
        for (const worker of workers) worker.terminate();
    });
    parent.postMessage("ready", location.origin);
} else {
    const report = await run().catch(error => ({ case: step, error: error.name }));
    for (const worker of workers) worker.terminate();
    await fetch(resultPath, { method: "POST", body: JSON.stringify(report) });
}
