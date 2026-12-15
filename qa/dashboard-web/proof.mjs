// Disposable browser qualification driver. The worker owns the key and transport.
const query = new URLSearchParams(location.search);
const step = query.get("case");
const resultPath = "/result/" + query.get("result");
history.replaceState(null, "", "/");
const project = "dashboard-browser-proof";
const nodePath = `/projects/${project}/nodes/synthetic`;
const worker = new Worker("/client-worker.mjs", { type: "module" });

function ask(action, input = {}) {
    return new Promise((resolve, reject) => {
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

async function run() {
    const start = performance.now();
    const opened = await ask("open", { create: step === "new" });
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

const report = await run().catch(error => ({ case: step, error: error.name }));
worker.terminate();
await fetch(resultPath, { method: "POST", body: JSON.stringify(report) });
