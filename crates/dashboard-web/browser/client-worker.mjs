// Transport and persistence only. Signing and graph navigation use Rust/Wasm.
let signer;
let auth;
let graph;
let pending = Promise.resolve();
const RESPONSE_LIMIT = 64 * 1024;

async function open(create) {
    auth ??= import("./auth.js").then(async module => {
        await module.default();
        return module;
    });
    const { BrowserSigner } = await auth;
    signer ??= await BrowserSigner.load(create);
    if (!signer) return { existing: false };
    return { existing: signer.existing(), publicKey: signer.public_key() };
}

async function boundedText(response) {
    if (!response.body) return "";
    const stream = response.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let text = "";
    let size = 0;
    try {
        for (;;) {
            const { done, value } = await stream.read();
            if (done) break;
            size += value.byteLength;
            if (size > RESPONSE_LIMIT) {
                await stream.cancel();
                throw new Error("response limit exceeded");
            }
            text += decoder.decode(value, { stream: true });
        }
        return text + decoder.decode();
    } finally {
        stream.releaseLock();
    }
}

function perform(project, operation) {
    switch (operation.op) {
        case "task": return signer.task(project, operation.id);
        case "tasks":
            if (!Number.isInteger(operation.limit) || operation.limit < 1 || operation.limit > 100) {
                throw new Error("invalid dashboard limit");
            }
            return signer.tasks(project, operation.branch, operation.limit);
        case "pair": return signer.pair(project, operation.invitation_id, operation.secret);
        case "invitation_receipt": return signer.invitation_receipt(project, operation.invitation_id);
        default: throw new Error("unknown dashboard operation");
    }
}

async function dispatch(data) {
    switch (data.action) {
        case "open":
            return open(data.create === true);
        case "operation": {
            if (!signer) throw new Error("dashboard key unavailable");
            const reply = await perform(data.project, data.operation);
            if (!reply.ok) {
                await reply.body?.cancel();
                return { status: reply.status, data: null };
            }
            return { status: reply.status, data: JSON.parse(await boundedText(reply)) };
        }
        case "graph":
            graph ??= import("./graph.js").then(async module => {
                await module.default();
                return module;
            });
            return JSON.parse((await graph).phase_graph(data.page, data.root, data.branch));
        default:
            throw new Error("unknown dashboard operation");
    }
}

self.onmessage = ({ data }) => {
    pending = pending.then(async () => {
        try {
            self.postMessage({ id: data.id, value: await dispatch(data) });
        } catch {
            self.postMessage({ id: data.id, error: "dashboard operation failed" });
        }
    });
};
