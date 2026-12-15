// Synthetic browser-only proof. No production invitation or key API.
const query = new URLSearchParams(location.search);
const step = query.get("case");
const resultPath = "/result/" + query.get("result");
history.replaceState(null, "", "/");

const encoder = new TextEncoder();
const hex = bytes => Array.from(bytes, value => value.toString(16).padStart(2, "0")).join("");
const random = size => crypto.getRandomValues(new Uint8Array(size));
const aad = encoder.encode(location.origin + "/tix-dashboard-key-v1");
const nodePath = "/projects/dashboard-browser-proof/nodes/synthetic";
const listPath = "/projects/dashboard-browser-proof/tasks/list";
const siblingPath = "/projects/dashboard-browser-proof/nodes/sibling";

const done = request => new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
});

async function database() {
    const request = indexedDB.open("dashboard-key-proof", 1);
    request.onupgradeneeded = () => request.result.createObjectStore("keys");
    return done(request);
}

async function readKey(db) {
    return done(db.transaction("keys").objectStore("keys").get("viewer"));
}

async function writeKey(db, value) {
    const tx = db.transaction("keys", "readwrite");
    const committed = new Promise((resolve, reject) => {
        tx.oncomplete = resolve;
        tx.onabort = () => reject(tx.error);
    });
    tx.objectStore("keys").add(value, "viewer");
    await committed;
}

async function newKey(db, schnorr) {
    const wrapping = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false,
        ["encrypt", "decrypt"]);
    const iv = random(12);
    const secret = schnorr.utils.randomSecretKey();
    try {
        const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, wrapping, secret);
        const record = { wrapping, iv, sealed };
        await writeKey(db, record);
        return record;
    } finally {
        secret.fill(0);
    }
}

async function signRequest(schnorr, secret, key, path, method = "GET", body = "") {
    const createdAt = Math.floor(Date.now() / 1000);
    const tags = [["u", new URL(path, location.origin).href], ["method", method], ["nonce", hex(random(16))]];
    if (body) tags.push(["payload", hex(new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(body))))]);
    const preimage = encoder.encode(JSON.stringify([0, key, createdAt, 27235, tags, ""]));
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", preimage));
    const event = { id: hex(digest), pubkey: key, created_at: createdAt, kind: 27235, tags,
        content: "", sig: hex(schnorr.sign(digest, secret, random(32))) };
    return "Nostr " + btoa(JSON.stringify(event));
}

async function run() {
    const start = performance.now();
    const db = await database();
    try {
        let record = await readKey(db);
        const out = { case: step, stored: !!record };
        if (step === "other-port" || step === "fresh-profile") return out;
        const { schnorr } = await import("@noble/curves/secp256k1.js");
        if (step === "new") record ??= await newKey(db, schnorr);
        if (!record) throw new Error("key-missing");
        try {
            await crypto.subtle.exportKey("raw", record.wrapping);
            out.nonexportable = false;
        } catch (error) {
            if (error.name !== "InvalidAccessError") throw error;
            out.nonexportable = true;
        }
        const secret = new Uint8Array(await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: record.iv, additionalData: aad }, record.wrapping, record.sealed));
        try {
            out.key = hex(schnorr.getPublicKey(secret));
            if (step === "new") out.unsigned = (await fetch(nodePath)).status;
            const authorization = await signRequest(schnorr, secret, out.key, nodePath);
            out.sign_ms = Math.round(performance.now() - start);
            const sent = performance.now();
            const response = await fetch(nodePath, { headers: { authorization } });
            out.signed = response.status;
            out.marker = (await response.json()).title === "synthetic protected title";
            out.read_ms = Math.round(performance.now() - sent);
            if (step === "return") {
                out.wrong_target = (await fetch(siblingPath, { headers: { authorization } })).status;
                const sibling = await signRequest(schnorr, secret, out.key, siblingPath);
                out.sibling = (await fetch(siblingPath, { headers: { authorization: sibling } })).status;
                const body = '{"path":"/task/visible/","limit":1}';
                const auth = await signRequest(schnorr, secret, out.key, listPath, "POST", body);
                const headers = { authorization: auth, "content-type": "application/json" };
                out.signed_post = (await fetch(listPath, { method: "POST", headers, body })).status;
                out.wrong_body = (await fetch(listPath, { method: "POST", headers, body: "{}" })).status;
            }
        } finally {
            secret.fill(0);
        }
        return out;
    } finally {
        db.close();
    }
}

const result = await run().catch(error => ({ case: step, error: error.name }));
await fetch(resultPath, { method: "POST", body: JSON.stringify(result) });
