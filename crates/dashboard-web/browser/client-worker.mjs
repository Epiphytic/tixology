// Transport and persistence only. Signing, graph navigation, and platform policy use Rust/Wasm.
let signer;
let auth;
let graph;
let platform;
let statusMod;
let pending = Promise.resolve();
const RESPONSE_LIMIT = 64 * 1024;

const PLATFORM_OPS = {
    validate_central_config: (m, i) => m.validate_central_config(i.toml ?? ""),
    resolve_central_config: (m, i) => m.resolve_central_config(i.repo_toml ?? "", i.overlay_toml ?? "", i.cli_overrides_json ?? ""),
    project_central_config: (m, i) => m.project_central_config(i.repo_toml ?? "", i.overlay_toml ?? "", i.cli_overrides_json ?? ""),
    validate_harness_mapping: (m, i) => m.validate_harness_mapping(i.json ?? ""),
    validate_runtime_profiles: (m, i) => m.validate_runtime_profiles(i.json ?? ""),
    admit_local_placement: (m, i) => m.admit_local_placement(i.request_json ?? ""),
    central_config_schema: m => m.central_config_schema(),
    validate_plugin_manifest_toml: (m, i) => m.validate_plugin_manifest_toml(i.toml ?? ""),
    validate_plugin_manifest_json: (m, i) => m.validate_plugin_manifest_json(i.json ?? ""),
    validate_plugin_registry_startup: (m, i) => m.validate_plugin_registry_startup(i.request_json ?? ""),
    project_plugin_registry: (m, i) => m.project_plugin_registry(i.request_json ?? ""),
    plugin_manifest_schema: m => m.plugin_manifest_schema(),
    verify_execution_brief: (m, i) => m.verify_execution_brief(i.request_json ?? ""),
    evaluate_path_policy: (m, i) => m.evaluate_path_policy(i.request_json ?? ""),
    classify_tool_access: (m, i) => m.classify_tool_access(i.request_json ?? ""),
    project_role_guidance: (m, i) => m.project_role_guidance(i.request_json ?? ""),
    resolve_hook_event: (m, i) => m.resolve_hook_event(i.request_json ?? ""),
};

function loadPlatform() {
    platform ??= import("./platform.js").then(async module => {
        await module.default();
        return module;
    }).catch(error => {
        platform = undefined;
        throw error;
    });
    return platform;
}

function loadStatus() {
    statusMod ??= import("./status.js").then(async module => {
        await module.default();
        return module;
    }).catch(error => {
        statusMod = undefined;
        throw error;
    });
    return statusMod;
}

const STATUS_OPS = {
    project_status_board: (m, i) => m.project_status_board(i.raw_json ?? ""),
    project_task_detail: (m, i) => m.project_task_detail(i.raw_json ?? ""),
    project_phase_detail: (m, i) => m.project_phase_detail(i.raw_json ?? ""),
    parse_deep_link: (m, i) => m.parse_deep_link(i.fragment ?? ""),
    project_fleet_status: (m, i) => m.project_fleet_status(i.raw_json ?? ""),
    project_doctor_status: (m, i) => m.project_doctor_status(i.raw_json ?? ""),
};

const MISSING = { state: "missing", existing: false,
    guidance: "Enroll this browser with a new invitation." };
const UNAVAILABLE = { state: "unavailable", existing: false,
    guidance: "Check browser storage. If the key cannot be recovered, revoke the old grant and enroll again." };

function forget() {
    signer?.free();
    signer = undefined;
}

async function open(create) {
    forget();
    try {
        auth ??= import("./auth.js").then(async module => {
            await module.default();
            return module;
        });
        const { BrowserSigner } = await auth;
        signer = await BrowserSigner.load(create);
        if (!signer) return MISSING;
        return { state: "ready", existing: signer.existing(), publicKey: signer.public_key() };
    } catch {
        return UNAVAILABLE;
    }
}

async function removeDevice() {
    if (!signer) return MISSING;
    const publicKey = signer.public_key();
    try {
        if (!await signer.remove()) return MISSING;
        return { state: "removed", publicKey,
            guidance: "Revoke the old grant with your issuer and enroll again with a new invitation." };
    } catch {
        return UNAVAILABLE;
    } finally {
        forget();
    }
}

async function requireCurrentSigner() {
    try {
        if (signer && await signer.is_current()) return;
    } catch {
        // Treat unavailable storage as unavailable signing authority.
    }
    forget();
    throw new Error("dashboard key unavailable");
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
        case "rdf": return signer.rdf(project,operation.action,JSON.stringify(operation.body));
        case "access": return signer.dashboard_access(project, operation.scope);
        case "read": return signer.dashboard_read(project, operation.scope, operation.limit);
        case "status": return signer.dashboard_status(project, operation.scope, operation.limit);
        case "task_detail": return signer.dashboard_task(project, operation.scope, operation.id);
        case "phase_detail": return signer.dashboard_phase(project, operation.scope, operation.phase, operation.limit);
        case "preview": return signer.invitation_preview(project, operation.invitation_id, operation.secret);
        case "pair": return signer.pair(project, operation.invitation_id, operation.secret);
        case "invitation_receipt": return signer.invitation_receipt(project, operation.invitation_id);
        default: throw new Error("unknown dashboard operation");
    }
}

async function dispatch(data) {
    switch (data.action) {
        case "open":
            return open(false);
        case "enroll":
            return open(true);
        case "logout":
            forget();
            return { state: "logged-out" };
        case "removeDevice":
            return removeDevice();
        case "operation": {
            await requireCurrentSigner();
            if (data.expectedKey !== undefined && signer.public_key() !== data.expectedKey) {
                throw new Error("dashboard identity changed");
            }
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
        case "platform":
            if (typeof data.op !== "string" || !Object.hasOwn(PLATFORM_OPS, data.op)) {
                throw new Error("unknown platform operation");
            }
            return JSON.parse(PLATFORM_OPS[data.op](await loadPlatform(), data.input ?? {}));
        case "status_project":
            if (typeof data.op !== "string" || !Object.hasOwn(STATUS_OPS, data.op)) {
                throw new Error("unknown status operation");
            }
            return JSON.parse(STATUS_OPS[data.op](await loadStatus(), data.input ?? {}));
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
