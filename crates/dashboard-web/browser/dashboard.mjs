import {explorer} from "./explorer.mjs";
import {platformInspector} from "./platform.mjs";
import { parseFragmentIntent, statusBoard } from "./status.mjs";
import { DashboardSession, parseInvitation, validTarget } from "./session.mjs";
import { selection } from "./selection.mjs";

const fragment = location.hash;
const hasQuery = location.search !== "";
const fragmentIntent = parseFragmentIntent(fragment);
if (fragment || hasQuery) history.replaceState(null, "", location.pathname);

const byId = id => document.getElementById(id);
const status = byId("status");
const form = byId("invitation");
const pairing = byId("pairing");
const view = byId("view");
const items = byId("items");
const scopeTitle = byId("scope-title");
const open = byId("open");
const pair = byId("pair");
const logout = byId("logout");
const controls = [...document.querySelectorAll("#access button")];
const denied = "Dashboard access is unavailable. Open the paired dashboard again or ask the issuer for a new invitation.";

let closeExplorer;
let closePlatform;
let activeStatus;
let pendingRoute = fragmentIntent.kind === "deep-link" ? fragmentIntent.route : null;
let worker;
let requestId = 0;
let requests = new Map();
let revision = 0;
let expiry;
let polling;
let pendingTarget;
let storedTarget;
let storageWrites = Promise.resolve();
let reviewedTarget;
let invitation;

function send(message) {
    if (!worker) {
        worker = new Worker(new URL("./client-worker.mjs", import.meta.url), {type:"module"});
        worker.addEventListener("message", ({data}) => {
            const request = requests.get(data.id);
            if (!request) return;
            requests.delete(data.id);
            clearTimeout(request.timer);
            if (data.error) request.reject(new Error("dashboard operation failed"));
            else request.resolve(data.value);
        });
        worker.addEventListener("error", () => clear(denied));
    }
    const id = ++requestId;
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
            requests.delete(id);
            reject(new Error("dashboard request expired"));
        }, 8000);
        requests.set(id, {resolve, reject, timer});
        worker.postMessage({id, ...message});
    });
}

const session = new DashboardSession(send);

function remembered() {
    return pendingTarget || storedTarget?.target || null;
}

function saveSelection(value) {
    storedTarget = value;
    storageWrites = storageWrites.catch(() => {}).then(() => selection(value));
    return storageWrites.catch(() => {});
}

async function remember(target) {
    pendingTarget = target;
    await saveSelection({target, auto: true});
}

function routeHash(route) {
    if (route?.view === "task" && typeof route.id === "string") return `#view=task&id=${route.id}`;
    if (route?.view === "phase" && typeof route.id === "string") return `#view=phase&id=${route.id}`;
    return "";
}

function clear(message, {dropTarget = false, preserveRoute = false} = {}) {
    revision += 1;
    if (preserveRoute) {
        const current = activeStatus?.route();
        if (current && (current.view === "task" || current.view === "phase")) {
            pendingRoute = current;
        }
    } else {
        pendingRoute = null;
    }
    closeExplorer?.();
    closeExplorer = undefined;
    closePlatform?.();
    closePlatform = undefined;
    activeStatus?.close();
    activeStatus = undefined;
    if (!preserveRoute && location.hash) history.replaceState(null, "", location.pathname);
    session.clear();
    worker?.terminate();
    worker = undefined;
    for (const request of requests.values()) {
        clearTimeout(request.timer);
        request.reject(new Error("dashboard view cleared"));
    }
    requests = new Map();
    clearTimeout(expiry);
    clearTimeout(polling);
    items.replaceChildren();
    scopeTitle.textContent = "";
    view.hidden = true;
    pairing.hidden = true;
    logout.hidden = true;
    reviewedTarget = undefined;
    for (const id of ["target-project","target-scope","fingerprint"]) byId(id).textContent = "";
    invitation = undefined;
    form.reset();
    form.hidden = false;
    if (dropTarget) {
        pendingTarget = undefined;
        saveSelection(null);
    }
    open.hidden = !(pendingTarget || remembered());
    controls.forEach(control => { control.disabled = false; });
    status.textContent = message;
}

function execute(action, message = denied) {
    const current = revision;
    controls.forEach(control => { control.disabled = true; });
    return (async () => {
        try {
            await action(() => current === revision);
        } catch {
            if (current === revision) clear(message);
        } finally {
            if (current === revision) controls.forEach(control => { control.disabled = false; });
        }
    })();
}

function arm(deadline) {
    clearTimeout(expiry);
    clearTimeout(polling);
    const current = revision;
    const remaining = deadline - performance.now();
    if (remaining <= 0) {
        clear("Dashboard access expired. Open the paired dashboard again.");
        return;
    }
    expiry = setTimeout(() => clear("Dashboard access expired. Open the paired dashboard again."), remaining);
    polling = setTimeout(async () => {
        try {
            const refreshed = await session.refresh();
            if (current === revision) arm(refreshed);
        } catch {
            if (current === revision) clear(denied);
        }
    }, Math.max(0, Math.min(4000, remaining / 2)));
}

function openDashboard(target) {
    if (document.hidden || document.prerendering || controls.some(control => control.disabled)) return;
    return execute(async current => {
        status.textContent = "Checking dashboard access.";
        const result = await session.openTarget(target);
        if (!current()) return;
        await remember(target);
        if (!current()) return;
        scopeTitle.textContent = `${target.project} ${target.scope}`;
        const tickets = [];
        items.replaceChildren(...result.items.map(item => {
            const row = document.createElement("li");
            const code = document.createElement("code");
            code.textContent = item.path;
            row.append(item.title, code);
            if (item.path.startsWith("/task/")) tickets.push({...item,row});
            return row;
        }));
        byId("more").hidden = !result.hasMore;
        const board = statusBoard(byId("status-board"), {
            loadOverview: async () => {
                const raw = await session.status(50);
                if (!raw) return null;
                return send({ action: "status_project", op: "project_status_board", input: { raw_json: JSON.stringify(raw) } });
            },
            loadTask: async id => {
                const raw = await session.taskDetail(id);
                if (!raw) return null;
                return send({ action: "status_project", op: "project_task_detail", input: { raw_json: JSON.stringify(raw) } });
            },
            loadPhase: async id => {
                const raw = await session.phaseDetail(id, 50);
                if (!raw) return null;
                return send({ action: "status_project", op: "project_phase_detail", input: { raw_json: JSON.stringify(raw) } });
            },
            onNavigate: hash => {
                if (current() && location.hash !== hash) history.pushState(null, "", location.pathname + hash);
            },
            onError: () => { if (current()) clear(denied); },
        });
        activeStatus = board;
        const initialRoute = pendingRoute;
        pendingRoute = null;
        await board.open(initialRoute);
        if (!current()) return;
        const initialHash = routeHash(initialRoute);
        if (initialHash && location.hash !== initialHash) {
            history.replaceState(null, "", location.pathname + initialHash);
        }
        closeExplorer = explorer(byId("ontology"), (action,body) => session.rdf(action,body),
            target.project, tickets, () => clear(denied));
        closePlatform = platformInspector(byId("platform"), request => send(request));
        view.hidden = false;
        logout.hidden = false;
        form.hidden = true;
        pairing.hidden = true;
        open.hidden = true;
        status.textContent = result.items.length ? "Dashboard access verified." : "No records in this scope.";
        arm(result.deadline);
    });
}

form.addEventListener("submit", event => {
    event.preventDefault();
    const fields = invitation || Object.fromEntries(new FormData(form));
    invitation = undefined;
    form.reset();
    execute(async current => {
        const target = await session.reviewInvitation(fields);
        if (!current()) return;
        byId("target-project").textContent = target.project;
        byId("target-scope").textContent = target.scope;
        byId("fingerprint").textContent = target.publicKey;
        form.hidden = true;
        pairing.hidden = false;
        logout.hidden = false;
        reviewedTarget = {project:target.project, scope:target.scope};
        expiry = setTimeout(() => clear("This invitation expired. Ask the issuer for a new one."),
            Math.max(0, target.deadline - performance.now()));
        status.textContent = "Review the verified invitation.";
    }, "This invitation cannot be reviewed. Check the link or ask for a new one.");
});

pair.addEventListener("click", () => execute(async current => {
    if (reviewedTarget) await remember(reviewedTarget);
    if (!current()) return;
    const target = await session.pairInvitation();
    if (!current()) return;
    await remember(target);
    if (!current()) return;
    clearTimeout(expiry);
    pairing.hidden = true;
    open.hidden = false;
    status.textContent = "Access requested. Ask the issuer to approve this browser, then open the paired dashboard.";
}, "This invitation cannot be paired. Ask the issuer for a new one."));

open.addEventListener("click", () => openDashboard(pendingTarget || remembered()));
logout.addEventListener("click", async () => {
    const target = remembered();
    clear("Signing out.");
    const current = revision;
    if (target) await saveSelection({target, auto: false});
    if (current === revision) status.textContent = "Signed out.";
});
byId("remove").addEventListener("click", () => {
    clear("Forgetting this browser.");
    return execute(async current => {
        const opened = await send({action:"open"});
        if (opened.state === "ready") {
            const removed = await send({action:"removeDevice"});
            if (removed.state !== "removed") throw new Error("browser identity could not be removed");
        } else if (opened.state !== "missing") {
            throw new Error("browser identity could not be read");
        }
        if (current()) clear("Browser identity forgotten. Ask the issuer to revoke the old grant and send a new invitation.", {dropTarget:true});
    }, "Browser identity could not be removed. Revoke the old grant with the issuer.");
});

function resumeDashboard() {
    if (storedTarget?.auto && view.hidden && pairing.hidden && !invitation) {
        openDashboard(storedTarget.target);
    }
}

addEventListener("hashchange", () => {
    if (!activeStatus || view.hidden) return;
    const intent = parseFragmentIntent(location.hash);
    if (intent.kind === "deep-link") activeStatus.navigate(intent.route);
    else if (intent.kind === "none") activeStatus.navigate({ view: "overview" });
});

addEventListener("pagehide", () => clear("Dashboard view cleared.", {preserveRoute: true}));
addEventListener("pageshow", event => {
    if (event.persisted) resumeDashboard();
});
document.addEventListener("visibilitychange", () => {
    if (document.hidden) clear("Dashboard view cleared.", {preserveRoute: true});
    else resumeDashboard();
});
document.addEventListener("prerenderingchange", resumeDashboard);

if (hasQuery) {
    clear("Use an invitation link with the pairing information in its fragment.");
} else if (fragmentIntent.kind === "invitation") {
    try {
        invitation = parseInvitation(fragment, location.origin);
        status.textContent = "Review the invitation before requesting access.";
        for (const input of form.querySelectorAll("input")) input.required = false;
    } catch {
        clear("This invitation link does not match this dashboard.");
    }
} else if (fragmentIntent.kind === "invalid") {
    clear("This invitation link does not match this dashboard.");
} else {
    selection().then(value => {
        if (storedTarget !== undefined || !validTarget(value?.target) || typeof value.auto !== "boolean") return;
        storedTarget = value;
        if (pairing.hidden) open.hidden = false;
        resumeDashboard();
    }).catch(() => {});
}
