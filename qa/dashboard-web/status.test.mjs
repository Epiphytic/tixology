import assert from "node:assert/strict";
import test from "node:test";
import { parseFragmentIntent, renderDoctorStatus, renderFleetStatus, statusBoard } from "../../crates/dashboard-web/browser/status.mjs";

class FakeClassList {
    #set = new Set();
    add(...names) { names.forEach(n => this.#set.add(n)); }
    remove(...names) { names.forEach(n => this.#set.delete(n)); }
    contains(name) { return this.#set.has(name); }
    toString() { return [...this.#set].join(" "); }
}

class FakeElement {
    constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.children = [];
        this.parentNode = null;
        this.attributes = new Map();
        this.listeners = new Map();
        this.hidden = false;
        this.textContent = "";
        this.className = "";
        this.classList = new FakeClassList();
        this.tabIndex = -1;
        this.type = "";
        this.isConnected = true;
    }
    setAttribute(name, value) { this.attributes.set(name, String(value)); }
    getAttribute(name) { return this.attributes.get(name) ?? null; }
    removeAttribute(name) { this.attributes.delete(name); }
    addEventListener(type, fn) {
        const list = this.listeners.get(type) ?? [];
        list.push(fn);
        this.listeners.set(type, list);
    }
    dispatch(type, extra = {}) {
        const event = {
            type,
            target: this,
            preventDefault() {},
            stopPropagation() {},
            ...extra,
        };
        for (const fn of this.listeners.get(type) ?? []) fn(event);
    }
    append(...nodes) {
        for (const node of nodes) {
            if (node == null) continue;
            if (typeof node === "string" || typeof node === "number") {
                const text = new FakeElement("#text");
                text.textContent = String(node);
                text.parentNode = this;
                this.children.push(text);
            } else {
                node.parentNode = this;
                this.children.push(node);
            }
        }
    }
    replaceChildren(...nodes) {
        this.children = [];
        this.append(...nodes);
    }
    contains(target) {
        let cur = target;
        while (cur) {
            if (cur === this) return true;
            cur = cur.parentNode;
        }
        return false;
    }
    allText() {
        if (this.tagName === "#TEXT") return this.textContent;
        return this.textContent + this.children.map(c => c.allText()).join(" ");
    }
    findAll(pred) {
        const out = [];
        const walk = node => {
            if (pred(node)) out.push(node);
            for (const c of node.children) walk(c);
        };
        walk(this);
        return out;
    }
    querySelector(sel) {
        if (sel.startsWith(".")) return this.findAll(n => n.className.split(/\s+/).includes(sel.slice(1)))[0] ?? null;
        if (sel.startsWith("[role=")) {
            const role = sel.slice(7, -2);
            return this.findAll(n => n.getAttribute("role") === role)[0] ?? null;
        }
        return this.findAll(n => n.tagName === sel.toUpperCase())[0] ?? null;
    }
}

function installDom() {
    globalThis.document = {
        createElement: tag => new FakeElement(tag),
        createTextNode: text => {
            const n = new FakeElement("#text");
            n.textContent = String(text);
            return n;
        },
    };
}

const sampleBoard = {
    version: 1,
    project: "demo",
    scope: "/task/demo/",
    observed_at: 1_798_197_796,
    observed_at_iso: "2026-12-25T11:23:16Z",
    total: 2,
    has_more: false,
    counts: { in_process: 1, queued: 1, total: 2 },
    phases: [
        {
            id: "phase-a",
            path: "/task/demo/phase-a/",
            stage: "building",
            total: 2,
            in_process: 1,
            queued: 1,
            completed: 0,
            blocked: 1,
            progress_percent: 0,
            deep_link: "#view=phase&id=phase-a",
        },
    ],
    in_process: [
        {
            id: "t-xss",
            path: "/task/demo/phase-a/xss/",
            title: '<img src=x onerror="alert(1)">',
            priority: 200,
            status: "claimed",
            phase_id: "phase-a",
            phase_path: "/task/demo/phase-a/",
            owner: "worker-1",
            dwell_secs: 7200,
            dwell_label: "2h",
            age_secs: 86400,
            age_label: "1d",
            state_since_iso: "2026-12-25T09:23:16Z",
            created_at_iso: "2026-12-24T11:23:16Z",
            lease_expires_iso: "2026-12-25T11:38:16Z",
            deferred_until_iso: null,
            reason: null,
            blockers: [],
            description_excerpt: "<script>evil()</script>",
            acceptance_summary: { count: 2, first: "Safe DOM" },
            latest_activity: {
                kind: "comment",
                recorded_at_iso: "2026-12-25T11:20:00Z",
                author: "worker-1",
                excerpt: "Checked escaping",
            },
            deep_link: "#view=task&id=t-xss",
            phase_deep_link: "#view=phase&id=phase-a",
        },
    ],
    queued: [
        {
            id: "t-blocked",
            path: "/task/demo/phase-a/blocked/",
            title: "Blocked task",
            priority: 150,
            status: "blocked",
            phase_id: "phase-a",
            phase_path: "/task/demo/phase-a/",
            owner: null,
            dwell_secs: 300,
            dwell_label: "5m",
            age_secs: 600,
            age_label: "10m",
            state_since_iso: "2026-12-25T11:18:16Z",
            created_at_iso: "2026-12-25T11:13:16Z",
            lease_expires_iso: null,
            deferred_until_iso: null,
            reason: null,
            blockers: [{ id: null, title: "External prerequisite", in_scope: false }],
            description_excerpt: "Waits for prerequisite",
            acceptance_summary: null,
            latest_activity: null,
            deep_link: "#view=task&id=t-blocked",
            phase_deep_link: "#view=phase&id=phase-a",
        },
    ],
    in_process_groups: [
        { priority: 200, phase_id: "phase-a", phase_label: "phase-a", phase_deep_link: "#view=phase&id=phase-a", items: [] },
    ],
    queued_groups: [
        { priority: 150, phase_id: "phase-a", phase_label: "phase-a", phase_deep_link: "#view=phase&id=phase-a", items: [] },
    ],
};
sampleBoard.in_process_groups[0].items = sampleBoard.in_process;
sampleBoard.queued_groups[0].items = sampleBoard.queued;

test("renders separated In Process and Queued lists with dwell, age, and textContent-only XSS safety", async () => {
    installDom();
    const root = new FakeElement("section");
    const nav = [];
    const board = statusBoard(root, {
        loadOverview: async () => sampleBoard,
        loadTask: async id => ({
            observed_at_iso: "2026-12-25T11:23:16Z",
            task: { ...sampleBoard.in_process[0], id, description: "Full detail", acceptance_criteria: ["Safe DOM"], back_deep_link: "#view=overview" },
            dependencies: { blockers: [], dependents: [] },
            activity: [{ turn_id: "t1", author: "worker-1", kind: "comment", recorded_at_iso: "2026-12-25T11:20:00Z", comment: "Hello" }],
        }),
        loadPhase: async id => ({
            observed_at_iso: "2026-12-25T11:23:16Z",
            phase: { id, path: "/task/demo/phase-a/", stage: "building", progress_percent: 50, back_deep_link: "#view=overview" },
            counts: { total: 2, in_process: 1, queued: 1, completed: 0, by_status: { claimed: 1, blocked: 1 } },
            waves: [{ priority: 200, total: 1, completed: 0, progress_percent: 0 }],
            in_process: sampleBoard.in_process,
            queued: sampleBoard.queued,
        }),
        onNavigate: hash => nav.push(hash),
        onError: err => { throw err; },
    });

    await board.open();
    const text = root.allText();
    assert.ok(text.includes("In Process"), "missing In Process section");
    assert.ok(text.includes("Queued"), "missing Queued section");
    assert.ok(text.includes("2h"), "missing dwell time");
    assert.ok(text.includes("1d"), "missing total age");
    assert.ok(text.includes('<img src=x onerror="alert(1)">'), "XSS payload must render as literal text");
    assert.equal(root.findAll(n => n.tagName === "IMG" || n.tagName === "SCRIPT").length, 0, "no HTML injection allowed");

    // Hover & keyboard focus toggle popover hidden state with exact ISO timestamps.
    const row = root.findAll(n => n.className.includes("status-row"))[0];
    const pop = row.findAll(n => n.className.includes("status-popover"))[0];
    assert.equal(pop.hidden, true, "popover must start hidden");
    row.dispatch("mouseenter");
    assert.equal(pop.hidden, false, "hover must show popover");
    assert.ok(pop.allText().includes("2026-12-25T09:23:16Z"), "popover must include exact ISO timestamp");
    assert.ok(pop.allText().includes("2026-12-24T11:23:16Z"), "popover must include created ISO timestamp");
    row.dispatch("mouseleave");
    assert.equal(pop.hidden, true, "mouseleave must hide popover");
    row.dispatch("focusin");
    assert.equal(pop.hidden, false, "focusin must show popover");
    row.dispatch("keydown", { key: "Escape" });
    assert.equal(pop.hidden, true, "Escape must hide popover");

    // Task click-through & return navigation.
    const taskBtn = row.findAll(n => n.tagName === "BUTTON" && n.className.includes("status-task-link"))[0];
    taskBtn.dispatch("click");
    await new Promise(r => setTimeout(r, 0));
    assert.equal(nav.at(-1), "#view=task&id=t-xss");
    assert.ok(root.allText().includes("Full detail"));
    const backBtn = root.findAll(n => n.tagName === "BUTTON" && n.textContent.includes("Back to overview"))[0];
    backBtn.dispatch("click");
    await new Promise(r => setTimeout(r, 0));
    assert.equal(nav.at(-1), "#view=overview");

    // Phase click-through & teardown.
    const phaseBtn = root.findAll(n => n.tagName === "BUTTON" && n.className.includes("status-phase-link"))[0];
    phaseBtn.dispatch("click");
    await new Promise(r => setTimeout(r, 0));
    assert.equal(nav.at(-1), "#view=phase&id=phase-a");
    assert.ok(root.allText().includes("Waves"));

    board.close();
    assert.equal(root.children.length, 0, "close must clear status DOM");
});

test("parseFragmentIntent distinguishes invitation vs deep-link vs invalid fragments", () => {
    assert.deepEqual(parseFragmentIntent("#view=task&id=task-1"), { kind: "deep-link", route: { view: "task", id: "task-1" } });
    assert.deepEqual(parseFragmentIntent("#view=phase&id=phase_a"), { kind: "deep-link", route: { view: "phase", id: "phase_a" } });
    assert.deepEqual(parseFragmentIntent("#view=overview"), { kind: "deep-link", route: { view: "overview" } });
    assert.deepEqual(parseFragmentIntent("#origin=https://example.test&project=p&invitation_id=1&secret=2"), { kind: "invitation" });
    assert.deepEqual(parseFragmentIntent("#view=task&id=../bad"), { kind: "invalid" });
    assert.deepEqual(parseFragmentIntent(""), { kind: "none" });
});

test("unknown dwell/age labels are always rendered and phase truncation is surfaced", async () => {
    installDom();
    let focusedNode = null;
    const origCreate = globalThis.document.createElement;
    globalThis.document.createElement = tag => {
        const node = origCreate(tag);
        node.focus = () => { focusedNode = node; };
        return node;
    };
    const root = new FakeElement("section");
    const board = statusBoard(root, {
        loadOverview: async () => ({
            ...sampleBoard,
            has_more: true,
            total: 52,
            counts: { in_process: 1, queued: 51, total: 52 },
            in_process: [{
                ...sampleBoard.in_process[0],
                dwell_label: null,
                age_label: null,
                state_since_iso: null,
                created_at_iso: null,
            }],
            in_process_groups: [{
                priority: 200,
                phase_id: "phase-a",
                phase_label: "phase-a",
                items: [{
                    ...sampleBoard.in_process[0],
                    dwell_label: null,
                    age_label: null,
                    state_since_iso: null,
                    created_at_iso: null,
                }],
            }],
            queued: [],
            queued_groups: [],
        }),
        loadTask: async id => ({
            observed_at_iso: "2026-12-25T11:23:16Z",
            task: { ...sampleBoard.in_process[0], id, dwell_label: null, age_label: null },
            dependencies: { blockers: [], dependents: [] },
            activity: [],
        }),
        loadPhase: async id => ({
            observed_at_iso: "2026-12-25T11:23:16Z",
            phase: { id, path: "/task/demo/phase-a/", stage: "building", progress_percent: 0 },
            counts: { total: 52, in_process: 1, queued: 51, completed: 0, by_status: {} },
            waves: [],
            has_more: true,
            in_process: sampleBoard.in_process,
            queued: [],
        }),
        onNavigate: () => {},
        onError: err => { throw err; },
    });

    await board.open();
    const overviewText = root.allText();
    assert.ok(overviewText.includes("Dwell unknown"), `expected Dwell unknown in: ${overviewText}`);
    assert.ok(overviewText.includes("Age unknown"), `expected Age unknown in: ${overviewText}`);
    assert.ok(overviewText.includes("1 in process"), `expected server count 1 in process: ${overviewText}`);
    assert.ok(overviewText.includes("51 queued"), `expected server count 51 queued: ${overviewText}`);

    // Popover accessibility: aria-describedby and mouseleave does not hide while focused.
    const row = root.findAll(n => n.className.includes("status-row"))[0];
    const pop = row.findAll(n => n.className.includes("status-popover"))[0];
    const linkBtn = row.findAll(n => n.tagName === "BUTTON" && n.className.includes("status-task-link"))[0];
    assert.ok(pop.id, "popover must have an id");
    assert.equal(linkBtn.getAttribute("aria-describedby"), pop.id, "trigger must link aria-describedby to popover");
    row.dispatch("focusin");
    assert.equal(pop.hidden, false);
    row.dispatch("mouseleave");
    assert.equal(pop.hidden, false, "mouseleave must not hide popover while focus is inside");
    row.dispatch("focusout", { relatedTarget: null });
    assert.equal(pop.hidden, true, "focusout outside row must hide popover");

    // Navigation focuses destination heading.
    linkBtn.dispatch("click");
    await new Promise(r => setTimeout(r, 0));
    assert.equal(focusedNode?.tagName, "H2", "task navigation must focus destination heading");
    assert.ok(root.allText().includes("unknown"), "task detail must render unknown dwell/age");

    // Phase truncation indicator.
    await board.navigate({ view: "phase", id: "phase-a" });
    assert.ok(root.allText().includes("subset"), `phase view must surface truncation: ${root.allText()}`);
    assert.equal(focusedNode?.tagName, "H2", "phase navigation must focus destination heading");
    board.close();
});

test("renderFleetStatus uses textContent only, surfaces drain banner, and wires task links", () => {
    installDom();
    const opened = [];
    const node = renderFleetStatus(
        {
            reconcile_epoch: 4,
            drain: { state: "draining", reason: "<img src=x onerror=alert(1)>" },
            queue_metrics: { ready: 2, claimed: 1, requeued_review_fix: 1, awaiting_review: 0, accepted: 1, pending_revocations: 1 },
            slots: [
                { slot_id: "slot-1", role: "builder", state: "active", task_id: "t-42", heartbeat_age_label: "12s" },
            ],
            fallback_events: [
                { kind: "switch_fallback_preset", detail: "switched to builder-alt" },
            ],
        },
        { openTask: id => opened.push(id) },
    );
    const text = node.allText();
    assert.ok(text.includes("Fleet Orchestrator"));
    assert.ok(text.includes("Drain: draining"));
    assert.ok(text.includes("slot-1"));
    assert.ok(text.includes("HB 12s"));
    assert.ok(text.includes("switch_fallback_preset"));
    const taskBtn = node.findAll(n => n.tagName === "BUTTON" && n.className.includes("status-task-link"))[0];
    taskBtn.dispatch("click");
    assert.deepEqual(opened, ["t-42"]);

    const empty = renderFleetStatus(null);
    assert.ok(empty.allText().includes("No fleet telemetry."));
});

test("statusBoard renders Fleet Orchestrator panel only when board.fleet is present", async () => {
    installDom();
    const rootWithout = new FakeElement("section");
    const boardWithout = statusBoard(rootWithout, {
        loadOverview: async () => sampleBoard,
        loadTask: async () => null,
        loadPhase: async () => null,
        onNavigate: () => {},
        onError: err => { throw err; },
    });
    await boardWithout.open();
    assert.ok(!rootWithout.allText().includes("Fleet Orchestrator"));
    boardWithout.close();

    const rootWith = new FakeElement("section");
    const boardWith = statusBoard(rootWith, {
        loadOverview: async () => ({
            ...sampleBoard,
            fleet: {
                reconcile_epoch: 7,
                drain: { state: "active" },
                queue_metrics: { ready: 1 },
                slots: [{ slot_id: "slot-9", role: "builder", state: "idle", heartbeat_age_label: "3s" }],
                fallback_events: [],
            },
        }),
        loadTask: async () => null,
        loadPhase: async () => null,
        onNavigate: () => {},
        onError: err => { throw err; },
    });
    await boardWith.open();
    assert.ok(rootWith.allText().includes("Fleet Orchestrator"));
    assert.ok(rootWith.allText().includes("slot-9"));
    boardWith.close();
});

test("renderDoctorStatus uses textContent only, shows backoff banner, and links findings", async () => {
    installDom();
    const opened = [];
    const node = renderDoctorStatus(
        {
            last_healthy: false,
            last_run_iso: "2026-12-25T12:00:00Z",
            last_hourly_run_iso: "2026-12-25T11:00:00Z",
            consecutive_external_failures: 2,
            backoff_active: true,
            backoff_until_iso: "2026-12-25T12:15:00Z",
            filed_findings_count: 1,
            pruned_worktrees_count: 3,
            filed_findings: [
                {
                    finding_id: "finding-77",
                    reason_code: "hook_protocol_failure",
                    title: "<script>alert(1)</script>",
                    occurrences: 3,
                    dedup_hits: 2,
                },
            ],
            advisories: [
                { kind: "external_backoff", message: "GitHub 503 backoff=900s" },
            ],
        },
        { openTask: id => opened.push(id) },
    );
    const text = node.allText();
    assert.ok(text.includes("Agent Doctor"));
    assert.ok(text.includes("External failure backoff active"));
    assert.ok(text.includes("unhealthy"));
    assert.ok(text.includes("hook_protocol_failure"));
    assert.ok(text.includes("GitHub 503 backoff=900s"));
    const btnEl = node.findAll(n => n.tagName === "BUTTON" && n.className.includes("status-task-link"))[0];
    btnEl.dispatch("click");
    assert.deepEqual(opened, ["finding-77"]);

    const empty = renderDoctorStatus(null);
    assert.ok(empty.allText().includes("No Agent Doctor telemetry."));

    const rootWith = new FakeElement("section");
    const boardWith = statusBoard(rootWith, {
        loadOverview: async () => ({
            ...sampleBoard,
            doctor: {
                last_healthy: true,
                filed_findings_count: 0,
                pruned_worktrees_count: 0,
                filed_findings: [],
                advisories: [],
            },
        }),
        loadTask: async () => null,
        loadPhase: async () => null,
        onNavigate: () => {},
        onError: err => { throw err; },
    });
    await boardWith.open();
    assert.ok(rootWith.allText().includes("Agent Doctor"));
    assert.ok(rootWith.allText().includes("healthy"));
    boardWith.close();
});
