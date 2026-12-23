const view = document.querySelector("#view");
const connection = document.querySelector("#connection");
const phaseLink = document.querySelector("#phase-link");

let selected = { kind: "phase" };
let filter = "all";
let last;
let timer;
let controller;
let ciInspection;

function el(tag, value, style) {
    const node = document.createElement(tag);
    if (value != null) node.textContent = value;
    if (style) node.className = style;
    return node;
}

function control(label, callback, style) {
    const node = el("button", label, style);
    node.type = "button";
    node.addEventListener("click", callback);
    return node;
}

function heading(title, path) {
    const header = el("div", null, "heading");
    header.append(el("h1", title), el("p", path, "mono subtle"));
    return header;
}

function panel(title) {
    const section = el("section", null, "panel");
    section.append(el("h2", title));
    return section;
}

function status(value) {
    const chip = el("span", value, "chip");
    chip.dataset.status = value;
    return chip;
}

function time(seconds) {
    if (typeof seconds !== "number") return "Unavailable";
    const when = new Date(seconds * 1000);
    return Number.isFinite(when.getTime()) ? when.toLocaleString() : "Unavailable";
}

function facts(pairs) {
    const details = el("dl", null, "facts");
    for (const [label, value] of pairs) {
        details.append(el("dt", label), el("dd", value ?? "Unavailable"));
    }
    return details;
}

function phase(data) {
    const root = data.nodes.find(node => node.id === data.root);
    const title = heading(root?.title ?? data.root, data.root_path);
    const counts = el("dl", null, "stats");
    for (const [key, label] of [["total", "Visible tix"], ["open", "Open"], ["claimed", "Claimed"], ["completed", "Completed"]]) {
        const count = el("div");
        count.append(el("dt", label), el("dd", data.counts[key]));
        counts.append(count);
    }
    const board = el("div", null, "board");
    const tasks = panel("Task tree");
    if (data.limited) tasks.append(el("p", "Showing up to 128 visible tix.", "note"));
    const rows = el("ul", null, "rows");
    for (const node of data.nodes) {
        const row = el("li", null, "task-row");
        const identity = el("div", null, "task-row-identity");
        const choose = control(node.title, () => select("task", node.id), "task-id");
        const relative = node.path.slice(data.root_path.length);
        identity.append(choose, el("span", relative || node.id, "mono"), status(node.status));
        const latest = el("div", null, "latest-command");
        if (node.latest_command) {
            latest.append(el("p", "Latest command", "subtle"), commandEntry(node.latest_command));
        } else {
            latest.append(el("p", node.latest_command_unavailable
                ? "Latest command could not be read."
                : "No completed commands.", "subtle"));
        }
        row.append(identity, latest);
        rows.append(row);
    }
    tasks.append(rows);
    const dependencies = panel("Visible prerequisites");
    const links = el("ul", null, "rows");
    const names = new Map(data.nodes.map(node => [node.id, node.title]));
    for (const dep of data.dependencies) {
        const row = el("li", null, "dependency");
        row.append(el("p", names.get(dep.task)), el("p", names.get(dep.prerequisite), "subtle"));
        row.append(el("span", dep.unmet ? "Unmet" : "Completed", dep.unmet ? "chip unmet" : "chip"));
        links.append(row);
    }
    dependencies.append(data.dependencies.length ? links : el("p", "No visible prerequisites.", "subtle"));
    board.append(tasks, dependencies);
    view.replaceChildren(title, counts, board);
}

const actionNames = {
    run_start: "Run started",
    run_end: "Run ended",
    coverage_gap: "Coverage gap",
    git_command: "Git command",
    git_ref_update: "Git ref change",
    file_batch: "File changes",
    unknown: "Unknown action",
};

function timeline(data) {
    const section = panel("Timeline");
    const options = el("div", null, "controls");
    options.setAttribute("role", "group");
    options.setAttribute("aria-label", "Timeline filters");
    for (const [key, label] of [["all", "All"], ["comment", "Comments"], ["git", "Git"], ["file_batch", "Files"]]) {
        const selectFilter = control(label, () => {
            filter = key;
            render();
            view.querySelector('[aria-pressed="true"]')?.focus();
        });
        selectFilter.setAttribute("aria-pressed", String(key === filter));
        options.append(selectFilter);
    }
    const events = [...data.comments.map(row => ({ ...row, type: "comment" })), ...data.actions]
        .filter(row => filter === "all" || row.type === filter || (filter === "git" && row.type.startsWith("git_")))
        .sort((a, b) => b.received_at - a.received_at);
    const rows = el("ul", null, "timeline");
    for (const event of events) {
        const row = el("li");
        const meta = el("div", null, "event-meta");
        const title = event.type === "comment" ? event.author : actionNames[event.type] ?? actionNames.unknown;
        meta.append(el("strong", title), el("span", time(event.received_at)), el("span", "Accepted", "chip"));
        row.append(meta);
        if (event.future_clock) row.append(el("p", "Reporter clock is ahead of the service clock.", "note"));
        if (event.type === "comment") {
            row.append(el("p", event.text));
        } else if (event.type === "file_batch") {
            for (const change of event.payload.changes) {
                const path = [change.path, change.destination].filter(Boolean).join(" → ");
                row.append(el("p", [change.operation, path].filter(Boolean).join(" "), "mono"));
            }
        } else if (event.payload) {
            const { operation, ref, head, reason, outcome } = event.payload;
            const detail = [operation, ref, head, reason, outcome].filter(Boolean).join(" ");
            if (detail) row.append(el("p", detail, "mono"));
        }
        rows.append(row);
    }
    section.append(options);
    if (data.recent_only) section.append(el("p", "Showing recent evidence.", "note"));
    section.append(events.length ? rows : el("p", "No matching evidence.", "subtle"));
    return section;
}

function commandEntry(command) {
    const entry = el("div");
    const meta = el("div", null, "event-meta");
    const outcome = command.signal != null ? `Signal ${command.signal}` : `Exit code ${command.exit_code}`;
    meta.append(el("strong", outcome), el("span", `Completed ${time(command.completed_at_ms / 1000)}`));
    if (command.duration_ms != null) meta.append(el("span", `${command.duration_ms} ms`));
    entry.append(el("pre", command.command, "mono"), meta);
    return entry;
}

function commandHistory(history) {
    const section = panel("Command history");
    section.classList.add("command-history");
    section.firstElementChild.tabIndex = -1;
    if (history.state === "ready") {
        if (history.entries.length) {
            const rows = el("ul", null, "rows");
            for (const entry of history.entries) {
                const row = el("li");
                row.append(commandEntry(entry));
                rows.append(row);
            }
            section.append(rows);
        } else {
            section.append(el("p", "No completed commands.", "subtle"));
        }
    } else {
        section.append(el("p", history.state === "expired"
            ? "This command history page is no longer available."
            : "Command history could not be read.", "note"));
    }
    const pages = el("div", null, "controls");
    if (selected.after) {
        pages.append(control("Newest commands", () => changeCommandPage(section)));
    }
    if (history.next_cursor) {
        pages.append(control("Older commands", () => changeCommandPage(section, history.next_cursor)));
    }
    if (pages.childElementCount) section.append(pages);
    return section;
}

function changeCommandPage(section, after) {
    selected = { ...selected, after };
    const title = section.querySelector("h2");
    section.replaceChildren(title, el("p", "Reading command history.", "subtle"));
    title.focus();
    last = undefined;
    restart();
}

function managedResources(graph) {
    const section = panel("Managed resources");
    section.classList.add("managed");
    if (graph.stale) {
        delete selected.resource;
        section.append(el("p", "The last observation is stale. Waiting for a fresh report.", "note"));
        return section;
    }
    const labels = value => value.replaceAll("_", " ");
    const nodes = new Map(graph.nodes.map(node => [node.id, node]));
    const ticket = graph.nodes.find(node => node.kind === "ticket");
    const details = el("div");
    section.append(el("p", `${graph.scope} view · Observed ${time(graph.observedAtMs / 1000)}`, "subtle"), details);
    function show(node, focus) {
        selected.resource = node.id;
        const name = item => labels(item.kind) + " " + item.id;
        const title = el("h3", name(node));
        title.tabIndex = -1;
        details.replaceChildren(title);
        const rows = [];
        if (node.desired) rows.push(["Desired", labels(node.desired)]);
        if (node.observed) rows.push(["Observed", labels(node.observed)]);
        if (node.holdReason) rows.push(["Held for", labels(node.holdReason)]);
        if (node.capacity) rows.push(["In use", node.capacity.used + " of " + node.capacity.total]);
        if (rows.length) details.append(facts(rows));
        const links = el("div", null, "controls");
        for (const edge of graph.edges) {
            const outgoing = edge.from === node.id;
            if (!outgoing && edge.to !== node.id) continue;
            const target = nodes.get(outgoing ? edge.to : edge.from);
            const relation = labels(edge.kind);
            const text = outgoing ? relation + " → " + name(target) : name(target) + " → " + relation;
            const link = control(text, () => show(target, true));
            link.dataset.resource = target.id;
            links.append(link);
        }
        if (node !== ticket) links.append(control("Back to ticket", () => show(ticket, true)));
        details.append(links);
        if (focus) title.focus();
    }
    show(nodes.get(selected.resource) ?? ticket, false);
    return section;
}

function task(data) {
    const title = heading(data.task.title, data.task.path);
    title.append(control("Agent runs", () => select("agents", data.task.id), "quiet"),
        control("CI checks", () => select("ci", data.task.id), "quiet"));
    const board = el("div", null, "board");
    const state = panel("Task status");
    state.append(facts([
        ["Status", data.task.status],
        ["Claimant", data.claim?.claimant],
        ["Generation", data.claim?.generation],
        ["Lease expiry", time(data.claim?.expires_at)],
        ["Last activity", time(data.last_activity)],
    ]));
    if (data.instrumentation === "unavailable") state.append(el("p", "No accepted activity instrumentation.", "note"));
    const latest = panel("Latest accepted comment");
    if (data.latest_comment) {
        latest.append(el("pre", data.latest_comment.text));
        latest.append(el("p", data.latest_comment.author, "mono subtle"), el("p", time(data.latest_comment.received_at), "subtle"));
    } else {
        latest.append(el("p", data.catching_up ? "Reading comments." : "No accepted comments.", "subtle"));
    }
    const summary = el("div");
    summary.append(state);
    if (data.managedGraph) summary.append(managedResources(data.managedGraph));
    else delete selected.resource;
    summary.append(latest);
    const evidence = el("div");
    evidence.append(commandHistory(data.command_history), timeline(data));
    board.append(evidence, summary);
    view.replaceChildren(title, board);
}

function agents(data) {
    const title = heading("Agent runs", data.task.path);
    title.append(control("Task view", () => select("task", data.task.id), "quiet"));
    const section = panel(data.task.title);
    if (!data.runs.length) section.append(el("p", "No accepted runs for this task.", "subtle"));
    for (const run of data.runs) {
        const entry = el("article", null, "run");
        const host = { codex: "Codex", claude_code: "Claude Code" }[run.host] ?? "Unknown host";
        entry.append(el("h3", host), facts([
            ["Run", run.run_id],
            ["Reporter", run.reporter],
            ["Task", run.task],
            ["Generation", run.generation],
            ["Attribution", run.current_claim ? "Verified current claim" : "Accepted run history"],
            ["Worktree", run.worktree_id],
            ["Branch", run.branch ?? (run.branch_state === "detached" ? "Detached HEAD" : undefined)],
            ["HEAD", run.head],
        ]));
        for (const [label, items] of [["Recently touched paths", run.paths], ["Reported commits", run.commits]]) {
            if (!items.length) continue;
            const list = el("ul", null, "mono");
            for (const item of items) list.append(el("li", item));
            entry.append(el("p", label, "note"), list);
        }
        if (run.pending) entry.append(el("p", `${run.pending.reports} pending local reports`, "chip pending"));
        section.append(entry);
    }
    if (!data.runs.some(run => run.pending)) {
        section.append(el("p", "No verified pending reports are available.", "note"));
    }
    view.replaceChildren(title, section);
}

function ciBase(ticket) {
    return `ci/tasks/${encodeURIComponent(ticket)}/ci/requests`;
}

function ciPage(after, limit = 20) {
    return `?limit=${limit}${after == null ? "" : "&after=" + encodeURIComponent(after)}`;
}

async function ciFetch(path, signal, body) {
    const response = body === undefined ? await request(path, signal) : await fetch(`api/${path}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
        credentials: "same-origin", cache: "no-store", signal,
    });
    if (!response.ok) {
        const error = new Error(`CI request returned HTTP ${response.status}`);
        error.status = response.status;
        throw error;
    }
    return response.json();
}

async function ciMutation(button, path, signal, body, note) {
    button.disabled = true;
    try {
        await ciFetch(path, signal, body);
        if (!signal.aborted) restart();
    } catch (error) {
        if (!signal.aborted) note.textContent = error.message;
    } finally {
        button.disabled = false;
    }
}

async function loadCi(selection, signal) {
    const base = ciBase(selection.id);
    const requests = await ciFetch(base + ciPage(selection.requestAfter), signal);
    const requestDoc = selection.requestId
        ? requests.requests.find(r => r.request_id === selection.requestId)
            ?? await ciFetch(base + "/" + encodeURIComponent(selection.requestId), signal)
        : selection.requestAfter == null && requests.next_cursor != null
            ? await ciFetch(base + "/latest", signal)
            : requests.requests.at(-1);
    if (!requestDoc) return { requests };
    const detail = base + "/" + encodeURIComponent(requestDoc.request_id);
    const [dispatch, attempts, runs] = await Promise.all([
        ciFetch(detail + "/dispatch", signal),
        ciFetch(detail + "/attempts" + ciPage(selection.attemptAfter), signal),
        ciFetch(detail + "/runs" + ciPage(selection.runAfter), signal),
    ]);
    return { requests, requestDoc, dispatch, attempts, runs };
}

function ciDecode(data) {
    return new TextDecoder().decode(Uint8Array.from(atob(data), character => character.charCodeAt(0)));
}

function ciReceipt(receipt, frozen, run) {
    const statement = JSON.parse(ciDecode(receipt.envelope.payload));
    const p = statement.predicate;
    if (statement.predicateType !== "https://tixology.org/check/v1" ||
        !["passed", "failed", "timeout", "cancelled", "infrastructure_error"].includes(receipt.verified_outcome) ||
        p.project !== frozen.project || p.ticket !== frozen.ticket || p.run_id !== run ||
        p.request_id !== frozen.request_id || p.revision !== frozen.revision ||
        p.repository !== frozen.repository || p.head !== frozen.head || p.tree !== frozen.tree ||
        p.plan_sha256 !== frozen.plan_sha256 || p.policy_sha256 !== frozen.policy_sha256 ||
        p.check.check_id !== receipt.check_id || p.attempt !== receipt.attempt ||
        p.archive.sha256 !== receipt.archive_sha256 || p.archive.manifest !== receipt.archive_name ||
        statement.subject?.length !== 1 || statement.subject[0].name !== receipt.archive_name ||
        statement.subject[0].digest?.sha256 !== receipt.archive_sha256 ||
        p.result_code !== receipt.verified_outcome) {
        throw new Error("Receipt scope or evidence differs from the ticket.");
    }
    return p;
}

function ciChange(changes) {
    selected = { ...selected, ...changes };
    ciInspection = undefined;
    last = undefined;
    view.replaceChildren();
    restart();
}

function ciField(label, type, value) {
    const field = el("input");
    field.type = type;
    field.value = value ?? "";
    const wrapper = el("label", label);
    wrapper.append(field);
    return [wrapper, field];
}

function ci(data) {
    const ticket = selected.id;
    const signal = controller.signal;
    const base = ciBase(ticket);
    const title = heading("CI checks", ticket);
    title.append(control("Task view", () => select("task", ticket), "quiet"));
    const board = el("div", null, "board");
    const history = panel("Requests");
    const detail = panel("Check status");
    board.append(history, detail);
    view.replaceChildren(title, board);

    if (data.requests.ci_actions) {
        const existing = data.requestDoc;
        const draft = selected.draft ?? {};
        const [planLabel, plan] = ciField("Approved plan digest", "text", draft.plan ?? existing?.plan_sha256);
        const [revisionLabel, revision] = ciField("Work revision", "number", draft.revision ?? existing?.revision);
        const [checkLabel, checks] = ciField("Check IDs in order, separated by commas", "text",
            draft.checks ?? existing?.checks.map(check => check.check_id).join(", "));
        for (const [name, field] of [["plan", plan], ["revision", revision], ["checks", checks]]) {
            field.addEventListener("input", () => {
                draft[name] = field.value;
                selected.draft = draft;
            });
        }
        revision.min = "1";
        plan.maxLength = 64;
        const form = el("div", null, "ci-selection");
        const message = el("p", null, "note");
        message.setAttribute("role", "status");
        const ready = control("Ready for CI", async () => {
            ready.disabled = true;
            try {
                if (!/^[a-f0-9]{64}$/.test(plan.value) || !Number.isInteger(revision.valueAsNumber) ||
                    revision.valueAsNumber < 1 || !checks.value.trim()) {
                    message.textContent = "Enter an approved plan digest, work revision and check IDs.";
                    return;
                }
                const queued = await ciFetch(base, signal, { revision: revision.valueAsNumber,
                    plan_sha256: plan.value, check_ids: checks.value.split(",").map(id => id.trim()) });
                if (!signal.aborted) ciChange({ requestId: queued.request_id, draft: undefined, attemptAfter: undefined, runAfter: undefined });
            } catch (error) {
                if (!signal.aborted) message.textContent = error.message;
            } finally {
                ready.disabled = false;
            }
        });
        form.append(planLabel, revisionLabel, checkLabel, ready, message);
        history.append(form);
    }

    if (!data.requests.requests.length) history.append(el("p", "No CI requests.", "subtle"));
    const rows = el("ul", null, "rows");
    for (const frozen of data.requests.requests) {
        const row = el("li");
        const pick = control(`Revision ${frozen.revision} · ${frozen.head.slice(0, 12)}`,
            () => ciChange({ requestId: frozen.request_id, attemptAfter: undefined, runAfter: undefined }));
        pick.setAttribute("aria-pressed", String(frozen.request_id === data.requestDoc?.request_id));
        row.append(pick);
        rows.append(row);
    }
    history.append(rows);
    if (selected.requestAfter != null) history.append(control("First requests", () =>
        ciChange({ requestAfter: undefined, requestId: undefined, attemptAfter: undefined, runAfter: undefined })));
    if (data.requests.next_cursor != null) history.append(control("Newer requests", () =>
        ciChange({ requestAfter: data.requests.next_cursor, requestId: undefined, attemptAfter: undefined, runAfter: undefined })));
    if (!data.requestDoc) return;

    const frozen = data.requestDoc;
    const path = base + "/" + encodeURIComponent(frozen.request_id);
    const note = el("p", data.dispatch.reason, "note");
    note.setAttribute("role", "status");
    detail.append(status(data.dispatch.state), note, facts([
        ["Repository", frozen.repository], ["Head", frozen.head], ["Tree", frozen.tree], ["Plan digest", frozen.plan_sha256],
    ]));
    const current = new Map(data.dispatch.checks.map(check => [check.run_id, check.state]));
    for (const check of data.dispatch.checks) {
        detail.append(el("p", `${check.check_id} · ${check.required ? "Required" : "Optional"} · ${check.state}`, "mono"));
    }
    detail.append(el("h3", "Attempts"));
    const activeRequest = data.dispatch.state !== "superseded";
    const mutate = (button, route, body) => ciMutation(button, path + route, signal, body, note);
    for (const attempt of data.attempts.attempts) {
        const row = el("div", null, "run");
        row.append(el("p", `${attempt.check_id} · Attempt ${attempt.attempt} · ${attempt.state}`, "mono"));
        const state = current.get(attempt.run_id);
        if (data.requests.ci_operator_actions && activeRequest && ["leased", "running"].includes(state)) {
            const cancel = control("Cancel", () => mutate(cancel, "/attempts/" + encodeURIComponent(attempt.run_id),
                { generation: attempt.generation, state: "cancelled" }));
            row.append(cancel);
        }
        detail.append(row);
    }
    if (selected.attemptAfter != null) detail.append(control("First attempts", () => ciChange({ attemptAfter: undefined })));
    if (data.attempts.next_cursor != null) detail.append(control("More attempts", () => ciChange({ attemptAfter: data.attempts.next_cursor })));

    detail.append(el("h3", "Verified runs"));
    for (const run of data.runs.runs) {
        const row = el("div", null, "run");
        const isCurrent = activeRequest && current.has(run.run_id);
        row.append(el("p", `${run.check_id} · Attempt ${run.attempt} · ${run.verified_outcome} · ${isCurrent ? "Current" : "Historical"}`, "mono"));
        const inspect = control("Inspect", async () => {
            inspect.disabled = true;
            try {
                const runPath = path + "/runs/" + encodeURIComponent(run.run_id);
                const receipt = await ciFetch(runPath, signal);
                const predicate = ciReceipt(receipt, frozen, run.run_id);
                if (!signal.aborted) {
                    ciInspection = { request: frozen.request_id, run: run.run_id, runPath, predicate, receipt };
                    render();
                }
            } catch (error) {
                if (!signal.aborted) note.textContent = error.message;
            } finally {
                inspect.disabled = false;
            }
        });
        row.append(inspect);
        if (data.requests.ci_operator_actions && isCurrent && run.verified_outcome === "failed") {
            const rerun = control("Rerun failed check", () => mutate(rerun, "/reruns", { run_id: run.run_id }));
            row.append(rerun);
        }
        if (ciInspection?.request === frozen.request_id && ciInspection.run === run.run_id) {
            row.append(ciRunDetail(ciInspection, frozen, signal));
        }
        detail.append(row);
    }
    if (selected.runAfter != null) detail.append(control("First runs", () => ciChange({ runAfter: undefined })));
    if (data.runs.next_cursor != null) detail.append(control("More runs", () => ciChange({ runAfter: data.runs.next_cursor })));
}

function canonicalCi(value) {
    if (Array.isArray(value)) return "[" + value.map(canonicalCi).join(",") + "]";
    if (value !== null && typeof value === "object") {
        return "{" + Object.keys(value).sort().map(key => JSON.stringify(key) + ":" + canonicalCi(value[key])).join(",") + "}";
    }
    return JSON.stringify(value);
}

async function ciRequestDigest(frozen) {
    const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canonicalCi(frozen)));
    return Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
}

function ciRunDetail(inspected, frozen, signal) {
    const p = inspected.predicate;
    const details = el("div");
    details.append(facts([
        ["Verification", "Verified by the project ledger"], ["Listener", p.listener], ["Run", p.run_id],
        ["Check", p.check.check_id], ["Attempt", p.attempt], ["Source", p.head], ["Archive digest", p.archive.sha256],
        ["Devcontainer", p.devcontainer.version + " · " + p.devcontainer.commit],
        ["Started", p.started_at], ["Stopped", p.stopped_at], ["Exit code", p.exit_code], ["Result", p.result_code],
    ]));
    if (p.summary) details.append(el("p", p.summary));
    if (p.error_tail?.length || p.truncated) {
        details.append(el("p", p.truncated ? "Truncated error tail" : "Error tail"), el("pre", p.error_tail.join("\n")));
    }
    const message = el("p", null, "note");
    message.setAttribute("role", "status");
    const log = el("pre");
    const logs = control(inspected.logAfter == null ? "Load authorized logs" : "Next log page", async () => {
        logs.disabled = true;
        try {
            const page = await ciFetch(inspected.runPath + "/logs" + ciPage(inspected.logAfter, 4), signal);
            if (!signal.aborted) {
                inspected.logText = page.chunks.map(chunk => `[${chunk.stream}] ${ciDecode(chunk.data)}`).join("\n");
                inspected.logAfter = page.next_cursor;
                render();
            }
        } catch (error) {
            if (!signal.aborted) {
                inspected.logText = undefined;
                log.textContent = "";
                message.textContent = error.message;
                logs.disabled = false;
            }
        }
    });
    const verify = control("Verify receipt", async () => {
        try {
            const fresh = await ciFetch(inspected.runPath, signal);
            const verified = ciReceipt(fresh, frozen, p.run_id);
            if (verified.request_sha256 !== await ciRequestDigest(frozen)) {
                throw new Error("The verified receipt does not bind this request digest.");
            }
            if (JSON.stringify(fresh.envelope) !== JSON.stringify(inspected.receipt.envelope)) {
                throw new Error("The receipt differs from the inspected envelope.");
            }
            if (!signal.aborted) message.textContent = "Project verification and receipt scope confirmed.";
        } catch (error) {
            if (!signal.aborted) message.textContent = error.message;
        }
    });
    const save = control("Export signed JSON", () => {
        const blob = new Blob([JSON.stringify(inspected.receipt.envelope, null, 2)], { type: "application/json" });
        const href = URL.createObjectURL(blob);
        const link = el("a");
        link.href = href;
        link.download = `ci-${p.run_id}.json`;
        link.click();
        setTimeout(() => URL.revokeObjectURL(href), 0);
    });
    details.append(verify, save, logs, message);
    if (inspected.logText !== undefined) {
        log.textContent = inspected.logText;
        details.append(log);
        logs.disabled = inspected.logAfter == null;
    }
    return details;
}

function render() {
    if (!last) return;
    const focusResource = view.querySelector(".managed:focus-within");
    const focusHistory = view.querySelector(".command-history:focus-within");
    const renderers = { phase, task, agents, ci };
    renderers[selected.kind](last);
    if (focusResource) view.querySelector(".managed h3")?.focus();
    if (focusHistory) view.querySelector(".command-history h2")?.focus();
}

function select(kind, id) {
    selected = { kind, id };
    ciInspection = undefined;
    filter = "all";
    last = undefined;
    view.replaceChildren();
    restart();
}

async function request(path, signal) {
    return fetch(`api/${path}`, { cache: "no-store", credentials: "same-origin", signal });
}

function restart() {
    clearTimeout(timer);
    controller?.abort();
    if (document.hidden) {
        last = undefined;
        ciInspection = undefined;
        view.replaceChildren();
        request("pause").catch(() => {});
        return;
    }
    controller = new AbortController();
    refresh(controller.signal);
}

async function refresh(signal) {
    let next = 5000;
    try {
        connection.textContent = "Checking access";
        const path = selected.kind === "phase"
            ? "phase"
            : `${selected.kind}/${encodeURIComponent(selected.id)}`
                + (selected.after ? `/${encodeURIComponent(selected.after)}` : "");
        const response = selected.kind === "ci"
            ? { ok: true, json: () => loadCi(selected, signal) }
            : await request(path, signal);
        if (signal.aborted) return;
        if (!response.ok) {
            last = undefined;
            connection.textContent = response.status === 404 ? "Access unavailable" : "Data stale";
            view.replaceChildren(el("p", response.status === 404 ? "This view is unavailable." : "The service did not confirm access. Retrying.", "panel"));
        } else {
            const data = await response.json();
            if (signal.aborted) return;
            // Leave keyboard focus in place when the visible data has not changed.
            if (JSON.stringify(data) !== JSON.stringify(last)) {
                last = data;
                render();
            }
            connection.textContent = data.catching_up ? "Reading more evidence" : "Current";
            if (data.catching_up) next = 400;
        }
    } catch (error) {
        if (signal.aborted) return;
        last = undefined;
        ciInspection = undefined;
        connection.textContent = error?.status === 404 ? "Access unavailable" : "Data stale";
        view.replaceChildren(el("p", "The dashboard could not confirm access. Retrying.", "panel"));
    }
    if (!signal.aborted && !document.hidden) {
        const due = performance.now() + next;
        timer = setTimeout(() => waitForChange(due, signal), Math.min(next, 1200));
    }
}

async function waitForChange(due, signal) {
    if (signal.aborted || document.hidden) return;
    if (performance.now() >= due) {
        refresh(signal);
        return;
    }
    try {
        const response = await request("changes", signal);
        if (signal.aborted) return;
        if (response.ok) {
            const watch = await response.json();
            if (signal.aborted) return;
            if (watch.changed) {
                refresh(signal);
                return;
            }
        }
    } catch {
        if (signal.aborted) return;
    }
    timer = setTimeout(() => waitForChange(due, signal), Math.min(1200, Math.max(0, due - performance.now())));
}

phaseLink.addEventListener("click", () => select("phase"));
document.addEventListener("visibilitychange", restart);
restart();
