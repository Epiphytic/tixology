const view = document.querySelector("#view");
const connection = document.querySelector("#connection");
const phaseLink = document.querySelector("#phase-link");

let selected = { kind: "phase" };
let filter = "all";
let last;
let timer;
let controller;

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
    title.append(control("Agent runs", () => select("agents", data.task.id), "quiet"));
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

function render() {
    if (!last) return;
    const focusResource = view.querySelector(".managed:focus-within");
    const focusHistory = view.querySelector(".command-history:focus-within");
    const renderers = { phase, task, agents };
    renderers[selected.kind](last);
    if (focusResource) view.querySelector(".managed h3")?.focus();
    if (focusHistory) view.querySelector(".command-history h2")?.focus();
}

function select(kind, id) {
    selected = { kind, id };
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
        const response = await request(path, signal);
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
    } catch {
        if (signal.aborted) return;
        last = undefined;
        connection.textContent = "Data stale";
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
