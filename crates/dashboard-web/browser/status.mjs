// Pure textContent-only status dashboard UI (zero innerHTML).
// Displays separated In Process vs Queued tasks grouped by priority and phase,
// dwell time and total age, hover + keyboard-focus accessible detail popovers,
// and deep-linkable task/phase drill-down views with clean return navigation.

const ID_RE = /^[a-zA-Z0-9_-]{1,128}$/;
let popoverSeq = 0;

function routeHash(route) {
    if (route?.view === "task" && ID_RE.test(route.id)) return `#view=task&id=${route.id}`;
    if (route?.view === "phase" && ID_RE.test(route.id)) return `#view=phase&id=${route.id}`;
    return "#view=overview";
}

function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
}

function btn(text, onClick, className) {
    const node = el("button", text, className);
    node.type = "button";
    node.addEventListener("click", onClick);
    return node;
}

function fact(dl, label, value) {
    if (value === undefined || value === null || value === "") return;
    dl.append(el("dt", label), el("dd", value));
}

export function parseFragmentIntent(fragment) {
    if (!fragment || fragment === "#") return { kind: "none" };
    const body = fragment.startsWith("#") ? fragment.slice(1) : fragment;
    if (!body) return { kind: "none" };
    const params = new URLSearchParams(body);
    if (params.has("origin") || params.has("invitation_id") || params.has("secret")) {
        return { kind: "invitation" };
    }
    const entries = [...params.entries()];
    const view = params.get("view");
    if (view === "overview" && entries.length === 1) {
        return { kind: "deep-link", route: { view: "overview" } };
    }
    if ((view === "task" || view === "phase") && entries.length === 2) {
        const id = params.get("id");
        if (typeof id === "string" && ID_RE.test(id)) {
            return { kind: "deep-link", route: { view, id } };
        }
    }
    return { kind: "invalid" };
}

function buildPopover(item) {
    const pop = el("div", null, "status-popover");
    pop.id = `status-pop-${++popoverSeq}`;
    pop.setAttribute("role", "tooltip");
    pop.hidden = true;
    const dl = el("dl", null, "status-facts");
    fact(dl, "Status", item.status);
    fact(dl, "Dwell", item.dwell_label ?? "unknown");
    fact(dl, "Total age", item.age_label ?? "unknown");
    fact(dl, "State since", item.state_since_iso ?? "unknown");
    fact(dl, "Created", item.created_at_iso ?? "unknown");
    fact(dl, "Owner", item.owner);
    fact(dl, "Lease expires", item.lease_expires_iso);
    fact(dl, "Deferred until", item.deferred_until_iso);
    fact(dl, "Reason", item.reason);
    fact(dl, "Description", item.description_excerpt);
    if (item.acceptance_summary && item.acceptance_summary.count > 0) {
        const summary = `${item.acceptance_summary.count} criterion(s): ${item.acceptance_summary.first ?? ""}`;
        fact(dl, "Acceptance", summary);
    }
    if (Array.isArray(item.blockers) && item.blockers.length > 0) {
        const text = item.blockers
            .map(b => (b.in_scope && b.id ? `${b.id}: ${b.title}` : (b.title || "External prerequisite")))
            .join("; ");
        fact(dl, "Blockers", text);
    }
    if (item.latest_activity && item.latest_activity.excerpt) {
        const meta = [item.latest_activity.recorded_at_iso, item.latest_activity.author]
            .filter(Boolean)
            .join(" · ");
        fact(dl, "Latest activity", meta ? `${meta} — ${item.latest_activity.excerpt}` : item.latest_activity.excerpt);
    }
    pop.append(dl);
    return pop;
}

function renderTaskRow(item, { openTask, openPhase }) {
    const row = el("li", null, "status-row");
    row.setAttribute("data-status", item.status ?? "");
    const main = el("div", null, "status-row-main");
    const badge = el("span", item.status ?? "unknown", "status-badge");
    badge.setAttribute("data-status", item.status ?? "");
    const titleBtn = btn(item.title ?? item.id, () => openTask(item.id), "status-task-link");
    const meta = el("span", null, "status-meta");
    meta.append(
        el("span", `Dwell ${item.dwell_label ?? "unknown"}`, "status-dwell"),
        el("span", `Age ${item.age_label ?? "unknown"}`, "status-age"),
    );
    main.append(badge, titleBtn, meta);
    if (item.phase_id) {
        main.append(btn(item.phase_id, () => openPhase(item.phase_id), "status-phase-link"));
    }

    const pop = buildPopover(item);
    titleBtn.setAttribute("aria-describedby", pop.id);
    row.append(main, pop);

    let focused = false;
    const show = () => { pop.hidden = false; };
    const hide = () => { pop.hidden = true; };
    row.addEventListener("mouseenter", show);
    row.addEventListener("mouseleave", () => { if (!focused) hide(); });
    row.addEventListener("focusin", () => { focused = true; show(); });
    row.addEventListener("focusout", event => {
        if (!event.relatedTarget || !row.contains(event.relatedTarget)) {
            focused = false;
            hide();
        }
    });
    row.addEventListener("keydown", event => {
        if (event.key === "Escape") hide();
    });
    return row;
}

function renderGroups(headingText, groups, callbacks) {
    const section = el("section", null, "status-section");
    const count = groups.reduce((acc, g) => acc + (g.items?.length ?? 0), 0);
    section.append(el("h3", `${headingText} (${count})`));
    if (!groups.length || count === 0) {
        section.append(el("p", "None.", "status-empty"));
        return section;
    }
    for (const group of groups) {
        const box = el("div", null, "status-group");
        const header = el("div", null, "status-group-header");
        header.append(el("span", `P${group.priority}`, "status-priority"));
        if (group.phase_id) {
            header.append(btn(group.phase_label ?? group.phase_id, () => callbacks.openPhase(group.phase_id), "status-phase-link"));
        } else {
            header.append(el("span", group.phase_label ?? "Unphased", "status-phase-label"));
        }
        const list = el("ul", null, "status-list");
        for (const item of group.items ?? []) {
            list.append(renderTaskRow(item, callbacks));
        }
        box.append(header, list);
        section.append(box);
    }
    return section;
}

function renderFlatSection(headingText, items, callbacks) {
    const section = el("section", null, "status-section");
    section.append(el("h3", `${headingText} (${items.length})`));
    if (!items.length) {
        section.append(el("p", "None.", "status-empty"));
        return section;
    }
    const list = el("ul", null, "status-list");
    for (const item of items) {
        list.append(renderTaskRow(item, callbacks));
    }
    section.append(list);
    return section;
}

export function statusBoard(root, handlers) {
    let generation = 0;
    let active = true;
    let currentRoute = { view: "overview" };

    const callbacks = {
        openTask: id => navigate({ view: "task", id }),
        openPhase: id => navigate({ view: "phase", id }),
        openOverview: () => navigate({ view: "overview" }),
    };

    function clearError(message) {
        const notice = el("p", message, "status-empty");
        notice.setAttribute("role", "status");
        root.replaceChildren(notice);
    }

    function finishRender(children, heading, focusHeading) {
        root.replaceChildren(...children);
        if (focusHeading && heading?.focus) heading.focus();
    }

    async function renderOverview(token, focusHeading) {
        const board = await handlers.loadOverview();
        if (!active || token !== generation) return;
        if (!board) {
            clearError("Project status summary is unavailable on this server.");
            return;
        }
        const header = el("div", null, "status-toolbar");
        const title = el("h2", `Project status · ${board.counts?.in_process ?? 0} in process · ${board.counts?.queued ?? 0} queued`);
        title.tabIndex = -1;
        header.append(title, btn("Refresh", () => show({ view: "overview" }, false)));
        if (board.observed_at_iso) {
            header.append(el("small", `Observed ${board.observed_at_iso}`, "status-observed"));
        }

        const children = [header];
        if (Array.isArray(board.phases) && board.phases.length > 0) {
            const phasesBox = el("div", null, "status-phases");
            phasesBox.append(el("h3", "Phases"));
            const phaseList = el("ul", null, "status-phase-cards");
            for (const p of board.phases) {
                const card = el("li", null, "status-phase-card");
                card.append(
                    btn(p.id, () => callbacks.openPhase(p.id), "status-phase-link"),
                    el("span", `${p.progress_percent ?? 0}% (${p.completed ?? 0}/${p.total ?? 0})`),
                    el("span", `${p.in_process ?? 0} active · ${p.queued ?? 0} queued`),
                );
                phaseList.append(card);
            }
            phasesBox.append(phaseList);
            children.push(phasesBox);
        }

        children.push(
            renderGroups("In Process", board.in_process_groups ?? [], callbacks),
            renderGroups("Queued", board.queued_groups ?? [], callbacks),
        );
        if (board.fleet) {
            children.push(renderFleetStatus(board.fleet, { openTask: callbacks.openTask }));
        }
        if (board.doctor) {
            children.push(renderDoctorStatus(board.doctor, { openTask: callbacks.openTask }));
        }
        if (board.has_more) {
            children.push(el("p", `Showing a subset of ${board.total ?? ""} open tasks.`, "status-empty"));
        }
        finishRender(children, title, focusHeading);
    }

    async function renderTask(id, token, focusHeading) {
        const detail = await handlers.loadTask(id);
        if (!active || token !== generation) return;
        if (!detail || !detail.task) {
            const nav = btn("Back to overview", callbacks.openOverview, "status-back");
            root.replaceChildren(nav, el("p", "Task not found in this scope.", "status-empty"));
            return;
        }
        const task = detail.task;
        const nav = el("div", null, "status-toolbar");
        nav.append(btn("Back to overview", callbacks.openOverview, "status-back"));
        if (task.phase_id) {
            nav.append(btn(`Phase: ${task.phase_id}`, () => callbacks.openPhase(task.phase_id), "status-phase-link"));
        }
        const heading = el("h2", task.title ?? task.id);
        heading.tabIndex = -1;

        const dl = el("dl", null, "status-facts");
        fact(dl, "ID", task.id);
        fact(dl, "Path", task.path);
        fact(dl, "Status", task.status);
        fact(dl, "Priority", `P${task.priority ?? 100}`);
        fact(dl, "Dwell", task.dwell_label ?? "unknown");
        fact(dl, "Total age", task.age_label ?? "unknown");
        fact(dl, "State since", task.state_since_iso ?? "unknown");
        fact(dl, "Created", task.created_at_iso ?? "unknown");
        fact(dl, "Owner", task.owner);
        fact(dl, "Lease expires", task.lease_expires_iso);
        fact(dl, "Deferred until", task.deferred_until_iso);
        fact(dl, "Reason", task.reason);

        const sections = [nav, heading, dl];
        if (task.description) {
            const desc = el("section", null, "status-section");
            desc.append(el("h3", "Description"), el("p", task.description));
            sections.push(desc);
        }
        if (Array.isArray(task.acceptance_criteria) && task.acceptance_criteria.length > 0) {
            const ac = el("section", null, "status-section");
            ac.append(el("h3", "Acceptance criteria"));
            const ul = el("ul", null, "status-list");
            for (const item of task.acceptance_criteria) ul.append(el("li", item));
            ac.append(ul);
            sections.push(ac);
        }
        if (task.review) {
            const rev = el("section", null, "status-section");
            rev.append(el("h3", "Review"));
            const rdl = el("dl", null, "status-facts");
            fact(rdl, "State", task.review.state);
            fact(rdl, "Reviewer", task.review.reviewer);
            fact(rdl, "Next owner", task.review.next_owner);
            fact(rdl, "Artifact head", task.review.artifact_head);
            fact(rdl, "Evidence", task.review.evidence);
            rev.append(rdl);
            sections.push(rev);
        }
        const deps = detail.dependencies ?? {};
        if ((deps.blockers?.length ?? 0) > 0 || (deps.dependents?.length ?? 0) > 0) {
            const depSec = el("section", null, "status-section");
            depSec.append(el("h3", "Dependencies"));
            for (const [label, list] of [["Blockers", deps.blockers ?? []], ["Dependents", deps.dependents ?? []]]) {
                if (!list.length) continue;
                depSec.append(el("h4", label));
                const ul = el("ul", null, "status-list");
                for (const d of list) {
                    const li = el("li");
                    if (d.in_scope && d.id) {
                        li.append(btn(d.title ? `${d.id}: ${d.title}` : d.id, () => callbacks.openTask(d.id), "status-task-link"));
                    } else {
                        li.append(el("span", d.title || "External prerequisite"));
                    }
                    ul.append(li);
                }
                depSec.append(ul);
            }
            sections.push(depSec);
        }
        const actSec = el("section", null, "status-section");
        actSec.append(el("h3", "Activity"));
        if (Array.isArray(detail.activity) && detail.activity.length > 0) {
            const ul = el("ul", null, "status-list");
            for (const entry of detail.activity) {
                const li = el("li", null, "status-activity-item");
                const meta = [entry.recorded_at_iso, entry.author, entry.kind].filter(Boolean).join(" · ");
                li.append(el("small", meta), el("p", entry.comment ?? ""));
                ul.append(li);
            }
            actSec.append(ul);
        } else {
            actSec.append(el("p", "No activity recorded yet.", "status-empty"));
        }
        sections.push(actSec);
        finishRender(sections, heading, focusHeading);
    }

    async function renderPhase(id, token, focusHeading) {
        const detail = await handlers.loadPhase(id);
        if (!active || token !== generation) return;
        if (!detail || !detail.phase) {
            const nav = btn("Back to overview", callbacks.openOverview, "status-back");
            root.replaceChildren(nav, el("p", "Phase not found in this scope.", "status-empty"));
            return;
        }
        const nav = el("div", null, "status-toolbar");
        nav.append(btn("Back to overview", callbacks.openOverview, "status-back"));
        const heading = el("h2", `Phase: ${detail.phase.id}`);
        heading.tabIndex = -1;
        const summary = el("p", `${detail.phase.progress_percent ?? 0}% complete · ${detail.counts?.completed ?? 0}/${detail.counts?.total ?? 0} done · ${detail.counts?.in_process ?? 0} in process · ${detail.counts?.queued ?? 0} queued`);
        const sections = [nav, heading, summary];
        if (Array.isArray(detail.waves) && detail.waves.length > 0) {
            const waveSec = el("section", null, "status-section");
            waveSec.append(el("h3", "Waves"));
            const ul = el("ul", null, "status-list");
            for (const w of detail.waves) {
                ul.append(el("li", `P${w.priority}: ${w.completed ?? 0}/${w.total ?? 0} (${w.progress_percent ?? 0}%)`));
            }
            waveSec.append(ul);
            sections.push(waveSec);
        }
        sections.push(
            renderFlatSection("In Process", detail.in_process ?? [], callbacks),
            renderFlatSection("Queued", detail.queued ?? [], callbacks),
        );
        if (detail.has_more) {
            const openCount = (detail.counts?.in_process ?? 0) + (detail.counts?.queued ?? 0);
            sections.push(el("p", `Showing a subset of ${openCount} open tasks in this phase.`, "status-empty"));
        }
        finishRender(sections, heading, focusHeading);
    }

    async function show(route, updateHash = true, focusHeading = false) {
        if (!active) return;
        const token = ++generation;
        const target = route ?? { view: "overview" };
        currentRoute = target;
        if (updateHash && handlers.onNavigate) {
            handlers.onNavigate(routeHash(target));
        }
        try {
            if (target.view === "task" && ID_RE.test(target.id)) {
                await renderTask(target.id, token, focusHeading);
            } else if (target.view === "phase" && ID_RE.test(target.id)) {
                await renderPhase(target.id, token, focusHeading);
            } else {
                await renderOverview(token, focusHeading);
            }
        } catch (error) {
            if (active && token === generation) {
                if (handlers.onError) handlers.onError(error);
                else clearError("Project status could not be loaded.");
            }
        }
    }

    function navigate(route) {
        return show(route, true, true);
    }

    return {
        open: route => show(route ?? { view: "overview" }, false, false),
        navigate: route => show(route ?? { view: "overview" }, false, true),
        route: () => currentRoute,
        close() {
            active = false;
            generation += 1;
            root.replaceChildren();
        },
    };
}

export function renderFleetStatus(fleet, { openTask } = {}) {
    const section = el("section", null, "status-section fleet-section");
    section.append(el("h3", "Fleet Orchestrator"));
    if (!fleet) {
        section.append(el("p", "No fleet telemetry.", "status-empty"));
        return section;
    }
    const drainState = fleet.drain?.state ?? "active";
    if (drainState !== "active") {
        const reason = fleet.drain?.reason ? ` — ${fleet.drain.reason}` : "";
        section.append(el("p", `Drain: ${drainState}${reason}`, "status-empty"));
    }
    const qm = fleet.queue_metrics ?? {};
    const dl = el("dl", null, "status-facts");
    fact(dl, "Epoch", fleet.reconcile_epoch ?? 0);
    fact(dl, "Ready", qm.ready ?? 0);
    fact(dl, "Claimed", qm.claimed ?? 0);
    fact(dl, "Review-Fix", qm.requeued_review_fix ?? 0);
    fact(dl, "Awaiting review", qm.awaiting_review ?? 0);
    fact(dl, "Accepted", qm.accepted ?? 0);
    fact(dl, "Revocations", qm.pending_revocations ?? 0);
    section.append(dl);

    const slots = fleet.slots ?? [];
    if (!slots.length) {
        section.append(el("p", "No slots provisioned.", "status-empty"));
    } else {
        const list = el("ul", null, "status-list");
        for (const s of slots) {
            const li = el("li", null, "status-row");
            li.setAttribute("data-status", s.state ?? "");
            li.append(el("span", s.state ?? "idle", "status-badge"));
            li.append(el("span", `${s.slot_id ?? "?"} (${s.role ?? "builder"})`, "status-meta"));
            if (s.task_id && typeof openTask === "function") {
                li.append(btn(s.task_id, () => openTask(s.task_id), "status-task-link"));
            }
            li.append(el("span", `HB ${s.heartbeat_age_label ?? "unknown"}`, "status-dwell"));
            list.append(li);
        }
        section.append(list);
    }

    const events = fleet.fallback_events ?? [];
    if (events.length) {
        const evList = el("ul", null, "status-list");
        for (const ev of events) {
            const li = el("li", null, "status-row");
            li.append(el("span", `${ev.kind ?? "event"}: ${ev.detail ?? ""}`, "status-meta"));
            evList.append(li);
        }
        section.append(el("h4", "Fallback Events"), evList);
    }
    return section;
}

export function renderDoctorStatus(doctor, { openTask } = {}) {
    const section = el("section", null, "status-section doctor-section");
    section.append(el("h3", "Agent Doctor"));
    if (!doctor) {
        section.append(el("p", "No Agent Doctor telemetry.", "status-empty"));
        return section;
    }
    if (doctor.backoff_active) {
        const until = doctor.backoff_until_iso ? ` until ${doctor.backoff_until_iso}` : "";
        section.append(el("p", `External failure backoff active${until}`, "status-empty"));
    }
    const dl = el("dl", null, "status-facts");
    fact(dl, "Health", doctor.last_healthy === true ? "healthy" : doctor.last_healthy === false ? "unhealthy" : "unknown");
    fact(dl, "Last run", doctor.last_run_iso ?? "never");
    fact(dl, "Last hourly", doctor.last_hourly_run_iso ?? "never");
    fact(dl, "External failures", doctor.consecutive_external_failures ?? 0);
    fact(dl, "Filed findings", doctor.filed_findings_count ?? 0);
    fact(dl, "Pruned worktrees", doctor.pruned_worktrees_count ?? 0);
    section.append(dl);

    const findings = doctor.filed_findings ?? [];
    if (findings.length) {
        const list = el("ul", null, "status-list");
        for (const f of findings) {
            const li = el("li", null, "status-row");
            li.append(el("span", f.reason_code ?? "harness_bug", "status-badge"));
            li.append(el("span", f.title ?? "Finding", "status-meta"));
            if (f.finding_id && typeof openTask === "function") {
                li.append(btn(f.finding_id, () => openTask(f.finding_id), "status-task-link"));
            }
            li.append(el("span", `x${f.occurrences ?? 1} (dedup ${f.dedup_hits ?? 0})`, "status-dwell"));
            list.append(li);
        }
        section.append(el("h4", "Filed Findings"), list);
    }

    const advisories = doctor.advisories ?? [];
    if (advisories.length) {
        const advList = el("ul", null, "status-list");
        for (const a of advisories) {
            const li = el("li", null, "status-row");
            li.append(el("span", `${a.kind ?? "advisory"}: ${a.message ?? ""}`, "status-meta"));
            advList.append(li);
        }
        section.append(el("h4", "Advisories"), advList);
    }
    return section;
}
