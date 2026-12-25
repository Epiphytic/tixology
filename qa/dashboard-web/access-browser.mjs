// Browser driver admitted only by the disposable gateway.
const fixture = document.querySelector('meta[name="qualification"]');
const scenario = fixture.dataset.case;
const token = fixture.content;
const find = id => document.getElementById(id);
const marker = "protected synthetic release";
const denied = () => /unavailable|expired|cannot be reviewed|cannot be paired|does not match/i.test(find("status").textContent);
const visible = () => !find("view").hidden && find("items").textContent.includes(marker);
let searchMs;
let sawProtected = false;
const observer = new MutationObserver(() => { sawProtected ||= visible(); });
observer.observe(find("view"), {subtree:true, childList:true, attributes:true});

async function control(action, result = undefined) {
    const response = await fetch("/_qualification", {
        method:"POST", headers:{"Content-Type":"application/json","X-Fixture":token},
        body:JSON.stringify({action, result}),
    });
    if (!response.ok) throw new Error("fixture control failed");
}

async function until(condition, label = "") {
    const deadline = performance.now() + 14000;
    while (!condition()) {
        if (performance.now() >= deadline) {
            throw new Error(`state timeout${label ? ` (${label})` : ""}: ${find("status").textContent} [hash=${location.hash}]`);
        }
        await new Promise(resolve => setTimeout(resolve,25));
    }
}

function check(condition, reason) {
    if (!condition) throw new Error(reason);
}

function review() {
    find("invitation").requestSubmit();
}

async function pair() {
    review();
    await until(() => !find("pairing").hidden || denied());
    check(!find("pairing").hidden,"pairing preview denied");
    check(find("target-project").textContent==="dashboard-access-test","wrong project shown");
    check(find("target-scope").textContent==="/task/example/","wrong scope shown");
    check(/^[0-9a-f]{64}$/.test(find("fingerprint").textContent),"missing browser fingerprint");
    check(!sawProtected && !visible(),"protected view before approval");
    find("pair").click();
    await until(() => find("status").textContent.startsWith("Access requested."));
    await control("approve");
    find("open").click();
    await until(visible);
}

try {
    if (scenario !== "status-deep-link" && scenario !== "status-deep-link-denied") {
        check(location.hash === "", "invitation fragment remains in the URL");
    }
    switch (scenario) {
        case "explore": {
            await pair();
            const root = find("ontology");
            const button = name => [...root.querySelectorAll("button")].find(b => b.textContent === name);
            const search = async text => {
                find("ontology-query").value = text;
                find("ontology-query").form.requestSubmit();
                await until(() => !root.textContent.includes("Checking access"));
            };
            await search("private-label");
            check(!root.textContent.includes("private-label") && root.textContent.includes("No readable"),"hidden result");
            const started = performance.now();
            await search("Queue item");
            await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
            searchMs = Math.ceil(performance.now() - started);
            check(button("Next page") && root.textContent.includes("limit"),"missing limit");
            button("Next page").click();
            await until(() => button("urn:item:008"));
            check(document.activeElement.tagName === "H3","page focus");
            await search("Publication guide");
            button("urn:memo").click();
            await until(() => button("Evidence"));
            check(root.textContent.includes("specification"),"missing provenance");
            button("Evidence").click();
            await until(() => root.textContent.includes("assertion"));
            button("Back").click();
            await until(() => button("Incoming links"));
            button("Incoming links").click();
            await until(() => button("Outgoing links"));
            find("ontology-depth").value = "2";
            button("Explore this relation").click();
            await until(() => root.textContent.includes("Depth 1"));
            check(root.textContent.includes("Depth 0"),"cycle root absent");
            find("items").querySelectorAll("button")[1].click();
            await until(() => button("Back to ticket"));
            button("Back to ticket").click();
            check(find("items").contains(document.activeElement),"ticket focus");
            await search("urn:item:123");
            await until(denied);
            check(!root.childElementCount && !visible(),"revoked page retained");
            break;
        }
        case "platform": {
            await pair();
            const panel = find("platform-panel");
            check(panel && !panel.open, "platform panel should start collapsed");
            const loadedBefore = performance.getEntriesByType("resource")
                .some(entry => entry.name.endsWith("/platform_bg.wasm"));
            check(!loadedBefore, "platform_bg.wasm loaded before interaction");
            panel.open = true;
            const isHidden = id => getComputedStyle(find(id).closest("label")).display === "none";
            check(!isHidden("platform-input"), "platform input should be visible initially");
            check(isHidden("platform-overlay"), "platform overlay should be hidden initially");
            check(isHidden("platform-overrides"), "platform overrides should be hidden initially");
            find("platform-op").value = "project_central_config";
            find("platform-op").dispatchEvent(new Event("change"));
            check(!isHidden("platform-input"), "platform input should be visible for project_central_config");
            check(!isHidden("platform-overlay"), "platform overlay should be visible for project_central_config");
            check(!isHidden("platform-overrides"), "platform overrides should be visible for project_central_config");
            find("platform-op").value = "central_config_schema";
            find("platform-op").dispatchEvent(new Event("change"));
            check(isHidden("platform-input"), "platform input should be hidden for central_config_schema");
            check(isHidden("platform-overlay"), "platform overlay should be hidden for central_config_schema");
            check(isHidden("platform-overrides"), "platform overrides should be hidden for central_config_schema");
            const runOp = async (op, payload) => {
                find("platform-op").value = op;
                find("platform-op").dispatchEvent(new Event("change"));
                find("platform-input").value = payload;
                find("platform-form").requestSubmit();
                await until(() => find("platform-status").textContent !== "Running check…"
                    && !find("platform-status").textContent.startsWith("Loads platform_bg.wasm"));
            };
            await runOp("validate_central_config", "schema_version = 1\n[agents]\ndefault_harness = \"codex\"\ndefault_count = 1\nmax_count = 4\n");
            check(find("platform-status").textContent.startsWith("OK: validate_central_config · digest "), find("platform-status").textContent);

            await runOp("validate_central_config", "schema_version = 1\nunknown_field = true\n");
            check(find("platform-status").textContent.includes("schema_error"), find("platform-status").textContent);

            await runOp("validate_central_config", "schema_version = 1\n[agents]\ndefault_count = 9\nmax_count = 2\n");
            check(find("platform-status").textContent.startsWith("Error: "), find("platform-status").textContent);
            const diagText = find("platform-diagnostics").textContent;
            check(diagText.includes("invalid_count"), diagText || find("platform-status").textContent);

            await runOp("validate_plugin_manifest_toml", [
                "schema_version = 1",
                'id = "demo-plugin"',
                'kind = "harness"',
                'version = "1.0.0"',
                'display_name = "Demo"',
                'description = "Browser WASM test"',
                'platforms = ["macos"]',
                'capabilities = ["harness.execute", "preflight.check", "lifecycle.health"]',
                "[entrypoint]",
                'crate = "tixology-plugin-demo"',
                'symbol = "register_plugin"',
                'execution_mode = "in_process"',
                "[permissions]",
                'filesystem = "none"',
                'network = "none"',
                "process_exec = false",
                "env_read = []",
                "secret_scopes = []",
                "[config]",
                'section = "plugins.settings.demo-plugin"',
                'schema_path = "schema.json"',
                "required_keys = []",
                "optional_keys = []",
                "secret_refs = []",
                "[lifecycle]",
                "preflight_timeout_seconds = 10",
                "shutdown_timeout_seconds = 10",
                "supports_replay_idempotency = true",
                "supports_health_check = true",
            ].join("\n"));
            check(find("platform-status").textContent.startsWith("OK: validate_plugin_manifest_toml · digest "), find("platform-status").textContent);

            await runOp("project_role_guidance", JSON.stringify({ role: "integrator", task: "task-9" }));
            check(find("platform-status").textContent.startsWith("OK: project_role_guidance"), find("platform-status").textContent);
            check(find("platform-output").textContent.includes("tix request GET /tasks/task-9/detached-review"), find("platform-output").textContent);

            find("logout").click();
            check(find("platform").childElementCount === 0, "platform panel retained after logout");
            break;
        }
        case "status": {
            await pair();
            const board = find("status-board");
            await until(() => board.textContent.includes("In Process") && board.textContent.includes("Queued"));
            const text = board.textContent;
            check(!text.includes("ext-blocker") && !text.includes("SUPER SECRET"), "out-of-scope blocker leaked");
            for (const label of ["Claimed work", "Awaiting review work", "Reviewing work", "Ready work", "Blocked work", "Held work", "Deferred work"]) {
                check(text.includes(label), `missing task row: ${label}`);
            }
            check(text.includes("Dwell ") && text.includes("Age "), "missing dwell or age label");
            const rows = [...board.querySelectorAll(".status-row")];
            const claimedRow = rows.find(r => r.textContent.includes("Claimed work"));
            check(claimedRow, "missing Claimed work row");
            const pop = claimedRow.querySelector(".status-popover");
            const taskBtnCheck = claimedRow.querySelector(".status-task-link");
            check(pop.id && taskBtnCheck.getAttribute("aria-describedby") === pop.id, "popover missing aria-describedby link");
            check(getComputedStyle(pop).display === "none", "popover must be hidden initially via [hidden] CSS");
            claimedRow.dispatchEvent(new MouseEvent("mouseenter", { bubbles: false }));
            check(getComputedStyle(pop).display !== "none", "hover must reveal popover");
            check(/\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z/.test(pop.textContent), "popover missing ISO timestamp");
            check(pop.textContent.includes("Implementing feature"), "popover missing latest activity");
            claimedRow.dispatchEvent(new MouseEvent("mouseleave", { bubbles: false }));
            check(getComputedStyle(pop).display === "none", "mouseleave must hide popover");
            claimedRow.dispatchEvent(new FocusEvent("focusin", { bubbles: true }));
            check(getComputedStyle(pop).display !== "none", "focusin must reveal popover");
            claimedRow.dispatchEvent(new MouseEvent("mouseleave", { bubbles: false }));
            check(getComputedStyle(pop).display !== "none", "mouseleave must not hide popover while focus is inside");
            claimedRow.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
            check(getComputedStyle(pop).display === "none", "Escape must hide popover");
            claimedRow.dispatchEvent(new FocusEvent("focusout", { bubbles: true, relatedTarget: null }));

            const blockedRow = rows.find(r => r.textContent.includes("Blocked work"));
            blockedRow.dispatchEvent(new MouseEvent("mouseenter", { bubbles: false }));
            check(blockedRow.querySelector(".status-popover").textContent.includes("External prerequisite"), "blocked popover missing redacted prerequisite");
            blockedRow.dispatchEvent(new MouseEvent("mouseleave", { bubbles: false }));

            // Task click-through + deep link + focus + Back navigation + tab switch.
            const taskBtn = claimedRow.querySelector(".status-task-link");
            check(taskBtn, "missing task click-through button");
            taskBtn.click();
            await until(() => location.hash === "#view=task&id=st-claimed" && board.querySelector(".status-back") && board.textContent.includes("In active build"));
            check(board.textContent.includes("Implementing feature"), "task detail missing activity");
            check(document.activeElement?.tagName === "H2", "task navigation must focus destination heading");

            // Tab switch preserves current route instead of resetting to overview.
            const hiddenDesc = Object.getOwnPropertyDescriptor(Document.prototype, "hidden");
            Object.defineProperty(document, "hidden", { configurable: true, get: () => true });
            document.dispatchEvent(new Event("visibilitychange"));
            check(find("view").hidden, "tab hide must clear protected view");
            Object.defineProperty(document, "hidden", { configurable: true, get: () => false });
            document.dispatchEvent(new Event("visibilitychange"));
            if (hiddenDesc) delete document.hidden;
            await until(() => !find("view").hidden && location.hash === "#view=task&id=st-claimed" && board.textContent.includes("In active build"), "tab-switch restore");

            // Browser Back from task returns to overview even with empty hash.
            history.back();
            await until(() => location.hash === "" && board.querySelector(".status-phase-cards") && !board.querySelector(".status-back"), "back to overview");

            // Phase click-through + deep link + return navigation.
            const phaseBtn = board.querySelector(".status-phase-link");
            check(phaseBtn, "missing phase click-through button");
            phaseBtn.click();
            await until(() => location.hash === "#view=phase&id=phase-a" && board.querySelector(".status-back") && board.textContent.includes("Waves"), "phase view");
            check(document.activeElement?.tagName === "H2", "phase navigation must focus destination heading");
            const phaseBack = board.querySelector(".status-back");
            check(phaseBack, "missing phase back button");
            phaseBack.click();
            await until(() => location.hash === "#view=overview" && board.querySelector(".status-phase-cards"), "phase back");
            break;
        }
        case "status-deep-link": {
            await until(visible);
            const board = find("status-board");
            await until(() => board.textContent.includes("In active build") && board.textContent.includes("Implementing feature"));
            check(location.hash === "#view=task&id=st-claimed", `deep link hash must remain shareable, got: ${location.hash}`);
            break;
        }
        case "status-deep-link-denied": {
            await until(visible);
            const board = find("status-board");
            await until(() => board.textContent.includes("Task not found in this scope."));
            check(!board.textContent.includes("SUPER SECRET") && !board.textContent.includes("top secret"), "out-of-scope deep link leaked");
            find("logout").click();
            check(board.childElementCount === 0, "status board retained after logout");
            check(location.hash === "", "deep link hash retained after logout");
            break;
        }
        case "guest":
        case "wrong-origin":
            await new Promise(resolve => setTimeout(resolve,100));
            check(!visible() && (scenario !== "wrong-origin" || denied()), "public shell changed authorization");
            break;
        case "wrong-scope": {
            await until(visible);
            const worker = new Worker("/dashboard/client-worker.mjs", {type:"module"});
            const send = message => new Promise((resolve, reject) => {
                worker.onmessage = ({data}) => data.error ? reject(new Error(data.error)) : resolve(data.value);
                worker.postMessage(message);
            });
            try {
                const key = await send({action:"open"});
                check(key.state === "ready", "missing enrolled identity");
                for (const op of ["access", "read"]) {
                    const operation = {op, scope:"/task/outside/"};
                    if (op === "read") operation.limit = 1;
                    const reply = await send({action:"operation", project:"dashboard-access-test",
                        expectedKey:key.publicKey, operation});
                    check([403,404].includes(reply.status) && reply.data === null, "unexpected scope response");
                }
            } finally {
                worker.terminate();
            }
            break;
        }
        case "blocked-storage":
            review();
            await until(denied);
            check(!sawProtected && !visible(), "storage failure revealed data");
            break;
        case "revoked-return":
            await until(denied);
            check(!sawProtected && !visible(), "revoked browser displayed saved data");
            break;
        case "wrong-project":
        case "expired-link":
        case "consumed-link":
            review();
            await until(denied);
            check(!visible() && find("pairing").hidden, "unusable invitation revealed protected data");
            break;
        case "switch-key": {
            review();
            await until(() => !find("pairing").hidden);
            await new Promise((resolve, reject) => {
                const remove = indexedDB.deleteDatabase("tix-dashboard");
                remove.onsuccess = resolve;
                remove.onerror = remove.onblocked = reject;
            });
            const replacement = new Worker("/dashboard/client-worker.mjs", {type:"module"});
            try {
                const key = await new Promise(resolve => {
                    replacement.onmessage = ({data}) => resolve(data.value.publicKey);
                    replacement.postMessage({id:1,action:"enroll"});
                });
                check(key !== find("fingerprint").textContent, "synthetic browser key did not change");
                find("pair").click();
                await until(denied);
                check(!visible(), "a different key obtained access");
            } finally {
                replacement.terminate();
            }
            break;
        }
        case "pair":
        case "recover":
            await pair();
            break;
        case "expiry":
            await pair();
            await until(() => denied() && find("view").hidden);
            check(find("items").textContent === "", "expired view retained content");
            break;
        case "return":
            await until(visible);
            break;
        case "hidden-return":
        case "prerender-return": {
            await until(() => !find("open").hidden || visible());
            await new Promise(resolve => setTimeout(resolve,500));
            check(!sawProtected && !visible(), "background page displayed protected data");
            await control("browser-idle", 0);
            fixtureVisibility.hidden = false;
            fixtureVisibility.prerendering = false;
            document.dispatchEvent(new Event(scenario === "prerender-return" ? "prerenderingchange" : "visibilitychange"));
            await until(visible);

            if (scenario === "hidden-return") {
                window.dispatchEvent(new PageTransitionEvent("pagehide", {persisted:true}));
                fixtureVisibility.hidden = true;
                window.dispatchEvent(new PageTransitionEvent("pageshow", {persisted:true}));
                await new Promise(resolve => setTimeout(resolve,500));
                check(!visible(), "background history restoration displayed protected data");
                await control("browser-idle", 6);
                fixtureVisibility.hidden = false;
                document.dispatchEvent(new Event("visibilitychange"));
                await until(visible);
            }
            break;
        }
        case "logout":
            await until(visible);
            find("logout").click();
            check(find("view").hidden && find("items").textContent === "", "logout retained content");
            await until(() => find("status").textContent === "Signed out.");
            break;
        case "inflight":
            await until(() => !find("open").hidden);
            find("open").click();
            await until(denied);
            check(!sawProtected && find("items").textContent === "", "revoked in-flight data reached the view");
            break;
        case "forget":
            await until(() => !find("open").hidden || denied());
            find("remove").click();
            await until(() => find("status").textContent.startsWith("Browser identity forgotten."));
            check(find("view").hidden, "forgotten browser retained content");
            break;
        default: throw new Error("unknown fixture scenario");
    }
    await control("result",{scenario,ok:true,sawProtected,searchMs});
} catch (error) {
    await control("result",{scenario,ok:false,error:error.message});
} finally {
    observer.disconnect();
}
