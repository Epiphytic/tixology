// Thin browser adapter for platform_bg.wasm. Zero validation logic lives in JS.
export const PLATFORM_OPERATIONS = [
    { id: "validate_central_config", group: "Configuration", label: "Validate central config (TOML)", inputKind: "toml", needsOverlay: false },
    { id: "project_central_config", group: "Configuration", label: "Project merged config (TOML)", inputKind: "toml", needsOverlay: true },
    { id: "resolve_central_config", group: "Configuration", label: "Resolve merged config (TOML)", inputKind: "toml", needsOverlay: true },
    { id: "admit_local_placement", group: "Configuration", label: "Check local placement (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "validate_harness_mapping", group: "Configuration", label: "Validate harness mapping (JSON)", inputKind: "json", needsOverlay: false },
    { id: "validate_runtime_profiles", group: "Configuration", label: "Validate runtime profiles (JSON)", inputKind: "json", needsOverlay: false },
    { id: "central_config_schema", group: "Configuration", label: "Show central config schema", inputKind: "none", needsOverlay: false },
    { id: "validate_plugin_manifest_toml", group: "Plugins", label: "Validate plugin manifest (TOML)", inputKind: "toml", needsOverlay: false },
    { id: "validate_plugin_manifest_json", group: "Plugins", label: "Validate plugin manifest (JSON)", inputKind: "json", needsOverlay: false },
    { id: "project_plugin_registry", group: "Plugins", label: "Project plugin registry (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "validate_plugin_registry_startup", group: "Plugins", label: "Validate plugin startup (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "plugin_manifest_schema", group: "Plugins", label: "Show plugin manifest schema", inputKind: "none", needsOverlay: false },
    { id: "evaluate_path_policy", group: "Policy", label: "Evaluate path policy (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "classify_tool_access", group: "Policy", label: "Classify tool access (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "resolve_hook_event", group: "Policy", label: "Resolve hook event (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "verify_execution_brief", group: "Policy", label: "Verify execution brief (JSON)", inputKind: "request_json", needsOverlay: false },
    { id: "project_role_guidance", group: "Policy", label: "Project role guidance (JSON)", inputKind: "request_json", needsOverlay: false },
];

const OPS_BY_ID = new Map(PLATFORM_OPERATIONS.map(entry => [entry.id, entry]));

export function buildPlatformRequest(op, fields = {}) {
    const spec = OPS_BY_ID.get(op);
    if (!spec) throw new Error("Unknown platform operation");
    if (spec.inputKind === "none") return { action: "platform", op, input: {} };
    if (spec.needsOverlay) {
        return {
            action: "platform",
            op,
            input: {
                repo_toml: fields.text ?? "",
                overlay_toml: fields.overlay ?? "",
                cli_overrides_json: fields.overrides ?? "",
            },
        };
    }
    return { action: "platform", op, input: { [spec.inputKind]: fields.text ?? "" } };
}

export function summarizeEnvelope(op, result) {
    if (result && typeof result === "object" && result.ok === true) {
        const data = result.data ?? {};
        const digest = data.config_digest ?? data.digest_sha256 ?? data.registry_digest_sha256 ?? data.sha256 ?? null;
        const diagnostics = Array.isArray(result.diagnostics)
            ? result.diagnostics
            : (Array.isArray(data.diagnostics) ? data.diagnostics : []);
        const rendered = typeof data.rendered === "string"
            ? data.rendered
            : (typeof data.guidance === "string" ? data.guidance : null);
        const parts = [`OK: ${op}`];
        if (digest) parts.push(`digest ${digest}`);
        if (diagnostics.length) parts.push(`${diagnostics.length} diagnostic(s)`);
        return {
            ok: true,
            statusText: parts.join(" · "),
            digest,
            diagnostics,
            rendered,
            detailJson: JSON.stringify(result, null, 2),
        };
    }
    if (result && typeof result === "object" && result.ok === false) {
        const error = result.error ?? {};
        const code = error.code ?? "error";
        const kind = error.kind ?? null;
        const message = error.message ?? "Operation failed";
        const diagnostics = Array.isArray(error.diagnostics) ? error.diagnostics : [];
        const label = kind ? `${code} (${kind})` : code;
        return {
            ok: false,
            statusText: `Error: ${label}: ${message}`,
            digest: null,
            diagnostics,
            rendered: null,
            detailJson: JSON.stringify(result, null, 2),
        };
    }
    if (result && typeof result === "object" && typeof result.$schema === "string") {
        const title = result.title ?? result.$id ?? op;
        return {
            ok: true,
            statusText: `OK: schema ${title}`,
            digest: null,
            diagnostics: [],
            rendered: null,
            detailJson: JSON.stringify(result, null, 2),
        };
    }
    return {
        ok: false,
        statusText: `Error: unexpected response for ${op}`,
        digest: null,
        diagnostics: [],
        rendered: null,
        detailJson: JSON.stringify(result ?? null, null, 2),
    };
}

function el(tag, text) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    return node;
}

export function platformInspector(root, invoke) {
    let generation = 0;
    const panel = el("details");
    panel.id = "platform-panel";
    panel.append(el("summary", "Platform tools (config, plugins, policy)"));

    const form = el("form");
    form.id = "platform-form";
    form.autocomplete = "off";

    const opSelect = el("select");
    opSelect.id = "platform-op";
    const groups = new Map();
    for (const op of PLATFORM_OPERATIONS) {
        let group = groups.get(op.group);
        if (!group) {
            group = document.createElement("optgroup");
            group.label = op.group;
            groups.set(op.group, group);
            opSelect.append(group);
        }
        group.append(new Option(op.label, op.id));
    }
    const opLabel = el("label", "Operation");
    opLabel.append(opSelect);

    const input = el("textarea");
    input.id = "platform-input";
    input.rows = 6;
    const inputLabel = el("label", "Input payload (TOML or JSON)");
    inputLabel.append(input);

    const overlay = el("textarea");
    overlay.id = "platform-overlay";
    overlay.rows = 3;
    const overlayLabel = el("label", "Host overlay TOML (optional)");
    overlayLabel.append(overlay);

    const overrides = el("input");
    overrides.id = "platform-overrides";
    overrides.type = "text";
    const overridesLabel = el("label", "CLI overrides JSON (optional)");
    overridesLabel.append(overrides);

    const submit = el("button", "Run check");
    submit.type = "submit";

    const status = el("p", "Loads platform_bg.wasm when you run a check.");
    status.id = "platform-status";
    status.setAttribute("role", "status");

    const diagList = el("ul");
    diagList.id = "platform-diagnostics";

    const output = el("pre");
    output.id = "platform-output";

    function syncFields() {
        const spec = OPS_BY_ID.get(opSelect.value);
        const showOverlay = Boolean(spec?.needsOverlay);
        const showInput = spec?.inputKind !== "none";
        inputLabel.hidden = !showInput;
        overlayLabel.hidden = !showOverlay;
        overridesLabel.hidden = !showOverlay;
    }

    opSelect.addEventListener("change", syncFields);
    syncFields();

    form.append(opLabel, inputLabel, overlayLabel, overridesLabel, submit);
    panel.append(form, status, diagList, output);
    root.replaceChildren(panel);

    form.addEventListener("submit", async event => {
        event.preventDefault();
        const turn = ++generation;
        const op = opSelect.value;
        status.textContent = "Running check…";
        diagList.replaceChildren();
        output.textContent = "";
        try {
            const request = buildPlatformRequest(op, {
                text: input.value,
                overlay: overlay.value,
                overrides: overrides.value,
            });
            const result = await invoke(request);
            if (turn !== generation || !root.isConnected) return;
            const summary = summarizeEnvelope(op, result);
            status.textContent = summary.statusText;
            diagList.replaceChildren(...summary.diagnostics.map(diag => {
                const parts = [diag.severity, diag.code, diag.path, diag.message].filter(Boolean);
                return el("li", parts.join(" · "));
            }));
            output.textContent = summary.rendered ?? summary.detailJson;
        } catch {
            if (turn === generation) status.textContent = "Error: platform check failed.";
        }
    });

    return () => {
        generation += 1;
        root.replaceChildren();
    };
}
