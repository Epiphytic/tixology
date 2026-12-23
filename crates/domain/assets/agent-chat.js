"use strict";

(() => {
  const pairingApi = "/v1/passkeys/listener-pairings/";
  const sessionApi = "/v1/passkeys/agent-sessions/";
  const conversations = "/v1/passkeys/conversations/";
  const panel = byId("agent-chat");
  const toggle = byId("chat-toggle");
  const attachments = byId("chat-attachments");
  function configureAttachments() {
    attachments.reset();
    const project = byId("chat-target").value;
    const branch = byId("chat-branch").value;
    const version = generation;
    attachments.configure({
      account: state.account, session: state.session, source: project, personal: state.personal,
      projectWrites: ["read-write", "admin"].includes(state.intent?.mode),
      thread: async () => {
        if (version !== generation) throw obsolete;
        await ensureThread(project, branch);
        if (version !== generation) throw obsolete;
        return state.thread;
      },
    });
    if (state.thread) attachments.refresh(state.thread).catch(() => {});
  }
  function invitationFrom(value) {
    const link = new URLSearchParams(value);
    const pairing = link.get("listener");
    const ticket = link.get("ticket");
    if (!/^[0-9a-f]{64}$/.test(pairing || "") || !/^[A-Za-z0-9_-]{1,4096}$/.test(ticket || "")) return null;
    return {pairing, ticket};
  }
  let invitation = invitationFrom(listenerFragment);
  listenerFragment = "";
  const storage = "tix-agent-chat";
  let state = null;
  let options;
  let manifest;
  let reviewed;
  let expiryTimer;
  let stopping = false;
  let pendingMessage;
  const pendingModel = new Map();
  let openingThread;
  let generation = 0;
  let cursor = 0;
  let busy = false;
  let poll;
  let polling;
  let disconnected = false;
  const obsolete = Symbol("obsolete chat operation");

  const status = text => { byId("chat-status").textContent = text; };
  async function signed(path, body, account = state?.account, credentials = "same-origin") {
    const version = generation;
    const current = () => {
      if (version !== generation) throw obsolete;
      if (!account || account !== sessionAccount || connected !== account) {
        throw new Error("Sign in with a passkey and connect the matching browser signer.");
      }
    };
    current();
    const result = await authorized("POST", path, body, account, credentials, current);
    current();
    return result;
  }
  const pairing = (action, data = {}) => signed(pairingApi + action, {pairing: state.pairing, ...data});
  const placementText = placement => placement?.simulated
    ? "Cloud simulator · " + placement.simulated.mode : "Local listener";
  function simulator(project, ready = {}) {
    state.simulatorProject = typeof project === "string" ? project : undefined;
    state.simulatorReady = ready;
    const unavailable = [];
    for (const mode of ["cold", "warm"]) {
      const enabled = !!state.simulatorProject && ready[mode] === true;
      byId("chat-placement").querySelector('[value="simulated-' + mode + '"]').disabled = !enabled;
      if (!enabled) unavailable.push(mode === "cold" ? "Cold provisioning needs an open window and available capacity." : "No verified warm host is available.");
    }
    byId("chat-placement-status").textContent = state.simulatorProject ? unavailable.join(" ") : "";
    const blocked = !placementAvailable(state.intent?.placement);
    byId("chat-send-button").disabled = blocked;
    return blocked;
  }
  function placementAvailable(placement) {
    return !placement?.simulated || state?.simulatorReady?.[placement.simulated.mode] === true;
  }
  function placementMatches(placement) {
    const expected = state.intent?.placement;
    return expected === "local" ? placement === "local"
      : expected?.simulated?.mode && expected.simulated.mode === placement?.simulated?.mode;
  }
  function remaining() {
    const deadlines = [state?.expires, state?.pairingExpires].filter(Number.isSafeInteger);
    return deadlines.length ? Math.min(...deadlines) * 1000 - Date.now() : Infinity;
  }
  function save() {
    clearTimeout(expiryTimer);
    if (state) {
      sessionStorage.setItem(storage, JSON.stringify(state));
      const left = remaining();
      if (Number.isFinite(left)) {
        expiryTimer = setTimeout(() => clear("Chat session expired. Pair again to continue."), Math.max(0, left));
      }
    } else {
      sessionStorage.removeItem(storage);
    }
  }
  function resetHistory(clearDraft = true) {
    cursor = 0;
    pendingMessage = undefined;
    pendingModel.clear();
    if (clearDraft) byId("chat-input").value = "";
    byId("chat-history").replaceChildren();
  }
  function clear(text = "") {
    generation += 1;
    clearTimeout(poll);
    busy = false;
    polling = undefined;
    stopping = false;
    byId("chat-stop").disabled = false;
    byId("chat-target").disabled = byId("chat-branch").disabled = false;
    byId("chat-exclusions").hidden = true;
    byId("chat-exclusions").textContent = "";
    disconnected = false;
    state = options = manifest = reviewed = invitation = null;
    byId("chat-code").hidden = byId("chat-code-label").hidden = byId("chat-pair").hidden = true;
    byId("chat-compare-code").value = "";
    byId("chat-admin-confirm").checked = false;
    for (const id of ["chat-agent", "chat-project", "chat-target", "chat-branch", "chat-review-projects"]) {
      byId(id).replaceChildren();
    }
    for (const id of ["chat-review-mode", "chat-expiry"]) byId(id).textContent = "";
    byId("chat-start").reset();
    byId("chat-project-label").hidden = true;
    for (const option of byId("chat-placement").options) option.disabled = option.value !== "local";
    byId("chat-placement-status").textContent = "";
    byId("chat-send-button").disabled = false;
    resetHistory();
    attachments.reset();
    save();
    for (const id of ["chat-start", "chat-review", "chat-active", "chat-stop", "chat-access"]) byId(id).hidden = true;
    byId("chat-config").hidden = false;
    byId("chat-error").textContent = "";
    status(text);
  }
  function errorMessage(error) {
    byId("chat-error").textContent = error instanceof Error ? error.message : "Chat is unavailable.";
    byId("chat-access").hidden = false;
  }
  function act(action) {
    return async event => {
      event?.preventDefault();
      if (busy) return;
      busy = true;
      byId("chat-error").textContent = "";
      byId("chat-access").hidden = true;
      const version = generation;
      try { await action(); } catch (error) {
        if (version === generation && error !== obsolete) errorMessage(error);
      } finally {
        if (version === generation) busy = false;
      }
    };
  }
  function show(open) {
    panel.hidden = !open;
    toggle.setAttribute("aria-expanded", String(open));
    if (!open) {
      clearTimeout(poll);
      attachments.closeCapture();
    } else schedule(0);
  }
  function schedule(delay = 1800) {
    clearTimeout(poll);
    if (!state || state.stopping || panel.hidden) return;
    const version = generation;
    poll = setTimeout(async () => {
      if (remaining() <= 0) { clear("Chat session expired. Pair again to continue."); return; }
      if (busy || polling === version) return schedule();
      polling = version;
      let next = 1800;
      try {
        if (await refresh(version)) next = 100;
      }
      catch (error) {
        if (version === generation && error.status === 410) {
          clear("Pairing expired. Open a new pairing link.");
        } else if (version === generation) {
          disconnected = true;
          simulator(state.simulatorProject);
          errorMessage(error);
          status("Chat disconnected. Retrying while the session remains active.");
        }
      } finally {
        if (polling === version) polling = undefined;
        if (version === generation) schedule(next);
      }
    }, delay);
  }
  function setOptions(id, values, chosen) {
    const select = byId(id);
    select.replaceChildren(...values.map(([value, label]) => {
      const option = document.createElement("option");
      option.value = value;
      option.textContent = label;
      return option;
    }));
    if (values.some(([value]) => value === chosen)) select.value = chosen;
  }
  async function loadAgents(project) {
    const data = await pairing("options", project ? {project} : {});
    if (Object.hasOwn(data, "simulator_project")) simulator(data.simulator_project, state.simulatorReady);
    const agent = byId("chat-agent").value;
    setOptions("chat-agent", (data.agents || []).map(({id, name}) => [id, name]), agent);
    if (!byId("chat-agent").value) throw new Error("No eligible agent is available for this scope.");
  }
  async function listProjects() {
    const agent = byId("chat-agent").value;
    const mode = byId("chat-mode").value;
    const found = await signed(sessionApi + "projects", {agent, mode});
    if (byId("chat-agent").value !== agent || byId("chat-mode").value !== mode) throw obsolete;
    options = found;
    const excluded = options.exclusions;
    const details = [];
    if (excluded) {
      details.push(excluded.ineligible_project_count + " discovered projects excluded by current access.");
      if (excluded.catalogue_limited) details.push("The project catalogue reached its discovery limit.");
      if (excluded.scope_limited) details.push("Some branch scopes exceed the session limit.");
      if (excluded.outside_catalogue_requires_explicit_selection) {
        details.push("Projects outside the catalogue require explicit selection.");
      }
    }
    byId("chat-exclusions").textContent = details.join(" ");
    byId("chat-exclusions").hidden = !details.length;
    setOptions("chat-project", Object.keys(options.projects || {}).map(id => [id, id]), byId("chat-project").value);
    byId("chat-project-label").hidden = byId("chat-scope").value !== "one";
  }
  async function personalProject() {
    const account = state.account;
    const home = await signed("/v1/deployment/home", undefined, account, "omit");
    if (!/^home-[0-9a-f]{32}$/.test(home.project)) throw new Error("Private home is unavailable.");
    await signed("/projects/" + home.project + "/bootstrap", undefined, account, "omit");
    return home.project;
  }
  function requireExactManifest(exact) {
    const intent = state?.intent;
    const scopes = projects => JSON.stringify(Object.entries(projects || {})
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([project, branches]) => [project, Array.isArray(branches) ? [...branches].sort() : null]));
    if (!intent || !exact || exact.origin !== location.origin || exact.human !== state.account
      || exact.device !== state.account || !hexKey.test(exact.worker || "") || exact.worker === state.account
      || !Number.isSafeInteger(exact.expires_at) || exact.expires_at > state.pairingExpires
      || exact.expires_at <= Date.now() / 1000 || exact.agent !== intent.agent || exact.mode !== intent.mode
      || scopes(exact.projects) !== scopes(intent.projects)) {
      throw new Error("The listener offered a manifest that does not match your requested access.");
    }
  }
  function showReview(exact) {
    manifest = exact;
    byId("chat-admin-confirm").checked = false;
    byId("chat-review-mode").textContent = exact.mode === "admin"
      ? "Administrative access can change project settings and records. Review every branch before enabling it."
      : exact.mode === "read-write" ? "Read and write" : "Read only";
    byId("chat-admin").hidden = exact.mode !== "admin";
    const facts = [
      "Agent: " + exact.agent,
      "Placement: " + placementText(state.intent.placement),
      "Worker: " + exact.worker,
      "Expires: " + new Date(exact.expires_at * 1000).toLocaleString(),
      ...Object.entries(exact.projects).map(([project, branches]) => project + " · " + branches.join(", ")),
    ];
    byId("chat-review-projects").replaceChildren(...facts.map(text => {
      const item = document.createElement("li");
      item.textContent = text;
      return item;
    }));
    byId("chat-review").hidden = false;
    status("Review the listener’s exact access.");
  }
  function showActive() {
    const projects = Object.keys(state.projects);
    const selected = state.target || projects[0];
    setOptions("chat-target", projects.map(project => [project, project]), selected);
    renderBranches();
    configureAttachments();
    byId("chat-target-label").hidden = state.personal;
    byId("chat-branch-label").hidden = state.personal;
    byId("chat-config").hidden = byId("chat-review").hidden = true;
    byId("chat-active").hidden = false;
    byId("chat-expiry").textContent = "Session expires " + new Date(state.expires * 1000).toLocaleTimeString();
    byId("chat-history").focus();
  }
  function renderBranches() {
    const project = byId("chat-target").value;
    setOptions("chat-branch", (state?.projects?.[project] || []).map(branch => [branch, branch]), state?.branch);
  }
  function switchThread() {
    const target = byId("chat-target").value;
    const branch = byId("chat-branch").value;
    if (state.target === target && state.branch === branch) return;
    generation += 1;
    busy = false;
    resetHistory();
    state.target = target;
    state.branch = branch;
    state.thread = state.threads?.[JSON.stringify([target, branch])];
    configureAttachments();
    save();
    schedule(0);
  }
  async function openSession(proof, version) {
    const result = await signed(sessionApi + "open", {review: state.review, worker_proof: proof});
    if (version !== generation) return;
    state.session = result.session;
    state.review = undefined;
    save();
    showActive();
  }
  async function reviewManifest(proposed) {
    requireExactManifest(proposed);
    const started = Date.now();
    const approval = await signed(sessionApi + "review", proposed);
    const exact = JSON.parse(approval.manifest);
    requireExactManifest(exact);
    if (exact.worker !== proposed.worker) throw new Error("The reviewed worker identity changed.");
    reviewed = {...approval, validUntil: started + 60_000};
    showReview(exact);
  }
  async function refresh(version) {
    const expiry = state.expires || state.pairingExpires;
    if (expiry && Date.now() >= expiry * 1000) {
      clear("Chat session expired. Pair again to continue.");
      return;
    }
    const current = await pairing("status");
    if (version !== generation) return;
    if (disconnected) {
      disconnected = false;
      byId("chat-error").textContent = "";
      byId("chat-access").hidden = true;
    }
    if (["stopped", "expired", "denied"].includes(current.state)) {
      clear(current.state === "expired" ? "Pairing expired. Open a new pairing link." : "Chat stopped.");
      return;
    }
    const unavailable = simulator(current.simulator_project, current.simulator_ready);
    if (current.state === "paired") {
      byId("chat-start").hidden = false;
      if (!byId("chat-agent").options.length) await loadAgents();
      status("Listener paired.");
    }
    if (state.intent && ["pending", "review", "ready"].includes(current.state) && !placementMatches(current.placement)) {
      throw new Error("The listener placement does not match your selection.");
    }
    if (current.state === "pending") status("Waiting for placement: " + placementText(state.intent?.placement) + ".");
    const proposed = typeof current.manifest === "string" ? JSON.parse(current.manifest) : current.manifest;
    if (current.review_required && !state.session && state.review) {
      state.review = undefined;
      state.expires = undefined;
      reviewed = undefined;
      byId("chat-admin-confirm").checked = false;
      save();
    }
    if (current.review && proposed && !state.review && !state.session) {
      requireExactManifest(proposed);
      state.review = current.review;
      state.projects = proposed.projects;
      state.expires = proposed.expires_at;
      save();
      byId("chat-review").hidden = true;
    }
    if (current.state === "review" && !state.review && !reviewed) {
      await reviewManifest(proposed);
    }
    if (state.session && current.state === "ready" && !current.session) {
      clear("Chat session ended. Pair again to continue.");
      return;
    }
    if (!state.session && current.session) {
      state.session = current.session;
      state.review = undefined;
      if (current.session_expires_at) state.expires = current.session_expires_at;
      save();
      showActive();
    } else if (current.state === "ready" && state.review && !state.session && current.worker_proof) {
      await openSession(current.worker_proof, version);
    }
    if (version !== generation || !state.session) return;
    if (["queued", "picked", "running"].includes(current.job?.state)) {
      status("Waiting for the agent’s reply.");
    } else if (current.job?.state === "declined") {
      status("The selected simulator became unavailable. The last message did not run.");
    } else if (current.job?.state === "held") {
      status("The last message has an uncertain outcome. It will not run again automatically.");
    } else if (unavailable) {
      status("The selected simulator placement is unavailable. Stop and pair again to change placement.");
    } else {
      status("Chat connected. Placement: " + placementText(state.intent?.placement) + ".");
    }
    if (state.thread) return readEvents(version);
  }
  async function readEvents(version) {
    const thread = state.thread;
    let page;
    try {
      page = await signed(conversations + thread + "/events", {after: cursor, limit: 32});
    } catch (error) {
      if (version !== generation || state.thread !== thread) return;
      if (error.status !== 410) throw error;
      byId("chat-history").replaceChildren();
      if (Number.isSafeInteger(error.resumeAfter)) {
        cursor = error.resumeAfter;
      } else {
        for (const key of Object.keys(state.threads || {})) {
          if (state.threads[key] === thread) delete state.threads[key];
        }
        state.thread = undefined;
        cursor = 0;
        configureAttachments();
        save();
      }
      status("Earlier conversation messages are no longer retained.");
      return;
    }
    if (version !== generation || state.thread !== thread) return;
    for (const event of page.events) {
      if (!["human_message", "agent_message"].includes(event.kind)) continue;
      const row = document.createElement("li");
      row.textContent = (event.kind === "human_message" ? "You: " : "Agent: ") + event.body.text;
      byId("chat-history").append(row);
    }
    cursor = page.after;
    return page.more;
  }
  async function ensureThread(project, branch) {
    if (state.thread && state.target === project && state.branch === branch) return;
    const key = JSON.stringify([project, branch]);
    const version = generation;
    if (openingThread?.version === version && openingThread.key === key) return openingThread.result;
    const open = {version,key,result:openThread(project,branch,key)};
    openingThread = open;
    try { await open.result; }
    finally {
      if (openingThread === open) openingThread = undefined;
    }
  }

  async function openThread(project, branch, key) {
    const existing = state.threads?.[key];
    const thread = existing || crypto.randomUUID();
    if (!existing) {
      await signed(conversations + "open", {
        id: thread, agent: state.agent, retention_seconds: 86400,
        ...(state.personal ? {} : {project, scope: branch}),
      });
    }
    resetHistory(false);
    state.thread = thread;
    state.target = project;
    state.branch = branch;
    (state.threads ||= {})[key] = thread;
    save();
  }

  toggle.addEventListener("click", () => show(panel.hidden));
  for (const id of ["chat-scope", "chat-mode", "chat-agent"]) {
    byId(id).addEventListener("change", () => {
      options = null;
      byId("chat-exclusions").hidden = true;
      byId("chat-project-label").hidden = byId("chat-scope").value !== "one";
    });
  }
  byId("chat-projects").addEventListener("click", act(listProjects));
  byId("chat-target").addEventListener("change", () => {
    renderBranches();
    switchThread();
  });
  byId("chat-branch").addEventListener("change", switchThread);
  byId("chat-pair").addEventListener("click", act(async () => {
    const account = selectedAccount();
    if (!invitation) return;
    if (state) throw new Error("Stop the current chat before pairing another listener.");
    const code = byId("chat-compare-code").value.trim().toLowerCase();
    if (!/^[0-9a-f]{32}$/.test(code)) throw new Error("Enter the 32-character code shown by the listener.");
    const version = generation;
    const {pairing: id, ticket} = invitation;
    const claimed = await signed(pairingApi + "claim", {pairing: id, code, ticket}, account);
    if (version !== generation) return;
    state = {account, pairing: id, pairingExpires: claimed.expires_at};
    simulator(claimed.simulator_project);
    invitation = null;
    byId("chat-compare-code").value = "";
    byId("chat-pair").hidden = byId("chat-code").hidden = byId("chat-code-label").hidden = true;
    byId("chat-stop").hidden = false;
    save();
    schedule(0);
  }));
  byId("chat-start").addEventListener("submit", act(async () => {
    const selection = byId("chat-scope").value;
    const mode = byId("chat-mode").value;
    const agent = byId("chat-agent").value;
    const selectedPlacement = byId("chat-placement").value;
    const placement = selectedPlacement === "local" ? "local" : {
      simulated: {mode: selectedPlacement === "simulated-cold" ? "cold" : "warm"},
    };
    if (!placementAvailable(placement)) throw new Error("The selected simulator placement is unavailable.");
    let projects;
    if (selection === "personal") {
      const project = await personalProject();
      projects = {[project]: ["/task/"]};
    } else {
      if (!options) await listProjects();
      if (selection === "all") {
        if (!options.fits_session) throw new Error("Choose a specific project to stay within the session limits.");
        projects = options.projects;
      } else {
        const project = byId("chat-project").value;
        if (!Object.hasOwn(options.projects, project)) throw new Error("Choose an eligible project.");
        projects = {[project]: options.projects[project]};
      }
    }
    if (!Object.keys(projects).length) throw new Error("No project is available for this session.");
    if (placement !== "local" && (Object.keys(projects).length !== 1
      || !Object.hasOwn(projects, state.simulatorProject || ""))) {
      throw new Error("Choose the listener’s configured simulator project as the only project.");
    }
    await pairing("intent", {agent, mode, projects, placement});
    state.personal = selection === "personal";
    state.agent = agent;
    state.intent = {agent, mode, projects, placement};
    save();
    byId("chat-start").hidden = true;
    status("Waiting for the local listener.");
    schedule(0);
  }));
  byId("chat-approve").addEventListener("click", act(async () => {
    if (!manifest || !reviewed) return;
    if (Date.now() >= reviewed.validUntil) {
      await reviewManifest(manifest);
      status("The review expired. Check the refreshed manifest and confirm again.");
      return;
    }
    const acknowledge = manifest.mode === "admin" && byId("chat-admin-confirm").checked;
    if (manifest.mode === "admin" && !acknowledge) throw new Error("Confirm administrative access before continuing.");
    try {
      await pairing("confirm", {review: reviewed.review, ...(acknowledge ? {acknowledge_admin: true} : {})});
    } catch (error) {
      if (![404, 409].includes(error.status)) throw error;
      await reviewManifest(manifest);
      status("The review changed. Check the refreshed manifest and confirm again.");
      return;
    }
    state.review = reviewed.review;
    state.projects = manifest.projects;
    state.expires = manifest.expires_at;
    save();
    byId("chat-review").hidden = true;
    status("Waiting for the listener’s signed confirmation.");
    byId("chat-status").focus();
    schedule(0);
  }));
  byId("chat-send").addEventListener("submit", act(async () => {
    if (!placementAvailable(state?.intent?.placement)) throw new Error("The selected simulator placement is unavailable.");
    const box = byId("chat-input");
    const text = box.value;
    const modelAccess = new Map(attachments.modelSelection());
    const project = byId("chat-target").value;
    const branch = byId("chat-branch").value;
    const version = generation;
    byId("chat-target").disabled = byId("chat-branch").disabled = true;
    try {
      await ensureThread(project, branch);
      if (!pendingMessage || pendingMessage.text !== text) {
        pendingMessage = {id: crypto.randomUUID(), text};
        pendingModel.clear();
      }
      await signed(conversations + state.thread + "/messages", pendingMessage);
      const base = conversations + state.thread;
      const permission = (verb, attachment, digest) => signed(base + "/attachment-model/" + verb, {
        attachment,digest,session:state.session,message:pendingMessage.id,
      });
      for (const [key, item] of pendingModel) {
        if (modelAccess.get(key)?.digest === item.digest) continue;
        const alreadyRemoved = error => {
          if (error.status !== 404) throw error;
        };
        if (item.granted) await permission("revoke", item.id, item.digest).catch(alreadyRemoved);
        await signed(base + "/attachments/" + item.id + "/detach", {}).catch(alreadyRemoved);
        pendingModel.delete(key);
      }
      for (const [key, reference] of modelAccess) {
        let item = pendingModel.get(key);
        if (!item) {
          item = {id:crypto.randomUUID(),digest:reference.digest,granted:false};
          pendingModel.set(key, item);
        }
        const source = {source_project:reference.source_project,artifact:reference.artifact};
        const attach = () => signed(base + "/attachments/attach", {
          ...source,id:item.id,message:pendingMessage.id,
        });
        try {
          await attach();
        } catch (failure) {
          if (failure.status !== 409) throw failure;
          let settlement;
          try {
            settlement = await signed(base + "/attachments/" + item.id + "/reconcile", source);
          } catch {
            throw failure;
          }
          if (settlement.detached !== 1) throw failure;
          item.id = crypto.randomUUID();
          item.granted = false;
          await attach();
        }
        await permission("grant", item.id, item.digest);
        item.granted = true;
      }
      await pairing("enqueue", {session: state.session, project, conversation: state.thread, message: pendingMessage.id});
      pendingMessage = undefined;
      pendingModel.clear();
      attachments.clearModelSelection();
      if (box.value === text) box.value = "";
      status("Waiting for the agent’s reply.");
      schedule(0);
    } finally {
      if (version === generation) byId("chat-target").disabled = byId("chat-branch").disabled = false;
    }
  }));
  byId("chat-stop").addEventListener("click", async () => {
    if (!state || stopping) return;
    const {pairing: id, account, pairingExpires, expires} = state;
    clear("Stopping chat.");
    state = {pairing: id, account, pairingExpires, expires, stopping: true};
    save();
    byId("chat-config").hidden = true;
    byId("chat-stop").hidden = false;
    byId("chat-stop").disabled = true;
    stopping = true;
    const version = generation;
    try {
      await signed(pairingApi + "stop", {pairing: id}, account);
      if (version === generation) clear("Chat stopped. Open a new pairing link to change session scope.");
    } catch (error) {
      if (version === generation && error !== obsolete) {
        errorMessage(error);
        status("Stop could not be confirmed. Retry Stop chat.");
      }
    } finally {
      if (version === generation) {
        stopping = false;
        byId("chat-stop").disabled = false;
      }
    }
  });
  window.addEventListener("tix-chat-logout-pending", () => {
    const retry = state?.stopping && {
      pairing: state.pairing, account: state.account, pairingExpires: state.pairingExpires,
      expires: state.expires, stopping: true,
    };
    clear();
    if (retry) {
      state = retry;
      save();
      byId("chat-config").hidden = true;
      byId("chat-stop").hidden = false;
      status("Stop could not be confirmed. Retry Stop chat.");
    }
  });
  window.addEventListener("tix-chat-reset", () => clear());
  window.addEventListener("tix-chat-account-input", () => {
    if (state || connected || sessionAccount) clear();
  });
  byId("chat-access").querySelector("a").addEventListener("click", event => {
    event.preventDefault();
    select("create");
    byId("request-form").querySelector("input, select").focus();
  });
  window.addEventListener("tix-chat-signer", () => {
    if (state || !connected || connected !== sessionAccount) return;
    try {
      const saved = JSON.parse(sessionStorage.getItem(storage));
      if (saved?.account !== sessionAccount) return;
      state = saved;
      simulator(state.simulatorProject);
      save();
      if (state.stopping) {
        byId("chat-config").hidden = true;
        status("Stop could not be confirmed. Retry Stop chat.");
      } else if (state.session) showActive();
      byId("chat-stop").hidden = false;
      show(true);
    } catch { clear(); }
  });
  function showInvitation() {
    if (!invitation) return;
    byId("chat-compare-code").value = "";
    byId("chat-code").hidden = byId("chat-pair").hidden = byId("chat-code-label").hidden = false;
    show(true);
  }
  window.addEventListener("tix-listener-fragment", event => {
    invitation = invitationFrom(event.detail);
    if (!invitation) return;
    showInvitation();
  });
  showInvitation();
})();
