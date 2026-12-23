"use strict";

const pagePath = "/v1/deployment/request";
const requests = "/v1/deployment/requests";
const byId = id => document.getElementById(id);
const accountField = byId("account");
const message = byId("message");
const hexKey = /^[0-9a-f]{64}$/;
const tokenPattern = /^#access=([0-9a-f]{64})$/;
const encoder = new TextEncoder();

let proof = accessFragment ? {kind: "link", value: accessFragment} : null;
accessFragment = undefined;
let reviewProof;
let connected;
let sessionAccount;
let pendingSignature;
let pendingRequest;
let requestResult;
let review;
let confirmation;
let decisionAttempt;
let proposalRevision = 0;
let busy = false;
let homeAccountVersion = 0;
let agentSessionReview;
let activeAgentSession;
let agentSessionProjects;

function select(mode) {
  for (const name of ["create", "review"]) {
    byId(name).hidden = name !== mode;
    byId("show-" + name).setAttribute("aria-pressed", String(name === mode));
  }
}

byId("origin").textContent = location.origin;
byId("link-ready").hidden = !proof;
select(proof ? "review" : "create");

window.addEventListener("hashchange", () => {
  const hash = location.hash;
  const token = tokenPattern.exec(hash)?.[1];
  if (hash) history.replaceState(null, "", pagePath);
  if (hash.startsWith("#listener=")) {
    window.dispatchEvent(new CustomEvent("tix-listener-fragment", {detail: hash.slice(1)}));
  }
  if (!token) return;
  closeManual();
  resetReview();
  proof = {kind: "link", value: token};
  byId("code").value = "";
  byId("link-ready").hidden = false;
  select("review");
});

window.addEventListener("pagehide", () => {
  closeManual();
  resetReview();
  clearRequest();
  clearHome();
  clearAgentSession();
  agentSessionProjects = undefined;
  proof = undefined;
  byId("code").value = "";
  byId("link-ready").hidden = true;
});

function bytesToHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

function accountKey(text) {
  if (hexKey.test(text)) return text;
  if (!/^npub1[023456789acdefghjklmnpqrstuvwxyz]{58}$/.test(text)) {
    throw new Error("Enter an npub or a 64-character lowercase hexadecimal public key.");
  }
  const alphabet = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
  const values = Array.from(text.slice(5), character => alphabet.indexOf(character));
  const generators = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let checksum = 1;
  for (const value of [3, 3, 3, 3, 0, 14, 16, 21, 2, ...values]) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let index = 0; index < generators.length; index++) {
      if ((top >>> index) & 1) checksum ^= generators[index];
    }
  }
  if (checksum !== 1 || (values[51] & 15) !== 0) throw new Error("Check the npub and try again.");
  const bytes = [];
  let bits = 0;
  let accumulator = 0;
  for (const value of values.slice(0, -6)) {
    accumulator = (accumulator << 5) | value;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((accumulator >>> bits) & 255);
    }
  }
  return bytesToHex(bytes);
}

async function jsonResponse(path, options) {
  const response = await fetch(path, {
    ...options, redirect: "error", cache: "no-store", referrerPolicy: "no-referrer",
  });
  if (response.ok) return response.json();
  if (response.status === 410 && (path.startsWith("/v1/passkeys/conversations/")
    || path.startsWith("/v1/passkeys/listener-pairings/"))) {
    const body = await response.json();
    throw Object.assign(new Error(body.error), {status: 410, resumeAfter: body.resume_after});
  }
  if (response.status === 404) throw Object.assign(new Error("Request unavailable. Check the handoff and your access."), {status: 404});
  if (response.status === 403) throw new Error("This account does not have permission for that action.");
  if (response.status === 401) throw new Error("The signature was not accepted. Sign the exact request again.");
  if (response.status === 409) throw Object.assign(new Error("The request or your access changed. Load it again before deciding."), {status: 409});
  if (response.status === 429) throw new Error("Request limit reached. Try again later.");
  throw new Error("The request failed (" + response.status + "). Check the fields and try again.");
}

function passkeyApi(route, method = "GET", body) {
  return jsonResponse("/v1/passkeys/" + route, {
    method, credentials: "same-origin",
    ...(body === undefined ? {} : {
      headers: {"Content-Type": "application/json"}, body: JSON.stringify(body),
    }),
  });
}

function setSession(account) {
  sessionAccount = hexKey.test(account ?? "") ? account : undefined;
  byId("logout").hidden = !sessionAccount;
  byId("session").textContent = sessionAccount
    ? "Passkey account " + sessionAccount + ". Use its Nostr signer to authorize requests."
    : "";
  if (sessionAccount && !accountField.value.trim()) accountField.value = sessionAccount;
}

const initialSession = passkeyApi("session").then(value => setSession(value.account)).catch(() => {});

function selectedAccount() {
  const account = accountKey(accountField.value.trim());
  if (sessionAccount && sessionAccount !== account) {
    throw new Error("The public key differs from the passkey account. Sign out to switch accounts.");
  }
  return account;
}

async function run(action) {
  if (busy) return;
  busy = true;
  message.textContent = "";
  try {
    await action();
  } catch (error) {
    message.textContent = error instanceof Error ? error.message : "The operation failed. Try again.";
  } finally {
    busy = false;
  }
}

function button(id, action) {
  byId(id).addEventListener("click", () => run(action));
}

function form(id, action) {
  byId(id).addEventListener("submit", event => {
    event.preventDefault();
    run(() => action(new FormData(event.target)));
  });
}

button("show-create", () => select("create"));
button("show-review", () => select("review"));
button("connect", async () => {
  await initialSession;
  if (!window.nostr?.getPublicKey || !window.nostr?.signEvent) {
    throw new Error("No browser signer found. Enter your public key and use a local signer when prompted.");
  }
  const account = await window.nostr.getPublicKey();
  if (!hexKey.test(account)) throw new Error("The browser signer returned an invalid public key.");
  if ((accountField.value.trim() || sessionAccount) && selectedAccount() !== account) {
    throw new Error("The browser signer does not match the selected account.");
  }
  accountField.value = account;
  connected = account;
  window.dispatchEvent(new Event("tix-chat-signer"));
  message.textContent = "Browser signer connected.";
});

button("passkey", async () => {
  await initialSession;
  if (!window.PublicKeyCredential?.parseRequestOptionsFromJSON) {
    throw new Error("Passkey sign-in is unavailable in this browser. Use your Nostr signer.");
  }
  const account = selectedAccount();
  const options = await passkeyApi("login/begin", "POST", {account});
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.public_key),
  });
  if (!credential) throw new Error("Passkey sign-in was canceled.");
  const session = await passkeyApi("login/finish", "POST", {
    account, challenge: options.challenge, credential: credential.toJSON(),
  });
  if (session.account !== account) throw new Error("The signed-in account does not match.");
  setSession(session.account);
  message.textContent = "Signed in. Use your Nostr signer when authorizing a request.";
});

button("logout", async () => {
  window.dispatchEvent(new Event("tix-chat-logout-pending"));
  clearHome();
  clearAgentSession();
  agentSessionProjects = undefined;
  await passkeyApi("logout", "POST");
  window.dispatchEvent(new Event("tix-chat-reset"));
  connected = undefined;
  accountField.value = "";
  setSession(undefined);
  resetReview();
  clearRequest();
  message.textContent = "Signed out.";
});

accountField.addEventListener("input", () => {
  window.dispatchEvent(new Event("tix-chat-account-input"));
  clearHome();
  clearAgentSession();
  agentSessionProjects = undefined;
  connected = undefined;
  resetReview();
  clearRequest();
});

function clearHome() {
  homeAccountVersion += 1;
  byId("home").hidden = true;
  byId("home-project").textContent = "";
}

button("open-home", async () => {
  await initialSession;
  clearHome();
  const version = homeAccountVersion;
  const account = selectedAccount();
  const home = await authorized("POST", "/v1/deployment/home", undefined, account);
  if (version !== homeAccountVersion || selectedAccount() !== account) return;
  if (!/^home-[0-9a-f]{32}$/.test(home.project) || !hexKey.test(home.owner)) {
    throw new Error("Private home unavailable.");
  }
  await authorized("POST", "/projects/" + home.project + "/bootstrap", undefined, account);
  if (version !== homeAccountVersion || selectedAccount() !== account) return;
  byId("home-project").textContent = home.project;
  byId("home").hidden = false;
});

function manualAuthorization(method, url, body) {
  byId("manual-target").textContent = method + " " + url;
  byId("manual-body").value = body ?? "";
  byId("manual-header").value = "";
  byId("manual").hidden = false;
  byId("manual-header").focus();
  return new Promise(resolve => { pendingSignature = resolve; });
}

function closeManual(header) {
  if (!pendingSignature) return;
  const resolve = pendingSignature;
  pendingSignature = undefined;
  byId("manual").hidden = true;
  byId("manual-header").value = "";
  byId("manual-body").value = "";
  byId("manual-target").textContent = "";
  resolve(header);
}

byId("manual-form").addEventListener("submit", event => {
  event.preventDefault();
  closeManual(byId("manual-header").value.trim());
});
byId("manual-cancel").addEventListener("click", () => closeManual());

async function signedHeader(method, url, raw, account) {
  const tags = [
    ["u", url], ["method", method], ["nonce", bytesToHex(crypto.getRandomValues(new Uint8Array(16)))],
  ];
  if (raw) {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(raw));
    tags.push(["payload", bytesToHex(new Uint8Array(digest))]);
  }
  const event = await window.nostr.signEvent({
    kind: 27235, tags, content: "", created_at: Math.floor(Date.now() / 1000),
  });
  if (event?.pubkey !== account) throw new Error("The browser signed with a different account.");
  return "Nostr " + btoa(String.fromCharCode(...encoder.encode(JSON.stringify(event))));
}

async function authorized(method, path, data, account, credentials = "omit", check = () => {}) {
  await initialSession;
  check();
  if (selectedAccount() !== account) throw new Error("Select the original account and try again.");
  const raw = data === undefined ? undefined : JSON.stringify(data);
  const url = location.origin + path;
  const header = connected === account
    ? await signedHeader(method, url, raw, account)
    : await manualAuthorization(method, url, raw);
  check();
  if (!header) throw new Error("Signing canceled.");
  let signedKey;
  try {
    if (header.startsWith("Nostr ") && header.length <= 8192) {
      signedKey = JSON.parse(atob(header.slice(6))).pubkey;
    }
  } catch {
    throw new Error("Paste the complete signed Nostr authorization header.");
  }
  if (signedKey !== account || selectedAccount() !== account) {
    throw new Error("The signature does not match the selected account.");
  }
  return jsonResponse(path, {
    method, credentials, body: raw,
    headers: {Authorization: header, ...(raw === undefined ? {} : {"Content-Type": "application/json"})},
  });
}

function clearAgentReview() {
  agentSessionReview = undefined;
  byId("agent-session-open").reset();
  byId("agent-session-manifest").value = "";
  byId("agent-session-open").hidden = true;
}

function clearAgentSession() {
  clearAgentReview();
  activeAgentSession = undefined;
  byId("agent-session-id").value = "";
  byId("agent-session-active").hidden = true;
}

button("agent-session-projects", async () => {
  await initialSession;
  const account = selectedAccount();
  if (sessionAccount !== account) throw new Error("Sign in with a passkey first.");
  const form = byId("agent-session-review");
  const fields = new FormData(form);
  const agent = fields.get("agent").trim();
  const mode = fields.get("mode");
  const version = homeAccountVersion;
  const found = await authorized("POST", "/v1/passkeys/agent-sessions/projects", {agent, mode}, account, "same-origin");
  if (version !== homeAccountVersion) return;
  agentSessionProjects = {agent, mode, ...found};
  form.elements.project.replaceChildren(...Object.keys(found.projects).map(project => new Option(project, project)));
  message.textContent = Object.keys(found.projects).length
    ? "Choose one project or review all discovered projects."
    : "Enter exact branches for projects outside the deployment list.";
});

form("agent-session-review", async data => {
  await initialSession;
  const account = selectedAccount();
  if (!sessionAccount || sessionAccount !== account) throw new Error("Sign in with a passkey first.");
  const worker = data.get("worker").trim();
  if (!hexKey.test(worker) || worker === account) throw new Error("Enter a distinct worker public key.");
  let projects = Object.create(null);
  const agent = data.get("agent").trim();
  const mode = data.get("mode");
  const selection = data.get("selection");
  if (selection === "custom") {
    for (const line of data.get("projects").trim().split("\n")) {
      const [project, scope, extra] = line.trim().split(/\s+/);
      if (!project || !scope || extra) throw new Error("Enter one project ID and branch per line.");
      (projects[project] ||= []).push(scope);
    }
  } else {
    const found = agentSessionProjects;
    if (!found || found.agent !== agent || found.mode !== mode) throw new Error("Find accessible projects for this agent and mode first.");
    if (selection === "all") {
      if (!found.fits_session) throw new Error("Choose one project or enter a smaller set of exact branches.");
      projects = found.projects;
    } else {
      const project = data.get("project");
      if (!Object.hasOwn(found.projects, project)) throw new Error("Select an accessible project.");
      projects[project] = found.projects[project];
    }
  }
  if (Object.keys(projects).length === 0) throw new Error("Select at least one project.");
  clearAgentReview();
  const version = homeAccountVersion;
  const reviewed = await authorized("POST", "/v1/passkeys/agent-sessions/review", {
    origin: location.origin, human: account, device: account, worker,
    agent, mode, projects,
    nonce: bytesToHex(crypto.getRandomValues(new Uint8Array(16))),
    expires_at: Math.floor(Date.now() / 1000) + 480,
  }, account, "same-origin");
  if (version !== homeAccountVersion) return;
  agentSessionReview = reviewed.review;
  byId("agent-session-manifest").value = reviewed.manifest;
  byId("agent-session-open").hidden = false;
});

form("agent-session-open", async data => {
  if (activeAgentSession) throw new Error("Cancel the active session before opening another.");
  if (!agentSessionReview) throw new Error("Review the session access first.");
  const version = homeAccountVersion;
  const opened = await authorized("POST", "/v1/passkeys/agent-sessions/open", {
    review: agentSessionReview, worker_proof: data.get("proof").trim(),
  }, selectedAccount(), "same-origin");
  if (version !== homeAccountVersion) return;
  clearAgentSession();
  activeAgentSession = opened.session;
  byId("agent-session-id").value = opened.session;
  byId("agent-session-active").hidden = false;
});

button("agent-session-cancel", async () => {
  if (!activeAgentSession) return;
  await authorized("POST", "/v1/passkeys/agent-sessions/cancel", {
    session: activeAgentSession,
  }, selectedAccount(), "same-origin");
  clearAgentSession();
});

function permissions(text) {
  return text.split(",").map(permission => permission.trim()).filter(Boolean);
}

function dateText(seconds) {
  return new Date(seconds * 1000).toISOString().replace("T", " ").replace(".000Z", " UTC");
}

function describe(list, pairs) {
  list.replaceChildren();
  for (const [label, text] of pairs) {
    if (text === null || text === undefined) continue;
    const term = document.createElement("dt");
    term.textContent = label;
    const description = document.createElement("dd");
    description.textContent = text;
    list.append(term, description);
  }
}

function drawQr(modules) {
  const canvas = byId("request-qr");
  canvas.hidden = true;
  if (!Array.isArray(modules) || modules.length < 21 || modules.length > 177
      || !modules.every(row => typeof row === "string" && row.length === modules.length && /^[01]+$/.test(row))) return;
  const scale = 4;
  const border = 4;
  canvas.width = canvas.height = (modules.length + 2 * border) * scale;
  const context = canvas.getContext("2d");
  if (!context) return;
  context.fillStyle = "white";
  context.fillRect(0, 0, canvas.width, canvas.height);
  context.fillStyle = "black";
  modules.forEach((row, y) => Array.from(row).forEach((color, x) => {
    if (color === "1") context.fillRect((x + border) * scale, (y + border) * scale, scale, scale);
  }));
  canvas.hidden = false;
}

function hideHandoff() {
  const anchor = byId("approval-link");
  anchor.removeAttribute("href");
  byId("device-code").textContent = "";
  byId("request-qr").width = 0;
  byId("request-qr").hidden = true;
  byId("handoff").hidden = true;
}

function clearRequest() {
  pendingRequest = undefined;
  requestResult = undefined;
  hideHandoff();
  byId("sent").hidden = true;
}

function showRequest(result, account) {
  requestResult = {id: result.request_id, account};
  byId("sent").hidden = false;
  byId("request-state").textContent = result.state[0].toUpperCase() + result.state.slice(1) +
    " · Request expires " + dateText(result.expires_at);
  hideHandoff();
  if (result.state !== "pending") {
    pendingRequest = undefined;
    return;
  }
  if (!result.handoff) return;
  const link = new URL(result.handoff.link);
  if (link.origin !== location.origin || link.pathname !== pagePath || link.search
      || !tokenPattern.test(link.hash)) throw new Error("The server returned an invalid approval link.");
  byId("approval-link").href = link.href;
  byId("device-code").textContent = result.handoff.code;
  drawQr(result.handoff.qr_modules);
  byId("handoff").hidden = false;
}

form("request-form", async fields => {
  const account = selectedAccount();
  const data = {
    kind: fields.get("kind"), origin: location.origin,
    project: fields.get("project").trim(), principal: account, scope: fields.get("scope").trim(),
    permissions: permissions(fields.get("permissions")), duration_seconds: Number(fields.get("duration")),
    delegable: fields.has("delegable"), reason: fields.get("reason").trim(),
  };
  if (encoder.encode(data.reason).length > 2048) {
    throw new Error("Reason must be at most 2048 UTF-8 bytes.");
  }
  if (fields.get("ticket").trim()) data.ticket = fields.get("ticket").trim();
  if (fields.get("agent").trim()) data.agent_identity = fields.get("agent").trim();
  const draft = JSON.stringify(data);
  if (pendingRequest?.draft !== draft) pendingRequest = {draft, id: crypto.randomUUID()};
  const result = await authorized("POST", requests, {...data, operation_id: pendingRequest.id}, account);
  showRequest(result, account);
});

button("copy-link", async () => {
  const url = byId("approval-link").getAttribute("href");
  if (!url) return;
  await navigator.clipboard.writeText(url);
  message.textContent = "Approval link copied.";
});

button("check-status", async () => {
  if (!requestResult) return;
  const {id, account} = requestResult;
  if (!/^[0-9a-f]{48}$/.test(id)) throw new Error("The request ID is invalid.");
  const result = await authorized("GET", requests + "/" + id, undefined, account);
  if (result.state === "pending") {
    message.textContent = "The request is still pending.";
  } else {
    showRequest(result, account);
  }
});

function resetConfirmation() {
  confirmation = undefined;
  proposalRevision++;
  byId("confirmation").hidden = true;
}

function resetReview() {
  review = undefined;
  reviewProof = undefined;
  decisionAttempt = undefined;
  resetConfirmation();
  byId("review-detail").hidden = true;
  byId("request-info").replaceChildren();
  byId("current-access").replaceChildren();
}

function describeReview(response, fingerprint) {
  const state = response.request;
  const request = state.request;
  describe(byId("request-info"), [
    ["Origin", request.origin], ["Project", request.project], ["Requester public key", response.requester],
    ["Key fingerprint (SHA-256)", fingerprint],
    ["Reported requester type", request.agent_identity ? "Agent (" + request.agent_identity + ")" : "Human"],
    ["Ticket", request.ticket], ["Reason", request.reason], ["Scope", request.scope],
    ["Requested permissions", request.permissions.join(", ")],
    ["Permissions to add", response.requested_delta.permissions.join(", ") || "None at the requested scope and duration"],
    ["Grant duration", request.duration_seconds + " seconds"],
    ["Delegation requested", request.delegable ? "Yes" : "No"], ["Request expires", dateText(state.expires_at)],
  ]);
  const current = byId("current-access");
  current.replaceChildren();
  for (const grant of response.current_access) {
    const row = document.createElement("li");
    const scope = grant.scope ?? "Project-wide scope";
    const rights = grant.permissions?.join(", ") ?? "Full permissions";
    row.textContent = scope + " · " + rights +
      (grant.expires_at ? " · Expires " + dateText(grant.expires_at) : " · No expiration") +
      (grant.delegable ? " · Delegable" : "");
    current.append(row);
  }
  if (!current.children.length) {
    const row = document.createElement("li");
    row.textContent = "No current project access.";
    current.append(row);
  }
  const parents = byId("parent");
  parents.replaceChildren();
  for (const parent of response.eligible_parents) {
    const option = document.createElement("option");
    option.value = parent.id;
    option.textContent = parent.id + " · " + (parent.scope ?? "Project-wide scope") +
      " · " + (parent.permissions?.join(", ") ?? "Full permissions");
    parents.append(option);
  }
  const fields = byId("proposal-form").elements;
  fields.scope.value = request.scope;
  fields.permissions.value = request.permissions.join(", ");
  fields.duration.value = request.duration_seconds;
  fields.duration.max = request.duration_seconds;
  fields.delegable.checked = false;
  fields.delegable.disabled = !request.delegable;
  byId("review-detail").hidden = false;
}

function accessSnapshot(response) {
  return JSON.stringify([response.current_access, response.requested_delta]);
}

form("lookup-form", async () => {
  const account = selectedAccount();
  const code = byId("code").value.trim();
  if (code) {
    if (!/^[0-9a-f]{4}(?:-[0-9a-f]{4}){4}$/i.test(code)) throw new Error("Check the device code and try again.");
    proof = {kind: "code", value: code};
    byId("code").value = "";
    byId("link-ready").hidden = true;
  }
  if (!proof) throw new Error("Enter a device code or reopen the approval link.");
  resetReview();
  const requestedProof = proof;
  const result = await authorized("POST", requests + "/preview", {proof: requestedProof}, account);
  const receivedAt = performance.now();
  if (!Number.isSafeInteger(result.server_time)) throw new Error("The preview did not include a server clock. Load it again.");
  if (result.request.request.origin !== location.origin || result.requester !== result.request.request.principal
      || !hexKey.test(result.requester)) throw new Error("The review identity or deployment origin does not match.");
  const keyBytes = Uint8Array.from(result.requester.match(/../g), byte => parseInt(byte, 16));
  const fingerprint = crypto.subtle
    ? bytesToHex(new Uint8Array(await crypto.subtle.digest("SHA-256", keyBytes))).slice(0, 16)
    : undefined;
  if (proof !== requestedProof || selectedAccount() !== account) throw new Error("The review changed. Load it again.");
  describeReview(result, fingerprint);
  review = {
    account, id: result.request.request_id, serverTime: result.server_time, receivedAt,
    parents: result.eligible_parents, duration: result.request.request.duration_seconds,
    access: accessSnapshot(result),
  };
  capProposalDuration();
  reviewProof = requestedProof;
});

function serverNow() {
  return review.serverTime + Math.floor((performance.now() - review.receivedAt) / 1000);
}

function capProposalDuration(now = serverNow()) {
  const fields = byId("proposal-form").elements;
  const expiry = review.parents.find(parent => parent.id === fields.parent.value)?.expires_at;
  const limit = expiry == null ? review.duration : Math.max(0, Math.min(review.duration, expiry - now));
  byId("parent-expiry").textContent = expiry == null
    ? "Parent grant has no expiry."
    : "Parent grant expires " + dateText(expiry) + ".";
  fields.duration.max = limit;
  if (Number(fields.duration.value) > limit) fields.duration.value = limit;
  return limit;
}

byId("parent").addEventListener("change", () => {
  if (!review) return;
  byId("proposal-form").elements.duration.value = review.duration;
  capProposalDuration();
});

byId("proposal-form").addEventListener("input", resetConfirmation);
form("proposal-form", async fields => {
  if (!review || !reviewProof) throw new Error("Load the request again.");
  resetConfirmation();
  const activeReview = review;
  const revision = proposalRevision;
  const now = serverNow();
  const limit = capProposalDuration(now);
  if (!limit) throw new Error("The parent grant expired. Load the request again.");
  const proposal = {
    parent_id: fields.get("parent"), scope: fields.get("scope").trim(),
    permissions: permissions(fields.get("permissions")),
    expires_at: now + Math.min(limit, Number(fields.get("duration"))),
    delegable: fields.has("delegable"),
  };
  const result = await authorized("POST", requests + "/preview", {proof: reviewProof, proposal}, activeReview.account);
  if (review !== activeReview || proposalRevision !== revision || result.request.request_id !== activeReview.id) {
    throw new Error("The reviewed request changed. Load it again.");
  }
  if (accessSnapshot(result) !== activeReview.access) {
    resetReview();
    throw new Error("Access changed. Load the request again before deciding.");
  }
  const grant = result.proposed_grant;
  describe(byId("proposal-info"), [
    ["Project", grant.project], ["Recipient public key", grant.recipient],
    ["Scope", grant.scope], ["Permissions", grant.permissions.join(", ")],
    ["Expires", dateText(grant.expires_at)], ["Delegable", grant.delegable ? "Yes" : "No"],
  ]);
  confirmation = {digest: result.review_digest, proposal, canDeny: result.can_deny === true};
  byId("deny").disabled = !confirmation.canDeny;
  byId("denial-note").hidden = confirmation.canDeny;
  byId("confirmation").hidden = false;
});

async function decide(decision) {
  if (!confirmation || !review || !reviewProof) throw new Error("Preview the grant before deciding.");
  if (decision === "denied" && !confirmation.canDeny) throw new Error("This grant cannot deny the request.");
  const {digest, proposal} = confirmation;
  const key = digest + "/" + decision;
  if (decisionAttempt?.key !== key) decisionAttempt = {key, id: crypto.randomUUID()};
  const activeReview = review;
  let result;
  try {
    result = await authorized("POST", requests + "/decisions", {
      proof: reviewProof, proposal, review_digest: digest, decision, operation_id: decisionAttempt.id,
    }, activeReview.account);
  } catch (error) {
    if (review !== activeReview) return;
    throw error;
  }
  if (review !== activeReview) return;
  proof = undefined;
  byId("link-ready").hidden = true;
  resetReview();
  message.textContent = result.decision === "approved" ? "Access granted." : "Request denied.";
}

button("approve", () => decide("approved"));
button("deny", () => decide("denied"));
