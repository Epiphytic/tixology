"use strict";

const directory = document.querySelector("#directory");
const status = document.querySelector("#status");
const result = document.querySelector("#result");
const route = "/v1/deployment/agents";
const encoder = new TextEncoder();

function segment(input) {
  const id = input.trim();
  if (!/^[A-Za-z0-9_-]+$/.test(id)) throw new Error("Enter a valid ID.");
  return id;
}

function contextPath() {
  const project = directory.elements.context.value.trim();
  return project ? "/projects/" + segment(project) : "";
}

function hex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function request(path, data) {
  if (!window.nostr?.getPublicKey || !window.nostr?.signEvent) {
    throw new Error("Connect a Nostr browser extension to sign directory requests.");
  }
  const method = data === undefined ? "GET" : "POST";
  const url = location.origin + path;
  const body = data === undefined ? undefined : JSON.stringify(data);
  const tags = [
    ["u", url], ["method", method],
    ["nonce", hex(crypto.getRandomValues(new Uint8Array(16)))],
  ];
  if (body !== undefined) {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(body));
    tags.push(["payload", hex(new Uint8Array(digest))]);
  }
  const signer = await window.nostr.getPublicKey();
  const event = await window.nostr.signEvent({
    kind: 27235, content: "", tags, created_at: Math.floor(Date.now() / 1000),
  });
  if (signer !== event?.pubkey) throw new Error("The signing account changed.");
  const response = await fetch(path, {
    method, body, cache: "no-store", redirect: "error",
    headers: {
      Authorization: "Nostr " + btoa(String.fromCharCode(...encoder.encode(JSON.stringify(event)))),
      ...(body === undefined ? {} : {"Content-Type": "application/json"}),
    },
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
  return payload;
}

function connect(form, action) {
  form.addEventListener("submit", async event => {
    event.preventDefault();
    const fields = new FormData(form);
    const buttons = form.querySelectorAll("button");
    buttons.forEach(button => { button.disabled = true; });
    status.textContent = "Waiting for signature and response.";
    result.textContent = "";
    try {
      const payload = await action(fields, event.submitter?.value);
      result.textContent = JSON.stringify(payload, null, 2);
      status.textContent = "Request completed.";
    } catch (error) {
      status.textContent = error.message;
    } finally {
      buttons.forEach(button => { button.disabled = false; });
    }
  });
}

connect(directory, () => {
  const context = contextPath();
  return request(context ? route + context + "/directory" : route);
});
connect(document.querySelector("#agent"), (fields, action) => {
  const id = segment(fields.get("agent"));
  const target = route + "/" + id;
  const name = fields.get("name").trim();
  switch (action) {
    case "register": return request(route, {id, name});
    case "configure": return request(target + contextPath() + "/configure", {name});
    case "grants": return request(target + contextPath() + "/grants");
    default: return request(target + contextPath());
  }
});
connect(document.querySelector("#grant"), (fields, action) => {
  const target = route + "/" + segment(fields.get("agent")) + "/grants";
  const id = segment(fields.get("id"));
  if (action === "revoke") return request(route + "/" + segment(fields.get("agent")) + contextPath() + "/grants/" + id + "/revoke", {});
  const principal = fields.get("principal").trim();
  const project = fields.get("project").trim();
  const minimum_role = fields.get("minimum_role");
  const actions = fields.getAll("actions");
  const expiry = fields.get("expiry");
  const expires_at = expiry ? Math.floor(Date.parse(expiry) / 1000) : undefined;
  return request(target, {
    id, actions, expires_at,
    principal: principal || undefined,
    project: project ? segment(project) : undefined,
    minimum_role: minimum_role || undefined,
  });
});
