"use strict";

const form = document.querySelector("#artifacts");
const status = document.querySelector("#status");
const result = document.querySelector("#result");
const encoder = new TextEncoder();
const cursors = new Map();
const nextRoutes = {
  "list-next": "list",
  "reverse-next": "reverse",
};

function hex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("");
}

async function send(method, route, data) {
  if (!window.nostr?.getPublicKey || !window.nostr?.signEvent) {
    throw new Error("Connect a Nostr browser extension to sign artifact requests.");
  }
  const body = data === undefined ? undefined : JSON.stringify(data);
  const tags = [
    ["u", location.origin + route], ["method", method],
    ["nonce", hex(crypto.getRandomValues(new Uint8Array(16)))],
  ];
  if (body !== undefined) {
    const digest = await crypto.subtle.digest("SHA-256", encoder.encode(body));
    tags.push(["payload", hex(new Uint8Array(digest))]);
  }
  const account = await window.nostr.getPublicKey();
  const event = await window.nostr.signEvent({
    kind: 27235, tags, content: "", created_at: Math.floor(Date.now() / 1000),
  });
  if (event?.pubkey !== account) throw new Error("The signing account changed.");
  const response = await fetch(route, {
    method, body, redirect: "error", cache: "no-store",
    headers: {
      Authorization: "Nostr " + btoa(String.fromCharCode(...encoder.encode(JSON.stringify(event)))),
      ...(body === undefined ? {} : {"Content-Type": "application/json"}),
    },
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || `Request failed (${response.status}).`);
  return payload;
}

function command(fields, action) {
  const id = name => {
    const value = fields.get(name).trim();
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(value)) throw new Error(`Enter a valid ${name} ID.`);
    return value;
  };
  const artifact = () => `/projects/${id("source")}/artifacts/${id("artifact")}`;
  const graphTarget = fields.get("target") === "graph";
  const link = () => {
    const dest = `/projects/${id("destination")}`;
    return graphTarget
      ? dest + `/ontology-artifact-links/${id("link")}`
      : dest + `/nodes/${id("node")}/artifact-links/${id("link")}`;
  };
  const claim = () => {
    const revision = fields.get("revision").trim();
    const lease_token = fields.get("lease_token");
    if (!revision && !lease_token) return undefined;
    if (!revision || !lease_token) throw new Error("Enter the current revision and lease token together.");
    return {revision: Number(revision), lease_token};
  };
  switch (action) {
    case "list":
    case "list-next":
      return pageRequest("list", `/projects/${id("source")}/artifacts`, action === "list-next");
    case "create": return send("PUT", artifact(), {
      url: fields.get("url"), provenance: fields.get("provenance"),
    });
    case "inspect": return send("GET", artifact());
    case "reverse":
    case "reverse-next":
      return pageRequest("reverse", artifact() + "/reverse-links/" + id("destination"), action === "reverse-next");
    case "attach": {
      const artifact_link = {
        source_project: id("source"), artifact: id("artifact"), relation: fields.get("relation"),
      };
      if (!graphTarget) return send("PUT", link(), {...artifact_link, ...claim()});
      const graph = {
        destination: fields.get("graph_destination").trim(),
        graph_source: fields.get("graph_source").trim(),
        graph_version: Number(fields.get("graph_version")),
      };
      return send("PUT", link(), {artifact_link, graph});
    }
    case "detach": return send("DELETE", link(), graphTarget ? undefined : claim());
    case "resolve": return send("GET", link());
    default: throw new Error("Select an artifact operation.");
  }
}

async function pageRequest(action, route, next) {
  const saved = cursors.get(action);
  if (next && (saved?.route !== route || !saved.after)) {
    throw new Error("Start a new search for the selected project or artifact.");
  }
  const response = await send("GET", next ? route + "?after=" + encodeURIComponent(saved.after) : route);
  cursors.set(action, {route, after: response.after});
  return response;
}

form.addEventListener("submit", async event => {
  event.preventDefault();
  const buttons = form.querySelectorAll("button");
  const fields = new FormData(form);
  form.elements.lease_token.value = "";
  buttons.forEach(button => { button.disabled = true; });
  result.textContent = "";
  status.textContent = "Waiting for signature and response.";
  try {
    result.textContent = JSON.stringify(await command(fields, event.submitter?.value), null, 2);
    status.textContent = "Request completed.";
  } catch (error) {
    status.textContent = error.message;
  } finally {
    buttons.forEach(button => {
      const list = nextRoutes[button.value];
      button.disabled = list ? !cursors.get(list)?.after : false;
    });
  }
});
