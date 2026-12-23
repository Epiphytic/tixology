"use strict";

(() => {
  const limit = 16 * 1024 * 1024;
  const chunk = 1024 * 1024;
  const encoder = new TextEncoder();
  const hex = bytes => Array.from(new Uint8Array(bytes), byte => byte.toString(16).padStart(2, "0")).join("");
  const digest = async bytes => hex(await crypto.subtle.digest("SHA-256", bytes));
  const freshId = () => hex(crypto.getRandomValues(new Uint8Array(16)));
  const id = (value, label) => {
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(value || "")) throw new Error("Enter a valid " + label + ".");
    return value;
  };
  const projectPath = project => "/projects/" + id(project, "project");

  async function signedRequest(account, method, path, value, signal, credentials = "omit") {
    const check = () => signal?.throwIfAborted();
    check();
    if (!account || await window.nostr?.getPublicKey?.() !== account) {
      throw new Error("Connect the original browser signer to continue.");
    }
    const raw = value instanceof ArrayBuffer;
    const body = value === undefined || raw ? value : JSON.stringify(value);
    const tags = [["u", location.origin + path], ["method", method], ["nonce", freshId()]];
    if (body !== undefined) tags.push(["payload", await digest(raw ? body : encoder.encode(body))]);
    check();
    const event = await window.nostr.signEvent({kind:27235,tags,content:"",created_at:Math.floor(Date.now()/1000)});
    check();
    if (event?.pubkey !== account) throw new Error("The signing account changed.");
    const response = await fetch(path, {method,body,signal,credentials,redirect:"error",cache:"no-store",
      headers: {Authorization:"Nostr " + btoa(String.fromCharCode(...encoder.encode(JSON.stringify(event)))),
        ...(body === undefined ? {} : {"Content-Type": raw ? "application/octet-stream" : "application/json"})}});
    if (!response.ok) {
      const payload = await response.json().catch(() => ({}));
      throw Object.assign(new Error(payload.error || "Attachment request failed (" + response.status + ")."), {status:response.status});
    }
    return response;
  }

  class WorkspaceAttachments extends HTMLElement {
    #context;
    #operation;
    #rows;
    #selected = new Map();

    connectedCallback() {
      if (this.querySelector("section")) return;
      this.innerHTML = `
        <section aria-label="Attachments">
          <h3>Attachments</h3>
          <form>
            <label>Source project<input name="source" required></label>
            <label>Source type<select name="kind"><option value="file">File</option><option value="url">HTTPS URL reference</option><option value="archive">Existing archive object</option></select></label>
            <label data-kind="file">File<input name="file" type="file"></label>
            <p data-kind="file">Files up to 16 MiB. Reselect the same file to resume interrupted uploads.</p>
            <label data-kind="url" hidden>HTTPS URL<input name="url" type="url"></label>
            <label data-kind="archive" hidden>Archive object ID<input name="archive"></label>
            <fieldset><legend>Destinations</legend>
              <label class="check" data-conversation hidden><input name="conversation" type="checkbox">Conversation</label>
              <label class="check"><input name="ticket" type="checkbox">Ticket</label>
              <div data-target="ticket" hidden>
                <label>Ticket project<input name="ticketProject"></label>
                <label>Ticket ID<input name="ticketId"></label>
                <label>Claimed ticket revision<input name="revision" type="number" min="1"></label>
                <label>Claim lease token<input name="lease" type="password" autocomplete="off"></label>
              </div>
              <label class="check"><input name="ontology" type="checkbox">Ontology graph revision</label>
              <div data-target="ontology" hidden>
                <label>Ontology project<input name="graphProject"></label>
                <label>Graph branch<input name="graphBranch"></label>
                <label>Graph source<input name="graphSource"></label>
                <label>Graph version<input name="graphVersion" type="number" min="1"></label>
              </div>
            </fieldset>
            <button type="submit">Attach object</button>
            <button data-cancel type="button" hidden>Cancel transfer</button>
          </form>
          <progress max="1" value="0" aria-label="Attachment transfer progress" hidden></progress>
          <p role="status" data-progress></p>
          <p role="alert" data-error></p>
          <ul aria-label="Attachment previews"></ul>
        </section>`;
      this.#rows = this.querySelector("ul");
      const form = this.querySelector("form");
      form.addEventListener("change", () => this.#fields());
      form.addEventListener("submit", event => {
        event.preventDefault();
        this.#submit(event.currentTarget);
      });
      this.querySelector("[data-cancel]").addEventListener("click", () => this.#operation?.abort());
      this.#fields();
    }

    configure(context) {
      this.#context = context;
      if (context?.source) this.querySelector('input[name="source"]').value = context.source;
      this.querySelector("[data-conversation]").hidden = !context?.thread;
      this.#fields();
    }

    reset() {
      this.#operation?.abort();
      this.#operation = undefined;
      this.#selected.clear();
      this.#rows.replaceChildren();
      this.querySelector("form").reset();
      this.querySelector("[data-progress]").textContent = "";
      this.querySelector("[data-error]").textContent = "";
      this.#context = undefined;
      this.#busy(false);
      this.#fields();
    }

    #fields() {
      const form = this.querySelector("form");
      for (const field of this.querySelectorAll("[data-kind]")) field.hidden = field.dataset.kind !== form.elements.kind.value;
      const readonly = this.#context?.projectWrites === false;
      for (const name of ["ticket", "ontology"]) {
        form.elements[name].disabled = readonly;
        if (readonly) form.elements[name].checked = false;
        this.querySelector('[data-target="' + name + '"]').hidden = !form.elements[name].checked;
      }
    }

    #busy(active) {
      this.querySelector("[type=submit]").disabled = active;
      this.querySelector("[data-cancel]").hidden = !active;
      this.querySelector("progress").hidden = !active;
    }

    async #submit(form) {
      if (this.#operation) return;
      const ctl = new AbortController();
      const context = this.#context;
      this.#operation = ctl;
      this.#busy(true);
      const error = this.querySelector("[data-error]");
      const status = this.querySelector("[data-progress]");
      error.textContent = "";
      this.querySelector("progress").value = 0;
      let reservation;
      let finalized = false;
      let account;
      let key;
      const send = async (method, route, data, credentials) =>
        (await signedRequest(account,method,route,data,ctl.signal,credentials)).json();
      try {
        account = context?.account || await window.nostr?.getPublicKey?.();
        const fields = new FormData(form);
        const source = id(fields.get("source")?.trim(), "source project");
        if (!["conversation","ticket","ontology"].some(name => fields.has(name))) throw new Error("Choose at least one destination.");
        if (context?.projectWrites === false && (fields.has("ticket") || fields.has("ontology"))) {
          throw new Error("A read-only session cannot attach to tickets or ontology records.");
        }
        let artifact;
        let metadata;
        const kind = fields.get("kind");
        if (context?.projectWrites === false && !context.personal && kind !== "archive") {
          throw new Error("A read-only project session can attach existing archive objects.");
        }
        let bytes;
        let url;
        let hash;
        if (kind === "file") {
          const file = fields.get("file");
          if (!(file?.size > 0 && file.size <= limit)) throw new Error("Choose a file from 1 byte to 16 MiB.");
          bytes = await file.arrayBuffer();
          hash = await digest(bytes);
        } else if (kind === "url") {
          const parsed = new URL(fields.get("url"));
          if (parsed.protocol !== "https:" || parsed.username || parsed.password) throw new Error("Use an HTTPS URL without credentials.");
          url = parsed.href;
          hash = await digest(encoder.encode(url));
        }
        ctl.signal.throwIfAborted();
        if (kind === "archive") {
          artifact = id(fields.get("archive"), "archive object ID");
        } else {
          key = JSON.stringify(["artifact-transfer", account, source, kind, hash]);
          artifact = sessionStorage.getItem(key) || freshId();
          sessionStorage.setItem(key, artifact);
        }
        const root = projectPath(source);
        const record = root + "/artifacts/" + artifact;
        if (kind === "archive") {
          metadata = await send("GET", record);
        } else if (kind === "url") {
          metadata = await send("GET", record).catch(failure => {
            if (failure.status !== 404) throw failure;
            return send("PUT", record, {url,provenance:"workspace attachment"});
          });
        } else {
          reservation = root + "/artifact-uploads/" + artifact;
          const file = fields.get("file");
          metadata = await send("GET", record).catch(failure => {
            if (failure.status !== 404) throw failure;
          });
          if (!metadata) {
            const created = await send("POST", reservation, {
              size:bytes.byteLength,sha256:hash,media_type:file.type || "application/octet-stream",
              provenance:"workspace attachment",retention_policy:"workspace",
            });
            const snapshot = await send("GET", reservation);
            for (let position = snapshot.next_position ?? created.next_position ?? 0;
                 position * chunk < bytes.byteLength; position += 1) {
              await send("PUT", reservation + "/chunks/" + position, bytes.slice(position * chunk,(position + 1) * chunk));
              this.querySelector("progress").value = Math.min(bytes.byteLength,(position+1)*chunk) / bytes.byteLength;
              status.textContent = "Uploaded " + Math.min(bytes.byteLength,(position+1)*chunk) + " of " + bytes.byteLength + " bytes.";
            }
            metadata = await send("POST", reservation + "/finalize", {});
          }
          if (metadata.sha256 !== hash) throw new Error("The archived object does not match the selected file.");
        }
        finalized = true;
        const reference = {source_project:source,artifact,relation:"references"};
        if (fields.has("conversation")) {
          if (!context?.thread) throw new Error("Open the conversation before attaching.");
          const thread = await context.thread();
          ctl.signal.throwIfAborted();
          const base = "/v1/passkeys/conversations/" + id(thread,"conversation") + "/attachments";
          await send("POST", base + "/attach", {id:artifact,source_project:source,artifact}, "same-origin");
          await this.refresh(thread);
        }
        if (fields.has("ticket")) {
          const route = projectPath(fields.get("ticketProject")) + "/nodes/" + id(fields.get("ticketId"),"ticket") + "/artifact-links/" + artifact;
          const revision = fields.get("revision");
          const lease = fields.get("lease");
          const claimed = revision || lease;
          if (claimed && (!revision || !lease)) throw new Error("Enter the current ticket revision and claim lease together.");
          await this.#link(send, route, {...reference,...(claimed ? {revision:Number(revision),lease_token:lease} : {})});
        }
        if (fields.has("ontology")) {
          const route = projectPath(fields.get("graphProject")) + "/ontology-artifact-links/" + artifact;
          await this.#link(send, route, {artifact_link:reference,graph:{
            destination:fields.get("graphBranch"),graph_source:fields.get("graphSource"),
            graph_version:Number(fields.get("graphVersion")),
          }});
        }
        if (!fields.has("conversation")) this.#render([{...metadata,source_project:source,artifact}]);
        status.textContent = "Attached archive object " + artifact + ".";
        form.elements.lease.value = "";
      } catch (failure) {
        if (ctl.signal.aborted) {
          if (reservation && !finalized && this.#operation === ctl) {
            try {
              await signedRequest(account,"DELETE",reservation);
              if (key) sessionStorage.removeItem(key);
            } catch {
              error.textContent = "The upload could not be cancelled on the server. Retry the same file to resume it.";
            }
          }
          if (this.#operation === ctl) status.textContent = "Transfer stopped. Finalized objects remain in the archive.";
        } else {
          error.textContent = failure.message + " Retry with the same source and destinations to reuse the object.";
        }
      } finally {
        if (this.#operation === ctl) {
          this.#operation = undefined;
          this.#busy(false);
        }
      }
    }

    async #link(send, route, body) {
      try { await send("PUT", route, body); }
      catch (failure) {
        try { await send("POST", route + "/reconcile", body); }
        catch { throw failure; }
      }
    }

    async refresh(thread) {
      const context = this.#context;
      if (!context || !thread) return;
      const response = await signedRequest(context.account,"POST",
        "/v1/passkeys/conversations/" + id(thread,"conversation") + "/attachments/list",{},undefined,"same-origin");
      const payload = await response.json();
      if (context === this.#context) this.#render(payload.attachments || [], thread);
    }

    #render(items, thread) {
      const context = this.#context;
      const last = this.#selected;
      this.#selected = new Map();
      this.#rows.replaceChildren(...items.map(item => {
        const row = document.createElement("li");
        const text = document.createElement("span");
        const url = item.url ? " · " + item.url : "";
        text.textContent = [item.artifact, item.source_project, item.media_type, Number.isFinite(item.size) ? item.size + " bytes" : ""].filter(Boolean).join(" · ") + url;
        row.append(text);
        if (item.media_type === "text/plain" && item.size <= 4096) {
          const preview = document.createElement("button");
          const content = document.createElement("pre");
          preview.type = "button";
          preview.textContent = "Preview text";
          content.hidden = true;
          preview.addEventListener("click", async () => {
            try {
              const account = context?.account || await window.nostr?.getPublicKey?.();
              const path = projectPath(item.source_project) + "/artifacts/" + id(item.artifact,"archive object") + "/chunks/0";
              const response = await signedRequest(account,"GET",path);
              const bytes = await response.arrayBuffer();
              if (bytes.byteLength > 4096) throw new Error("This text is too large to preview.");
              if (row.isConnected) {
                content.textContent = new TextDecoder("utf-8",{fatal:true}).decode(bytes);
                content.hidden = false;
              }
            } catch (failure) {
              if (row.isConnected) this.querySelector("[data-error]").textContent = failure.message;
            }
          });
          row.append(preview,content);
        }
        if (thread && item.media_type === "text/plain" && item.size <= 4096 && /^[a-f0-9]{64}$/.test(item.sha256)) {
          const label = document.createElement("label");
          label.className = "check";
          const choice = document.createElement("input");
          choice.type = "checkbox";
          choice.checked = last.has(item.id);
          if (choice.checked) this.#selected.set(item.id, item.sha256);
          choice.addEventListener("change", () => {
            if (choice.checked) this.#selected.set(item.id, item.sha256);
            else this.#selected.delete(item.id);
          });
          label.append(choice, "Share with the model on my next message");
          row.append(label);
        }
        if (thread) {
          const remove = document.createElement("button");
          remove.type = "button";
          remove.textContent = "Remove attachment";
          remove.addEventListener("click", async () => {
            try {
              await signedRequest(context.account,"POST","/v1/passkeys/conversations/" + thread +
                "/attachments/" + id(item.id,"attachment") + "/detach",{},undefined,"same-origin");
              if (context === this.#context) await this.refresh(thread);
            } catch (failure) { this.querySelector("[data-error]").textContent = failure.message; }
          });
          row.append(remove);
        }
        return row;
      }));
    }

    modelSelection() { return [...this.#selected]; }
    clearModelSelection() {
      this.#selected.clear();
      for (const checkbox of this.#rows.querySelectorAll('input[type="checkbox"]')) checkbox.checked = false;
    }
  }
  customElements.define("workspace-attachments", WorkspaceAttachments);
})();
