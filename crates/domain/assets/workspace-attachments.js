"use strict";

(() => {
  const limit = 16 * 1024 * 1024;
  const captureLimit = 8 * 1024 * 1024;
  const captureDuration = 60_000;
  const captureType = "video/mp4";
  const stopTracks = stream => stream?.getTracks().forEach(track => track.stop());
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
    #catalog;
    #delegation;
    #capture;
    #captureFile;
    #captureUrl;
    #recordingTransfer;
    #navigation = () => {
      this.#recordingTransfer?.abort();
      this.#discardCapture();
    };

    connectedCallback() {
      window.addEventListener("pagehide", this.#navigation);
      if (this.querySelector("section")) return;
      this.innerHTML = `
        <section aria-label="Attachments">
          <h3>Attachments</h3>
          <form>
            <label>Source project<input name="source" required></label>
            <label>Source type<select name="kind"><option value="file">File</option><option value="recording">Record in browser</option><option value="url">HTTPS URL reference</option><option value="archive">Existing archive object</option></select></label>
            <label data-kind="file">File<input name="file" type="file"></label>
            <p data-kind="file">Files up to 16 MiB. Reselect the same file to resume interrupted uploads.</p>
            <fieldset data-kind="recording" hidden>
              <legend>Browser recording</legend>
              <p>Choose a recording type, then grant permission when prompted. Recordings are limited to 60 seconds and 8 MiB.</p>
              <label>Recording type<select name="captureType"><option value="audio">Microphone only</option><option value="video">Camera and microphone</option></select></label>
              <button type="button" data-record>Start recording</button>
              <button type="button" data-stop-record hidden>Stop recording</button>
              <button type="button" data-discard-record hidden>Discard recording</button>
              <p role="status" data-record-status></p>
              <video controls playsinline preload="metadata" aria-label="Recording preview" hidden></video>
              <label><input name="retainLocation" type="checkbox">Keep the original recording and allow only my signing key to view it, including any sensitive metadata such as location.</label>
            </fieldset>
            <label data-kind="url" hidden>HTTPS URL<input name="url" type="url"></label>
            <label data-kind="archive" hidden>Archive object ID<input name="archive"></label>
            <div data-kind="archive" hidden>
              <button type="button" data-browse>Find archive objects</button>
              <button type="button" data-more hidden>More archive objects</button>
              <label>Discovered objects<select name="catalog"><option value="">Choose an object</option></select></label>
            </div>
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
          <ul aria-label="Destination results"></ul>
          <ul aria-label="Attachment previews"></ul>
          <fieldset data-cli-access hidden>
            <legend>CLI attachment access</legend>
            <p>Allow one signing key to attach, list and remove its own attachments in this conversation. To share existing attachments with that key, select them individually above. For a project signer, enter the agent owner’s key or a key with a direct converse grant for this agent. Check the key with the recipient before sharing. Issuing a project grant requires write access to the conversation branch, or append access for a history branch.</p>
            <label>Recipient<select name="recipientType"><option value="self">My account key</option><option value="agent">Project signer</option></select></label>
            <label data-cli-recipient hidden>Signer public key<input name="recipient" autocomplete="off" spellcheck="false"></label>
            <label>Access duration (seconds)<input name="ttl" type="number" min="1" max="300" value="120"></label>
            <button type="button" data-cli-refresh>Refresh conversation attachments</button>
            <button type="button" data-cli-issue>Grant CLI attachment access</button>
            <label>CLI grant ID<input name="delegation" autocomplete="off" spellcheck="false"></label>
            <button type="button" data-cli-revoke>Revoke CLI attachment access</button>
            <p aria-live="polite" data-cli-result></p>
          </fieldset>
        </section>`;
      this.#rows = this.querySelector('[aria-label="Attachment previews"]');
      const form = this.querySelector("form");
      form.addEventListener("change", event => {
        if (event.target === form.elements.kind && event.target.value !== "recording") this.#discardCapture();
        if (event.target === form.elements.catalog && event.target.value) form.elements.archive.value = event.target.value;
        if (event.target === form.elements.source) this.#resetCatalog();
        this.#fields();
      });
      this.querySelector("[data-record]").addEventListener("click", () => this.#startCapture());
      this.querySelector("[data-stop-record]").addEventListener("click", () => this.#stopCapture());
      this.querySelector("[data-discard-record]").addEventListener("click", () => this.#discardCapture("Recording discarded."));
      this.querySelector("[data-browse]").addEventListener("click", () => this.#browse(false));
      this.querySelector("[data-more]").addEventListener("click", () => this.#browse(true));
      form.addEventListener("submit", event => {
        event.preventDefault();
        this.#submit(event.currentTarget);
      });
      this.querySelector("[data-cancel]").addEventListener("click", () => this.#operation?.abort());
      const access = this.querySelector("[data-cli-access]");
      access.querySelector('[name="recipientType"]').addEventListener("change", () => {
        access.querySelector("[data-cli-recipient]").hidden = access.querySelector('[name="recipientType"]').value !== "agent";
        access.querySelector('[name="recipient"]').value = "";
      });
      for (const action of ["issue", "revoke", "refresh"]) {
        access.querySelector("[data-cli-" + action + "]").addEventListener("click", () => this.#changeDelegation(access, action));
      }
      this.#fields();
    }

    async #changeDelegation(access, action) {
      const context = this.#context;
      const result = access.querySelector("[data-cli-result]");
      if (!context?.thread || this.#delegation) return;
      const controller = new AbortController();
      this.#delegation = controller;
      access.disabled = true;
      result.textContent = "";
      const input = name => access.querySelector('[name="' + name + '"]');
      try {
        if (action === "refresh") {
          const thread = await context.thread();
          if (context === this.#context && !controller.signal.aborted) await this.refresh(thread);
          if (context === this.#context && !controller.signal.aborted) result.textContent = "Conversation attachments refreshed.";
          return;
        }
        let grant = input("delegation").value.trim();
        let body = {};
        if (action === "issue") {
          grant = freshId();
          const recipient = input("recipientType").value === "self" ? context.account : input("recipient").value.trim();
          if (!/^[a-f0-9]{64}$/.test(recipient)) throw new Error("Enter a 64-character hexadecimal public key.");
          const ttl = Number(input("ttl").value);
          if (!Number.isInteger(ttl) || ttl < 1 || ttl > 300) throw new Error("Enter an access duration between 1 and 300 seconds.");
          const attachments = Array.from(this.#rows.querySelectorAll("[data-cli-share]:checked"), choice => choice.value);
          body = {id:grant,recipient,ttl_seconds:ttl,attachments};
        } else if (!/^[a-f0-9]{32}$/.test(grant)) {
          throw new Error("Enter the 32-character grant ID.");
        }
        const thread = await context.thread();
        const base = "/v1/passkeys/conversations/" + id(thread,"conversation") + "/attachment-delegations/";
        const url = base + (action === "issue" ? "issue" : grant + "/revoke");
        if (this.#context !== context) return;
        if (action === "issue") input("delegation").value = grant;
        const response = await signedRequest(context.account,"POST",url,body,controller.signal,"same-origin");
        const reply = await response.json();
        if (controller.signal.aborted || this.#context !== context) return;
        result.textContent = action === "issue"
          ? "CLI grant issued for project " + reply.project + ". Expires " + new Date(reply.expires_at * 1000).toLocaleTimeString() + "."
          : "CLI grant revoked.";
      } catch (failure) {
        if (!controller.signal.aborted && this.#context === context) result.textContent = failure.message;
      } finally {
        if (this.#delegation === controller) {
          this.#delegation = undefined;
          access.disabled = false;
        }
      }
    }

    disconnectedCallback() {
      window.removeEventListener("pagehide", this.#navigation);
      this.#navigation();
    }

    closeCapture() {
      if (!this.#recordingTransfer) this.#discardCapture();
    }

    #captureControls(message) {
      const section = this.querySelector('[data-kind="recording"]');
      if (message !== undefined) section.querySelector("[data-record-status]").textContent = message;
      const active = this.#capture;
      const busy = Boolean(this.#operation);
      section.querySelector("[data-record]").disabled = busy || !!active || !!this.#captureFile || section.hidden;
      section.querySelector('[name="captureType"]').disabled = busy || !!active || !!this.#captureFile || section.hidden;
      section.querySelector("[data-stop-record]").hidden = !active?.recorder || active.stopping;
      section.querySelector("[data-discard-record]").hidden = !active && !this.#captureFile;
      section.querySelector("[data-discard-record]").disabled = busy;
      this.querySelector("[type=submit]").disabled = busy || (!section.hidden && !this.#captureFile);
    }

    #discardCapture(message = "") {
      const active = this.#capture;
      this.#capture = undefined;
      if (active) {
        clearTimeout(active.timer);
        if (active.recorder?.state === "recording") active.recorder.stop();
        stopTracks(active.stream);
      }
      this.#captureFile = undefined;
      const preview = this.querySelector("video");
      preview.pause();
      preview.removeAttribute("src");
      preview.load();
      preview.hidden = true;
      if (this.#captureUrl) URL.revokeObjectURL(this.#captureUrl);
      this.#captureUrl = undefined;
      this.querySelector('[name="retainLocation"]').checked = false;
      this.#captureControls(message);
    }

    #stopCapture() {
      const active = this.#capture;
      if (active?.recorder?.state !== "recording" || active.stopping) return;
      active.stopping = true;
      clearTimeout(active.timer);
      active.recorder.stop();
      stopTracks(active.stream);
      this.#captureControls("Preparing recording preview…");
    }

    async #startCapture() {
      if (this.#operation || this.#capture || this.#captureFile) return;
      if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder?.isTypeSupported?.(captureType)) {
        this.#captureControls("This browser cannot record MP4. Choose File to attach an existing recording.");
        return;
      }
      const video = this.querySelector('[name="captureType"]').value === "video";
      const active = {chunks:[], size:0};
      this.#capture = active;
      this.#captureControls("Waiting for browser permission…");
      try {
        const stream = await navigator.mediaDevices.getUserMedia({audio:true,video});
        if (this.#capture !== active) {
          stopTracks(stream);
          return;
        }
        active.stream = stream;
        const tracks = stream.getTracks();
        if (!stream.getAudioTracks().some(track => track.readyState === "live") ||
            (video && !stream.getVideoTracks().some(track => track.readyState === "live"))) {
          throw new Error("The selected recording devices are unavailable.");
        }
        const codec = video ? 'video/mp4;codecs="avc1.42001f,mp4a.40.2"' : 'video/mp4;codecs="mp4a.40.2"';
        const recorder = new MediaRecorder(stream,{
          mimeType:MediaRecorder.isTypeSupported(codec) ? codec : captureType,
          audioBitsPerSecond:96_000, videoBitsPerSecond:800_000,
        });
        active.recorder = recorder;
        for (const track of tracks) track.addEventListener("ended", () => {
          if (this.#capture === active && !active.stopping) this.#discardCapture("Recording discarded because a device became unavailable.");
        }, {once:true});
        recorder.addEventListener("dataavailable", event => {
          if (this.#capture !== active || !event.data.size) return;
          active.size += event.data.size;
          if (active.size > captureLimit) {
            this.#discardCapture("Recording exceeded 8 MiB. Try a shorter recording.");
            return;
          }
          active.chunks.push(event.data);
        });
        recorder.addEventListener("error", () => {
          if (this.#capture === active) this.#discardCapture("Recording failed. Try recording again or choose File.");
        });
        recorder.addEventListener("stop", () => {
          if (this.#capture !== active) return;
          clearTimeout(active.timer);
          stopTracks(stream);
          this.#capture = undefined;
          if (!active.size) {
            this.#captureControls("The recording was empty. Try recording again.");
            return;
          }
          this.#captureFile = new Blob(active.chunks,{type:captureType});
          this.#captureUrl = URL.createObjectURL(this.#captureFile);
          const preview = this.querySelector("video");
          preview.src = this.#captureUrl;
          preview.hidden = false;
          this.#captureControls("Preview ready. Attach or discard this recording.");
        });
        recorder.start(250);
        active.timer = setTimeout(() => this.#stopCapture(), captureDuration);
        this.#captureControls(video ? "Recording camera and microphone." : "Recording microphone.");
      } catch (failure) {
        if (this.#capture === active) this.#discardCapture(failure.name === "NotAllowedError"
          ? "Recording permission was denied. Check browser permissions or choose File."
          : "The recording devices could not start. Try again or choose File.");
      }
    }

    configure(context) {
      this.#context = context;
      this.querySelector("[data-cli-access]").hidden = !context?.thread;
      if (context?.source) this.querySelector('input[name="source"]').value = context.source;
      this.querySelector("[data-conversation]").hidden = !context?.thread;
      this.#fields();
    }

    reset() {
      this.#discardCapture();
      this.#delegation?.abort();
      this.#delegation = undefined;
      const access = this.querySelector("[data-cli-access]");
      access.hidden = true;
      access.disabled = false;
      access.querySelector('[name="recipientType"]').value = "self";
      access.querySelector("[data-cli-recipient]").hidden = true;
      access.querySelector('[name="recipient"]').value = "";
      access.querySelector('[name="ttl"]').value = "120";
      access.querySelector('[name="delegation"]').value = "";
      access.querySelector("[data-cli-result]").textContent = "";
      this.#operation?.abort();
      this.#operation = undefined;
      this.#recordingTransfer = undefined;
      this.#selected.clear();
      this.#rows.replaceChildren();
      this.querySelector('[aria-label="Destination results"]').replaceChildren();
      this.querySelector("form").reset();
      this.#resetCatalog();
      this.querySelector("[data-progress]").textContent = "";
      this.querySelector("[data-error]").textContent = "";
      this.#context = undefined;
      this.#busy(false);
      this.#fields();
    }

    #fields() {
      const form = this.querySelector("form");
      for (const field of this.querySelectorAll("[data-kind]")) {
        field.hidden = field.dataset.kind !== form.elements.kind.value;
        for (const control of field.querySelectorAll("input, select, button")) control.disabled = field.hidden;
      }
      const readonly = this.#context?.projectWrites === false;
      for (const name of ["ticket", "ontology"]) {
        form.elements[name].disabled = readonly;
        if (readonly) form.elements[name].checked = false;
        const fields = this.querySelector('[data-target="' + name + '"]');
        fields.hidden = !form.elements[name].checked;
        for (const control of fields.querySelectorAll("input")) control.disabled = fields.hidden;
      }
      this.#captureControls();
    }

    #resetCatalog() {
      this.#catalog = undefined;
      const option = document.createElement("option");
      option.value = "";
      option.textContent = "Choose an object";
      this.querySelector('select[name="catalog"]').replaceChildren(option);
      this.querySelector("[data-more]").hidden = true;
    }

    async #browse(next) {
      if (this.#operation) return;
      const ctl = new AbortController();
      this.#operation = ctl;
      this.#busy(true);
      const form = this.querySelector("form");
      const error = this.querySelector("[data-error]");
      error.textContent = "";
      try {
        if (!next) this.#resetCatalog();
        const account = this.#context?.account || await window.nostr?.getPublicKey?.();
        const source = form.elements.source.value.trim();
        const suffix = next && this.#catalog?.source === source && this.#catalog.after
          ? "?after=" + encodeURIComponent(this.#catalog.after) : "";
        const response = await signedRequest(account,"GET",projectPath(source) + "/artifacts" + suffix,undefined,ctl.signal);
        const page = await response.json();
        if (ctl.signal.aborted || form.elements.source.value.trim() !== source) return;
        for (const item of page.artifacts || []) {
          const option = document.createElement("option");
          option.value = item.id;
          option.textContent = [item.id, item.media_type, Number.isFinite(item.size) ? item.size + " bytes" : item.url].filter(Boolean).join(" · ");
          form.elements.catalog.append(option);
        }
        this.#catalog = {source,after:page.after};
        this.querySelector("[data-more]").hidden = !page.after;
        this.querySelector("[data-progress]").textContent = page.artifacts?.length
          ? "Choose an authorized archive object." : "No archive objects on this page.";
      } catch (failure) {
        if (!ctl.signal.aborted) error.textContent = failure.message;
      } finally {
        if (this.#operation === ctl) {
          this.#operation = undefined;
          this.#busy(false);
        }
      }
    }

    #busy(active) {
      this.querySelector('[name="kind"]').disabled = active;
      this.querySelector("[data-cancel]").hidden = !active;
      this.querySelector("progress").hidden = !active;
      this.#captureControls();
    }

    async #submit(form) {
      if (this.#operation) return;
      const ctl = new AbortController();
      const context = this.#context;
      const capture = this.#captureFile;
      const fields = new FormData(form);
      const kind = fields.get("kind");
      if (kind === "recording") this.#recordingTransfer = ctl;
      this.#operation = ctl;
      this.#busy(true);
      const error = this.querySelector("[data-error]");
      const status = this.querySelector("[data-progress]");
      error.textContent = "";
      status.textContent = "";
      this.querySelector("progress").value = 0;
      let reservation;
      let finalized = false;
      let account;
      let key;
      const send = async (method, route, data, credentials) => {
        const response = await signedRequest(account,method,route,data,ctl.signal,credentials);
        const result = response.headers.get("content-type")?.includes("application/json") ? await response.json() : {};
        ctl.signal.throwIfAborted();
        return result;
      };
      try {
        account = context?.account || await window.nostr?.getPublicKey?.();
        const source = id(fields.get("source")?.trim(), "source project");
        if (!["conversation","ticket","ontology"].some(name => fields.has(name))) throw new Error("Choose at least one destination.");
        if (context?.projectWrites === false && (fields.has("ticket") || fields.has("ontology"))) {
          throw new Error("A read-only session cannot attach to tickets or ontology records.");
        }
        let artifact;
        let metadata;
        if (context?.projectWrites === false && kind !== "archive"
          && (!context.personal || source !== context.source || !/^home-[0-9a-f]{32}$/.test(source))) {
          throw new Error("A read-only session can attach existing archive objects or upload to its own private home.");
        }
        let bytes;
        let mediaType;
        let url;
        let hash;
        let mediaOptions;
        if (kind === "recording") {
          if (!fields.has("retainLocation")) throw new Error("Consent to retain and view the original recording before attaching it.");
          mediaOptions = {retain_location:true,display_location:true};
          if (!(capture?.size > 0 && capture.size <= captureLimit)) throw new Error("Finish a recording before attaching it.");
          mediaType = capture.type;
          bytes = await capture.arrayBuffer();
          hash = await digest(bytes);
        } else if (kind === "file") {
          const file = fields.get("file");
          if (!(file?.size > 0 && file.size <= limit)) throw new Error("Choose a file from 1 byte to 16 MiB.");
          mediaType = file.type || "application/octet-stream";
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
          key = JSON.stringify(["artifact-transfer", account, source, kind, hash, mediaType, ...(mediaOptions ? [mediaOptions] : [])]);
          artifact = sessionStorage.getItem(key) || freshId();
          sessionStorage.setItem(key, artifact);
        }
        const root = projectPath(source);
        let record = root + "/artifacts/" + artifact;
        if (kind === "archive") {
          metadata = await send("GET", record);
        } else if (kind === "url") {
          metadata = await send("GET", record).catch(failure => {
            if (failure.status !== 404) throw failure;
            return send("PUT", record, {url,provenance:"workspace attachment"});
          });
        } else {
          reservation = root + "/artifact-uploads/" + artifact;
          const absent = failure => {
            if (failure.status !== 404) throw failure;
          };
          metadata = await send("GET", record).catch(absent);
          if (!metadata) {
            let snapshot = await send("GET", reservation).catch(absent);
            if (snapshot?.state === "retired" || (snapshot?.expires_at && snapshot.expires_at * 1000 <= Date.now())) {
              artifact = freshId();
              sessionStorage.setItem(key, artifact);
              reservation = root + "/artifact-uploads/" + artifact;
              record = root + "/artifacts/" + artifact;
              snapshot = undefined;
            }
            if (!snapshot) snapshot = await send("POST", reservation, {
              size:bytes.byteLength,sha256:hash,media_type:mediaType,
              provenance:"workspace attachment",retention_policy:"workspace",media_options:mediaOptions,
            });
            for (let position = snapshot.next_position ?? 0;
                 position * chunk < bytes.byteLength; position += 1) {
              await send("PUT", reservation + "/chunks/" + position, bytes.slice(position * chunk,(position + 1) * chunk));
              this.querySelector("progress").value = Math.min(bytes.byteLength,(position+1)*chunk) / bytes.byteLength;
              status.textContent = "Uploaded " + Math.min(bytes.byteLength,(position+1)*chunk) + " of " + bytes.byteLength + " bytes.";
            }
            metadata = await send("POST", reservation + "/finalize", mediaOptions ? {media_options:mediaOptions} : {});
          }
          if (metadata.sha256 !== hash) throw new Error("The archived object does not match the selected file.");
        }
        finalized = true;
        const reference = {source_project:source,artifact,relation:"references"};
        const results = this.querySelector('[aria-label="Destination results"]');
        results.replaceChildren();
        let incomplete = false;
        const destination = async (label, action) => {
          ctl.signal.throwIfAborted();
          const row = document.createElement("li");
          try {
            const outcome = await action();
            ctl.signal.throwIfAborted();
            row.textContent = label + " · " + outcome;
          } catch (failure) {
            ctl.signal.throwIfAborted();
            incomplete = true;
            row.textContent = label + " · " + failure.message;
          }
          ctl.signal.throwIfAborted();
          results.append(row);
        };
        if (fields.has("conversation")) await destination("Conversation", async () => {
          if (!context?.thread) throw new Error("Open the conversation before attaching.");
          const thread = await context.thread();
          ctl.signal.throwIfAborted();
          const base = "/v1/passkeys/conversations/" + id(thread,"conversation") + "/attachments";
          const key = this.#linkKey(account, reference, base);
          let attachment = sessionStorage.getItem(key) || freshId();
          sessionStorage.setItem(key, attachment);
          const input = {source_project:source, artifact};
          try {
            await send("POST", base + "/attach", {...input,id:attachment}, "same-origin");
          } catch (failure) {
            if (failure.status && failure.status < 500 && failure.status !== 409) throw failure;
            let settlement;
            try { settlement = await send("POST", base + "/" + attachment + "/reconcile", input, "same-origin"); }
            catch { throw failure; }
            if (settlement.detached === 1) {
              attachment = freshId();
              sessionStorage.setItem(key, attachment);
              await send("POST", base + "/attach", {...input,id:attachment}, "same-origin");
            } else if (settlement.detached !== 0) {
              throw failure;
            }
          }
          await this.refresh(thread, context, ctl.signal);
          return attachment;
        });
        if (fields.has("ticket")) await destination("Ticket", async () => {
          const route = projectPath(fields.get("ticketProject")) + "/nodes/" + id(fields.get("ticketId"),"ticket") + "/artifact-links";
          const revision = fields.get("revision");
          const lease = fields.get("lease");
          const claimed = revision || lease;
          if (claimed && (!revision || !lease)) throw new Error("Enter the current ticket revision and claim lease together.");
          return this.#link(send, account, reference, route, {...reference,...(claimed ? {revision:Number(revision),lease_token:lease} : {})});
        });
        if (fields.has("ontology")) await destination("Ontology", async () => {
          const route = projectPath(fields.get("graphProject")) + "/ontology-artifact-links";
          const graph = {destination:fields.get("graphBranch"),graph_source:fields.get("graphSource"),
            graph_version:Number(fields.get("graphVersion"))};
          return this.#link(send, account, reference, route, {artifact_link:reference,graph}, graph);
        });
        if (!context) this.#render([{...metadata,source_project:source,artifact}]);
        status.textContent = (incomplete ? "Archived object " : "Attached archive object ") + artifact
          + (incomplete ? ". Retry unfinished destinations." : ".");
        form.elements.lease.value = "";
        if (kind === "recording" && !incomplete && this.#captureFile === capture) this.#discardCapture("Recording attached.");
      } catch (failure) {
        if (ctl.signal.aborted) {
          if (reservation && !finalized && this.#operation === ctl) {
            try {
              await signedRequest(account,"DELETE",reservation);
              if (key) sessionStorage.removeItem(key);
            } catch {
              if (this.#operation === ctl) {
                error.textContent = "The upload could not be cancelled on the server. Retry the same file to resume it.";
              }
            }
          }
          if (this.#operation === ctl) status.textContent = "Transfer stopped. Finalized objects remain in the archive.";
        } else {
          error.textContent = failure.message + " Retry with the same source and destinations to reuse the object.";
        }
      } finally {
        if (this.#operation === ctl) {
          this.#operation = undefined;
          this.#recordingTransfer = undefined;
          this.#busy(false);
        }
      }
    }

    #linkKey(account, reference, route, coordinates) {
    return JSON.stringify(["attachment-destination",account,reference.source_project,reference.artifact,route,coordinates]);
  }

  async #link(send, account, reference, route, body, coordinates) {
    const key = this.#linkKey(account, reference, route, coordinates);
    let link = sessionStorage.getItem(key) || freshId();
    sessionStorage.setItem(key, link);
    try { await send("PUT", route + "/" + link, body); }
    catch (failure) {
      if (failure.status && failure.status < 500 && failure.status !== 409) throw failure;
      let settlement;
      try { settlement = await send("POST", route + "/" + link + "/reconcile", body); }
      catch { throw failure; }
      if (settlement.state === "released") {
        link = freshId();
        sessionStorage.setItem(key, link);
        await send("PUT", route + "/" + link, body);
      } else if (settlement.state !== "confirmed") {
        throw failure;
      }
    }
    return link;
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
      items = items.map(item => ({...item.metadata, ...item}));
      const context = this.#context;
      const last = this.#selected;
      this.#selected = new Map();
      this.#rows.replaceChildren(...items.map(item => {
        const row = document.createElement("li");
        const text = document.createElement("span");
        const url = item.url ? " · " + item.url : "";
        text.textContent = [item.artifact, item.source_project, item.media_type, Number.isFinite(item.size) ? item.size + " bytes" : ""].filter(Boolean).join(" · ") + url;
        row.append(text);
        const shareable = item.kind === "external_url" || (item.kind === "archive_upload" && item.media?.sensitive === false
          && ["image/png", "image/jpeg", "audio/wav", "video/mp4"].includes(item.media.format));
        if (thread && item.id && item.source_project === context?.source && shareable && /^[a-f0-9]{64}$/.test(item.sha256)) {
          const share = document.createElement("label");
          share.className = "check";
          const choice = document.createElement("input");
          choice.type = "checkbox";
          choice.value = item.id;
          choice.dataset.cliShare = "";
          share.append(choice, "Share this attachment with the CLI recipient");
          row.append(share);
        }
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
        if (thread && !item.message && context?.source === item.source_project && item.media_type === "text/plain"
          && item.kind === "archive_upload" && item.media?.sensitive !== true && item.size > 0 && item.size <= 4096 && /^[a-f0-9]{64}$/.test(item.sha256)) {
          const label = document.createElement("label");
          label.className = "check";
          const choice = document.createElement("input");
          choice.type = "checkbox";
          choice.dataset.modelShare = "";
          choice.checked = last.has(item.id);
          const selected = {source_project:item.source_project,artifact:item.artifact,digest:item.sha256};
          if (choice.checked) this.#selected.set(item.id, selected);
          choice.addEventListener("change", () => {
            if (choice.checked && this.#selected.size >= 4) {
              choice.checked = false;
              this.querySelector("[data-error]").textContent = "Select at most four attachments for one message.";
              return;
            }
            if (choice.checked) this.#selected.set(item.id, selected);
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
              sessionStorage.removeItem(this.#linkKey(context.account, item,
                "/v1/passkeys/conversations/" + thread + "/attachments"));
              if (context === this.#context) await this.refresh(thread);
            } catch (failure) {
              if (context === this.#context) this.querySelector("[data-error]").textContent = failure.message;
            }
          });
          row.append(remove);
        }
        return row;
      }));
    }

    modelSelection() { return [...this.#selected]; }
    clearModelSelection() {
      this.#selected.clear();
      for (const checkbox of this.#rows.querySelectorAll("[data-model-share]")) checkbox.checked = false;
    }
  }
  window.addEventListener("tix-chat-reset", () => {
    for (const key of Object.keys(sessionStorage)) {
      if (key.startsWith('["artifact-transfer",') || key.startsWith('["attachment-destination",')) {
        sessionStorage.removeItem(key);
      }
    }
  });
  customElements.define("workspace-attachments", WorkspaceAttachments);
})();
