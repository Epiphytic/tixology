# Personal planner browser client

Use `await web(controller)` from `clients/human/web.mjs` with a trusted HID.
Open the returned loopback origin and privately supply `service.pair()` to
the person pairing that browser. Call `service.close()` to stop it. Pairing
codes expire in two minutes and work once. A session lasts 30 minutes or
until sign-out. Reloading discards its in-memory token. No page code holds
project credentials or signing keys.

Supply a separate controller per profile. Implement `authorized()` using
current verified scope and `call(frame)` with a closed list of supported
browser actions. Recheck permissions and versions for every effect. The
browser cannot authorize actions beyond the current session. Project
text is rendered as text. The server requires matching Host and Origin,
JSON POSTs, private pairing and a fresh scope check. Serve on a trusted
machine only. Other programs running as the same OS user are trusted.

The static files provide navigation and rendering. A browser alone cannot
sign, run background sync, read a private calendar or submit mutations
without a paired controller. No model service is required.

## Browser checks

With Chrome installed, install the test dependencies in the build tree.

```sh
npm install --prefix qa/target/webtests --ignore-scripts --no-fund --no-audit playwright-core@1.66.1 @axe-core/playwright@4.14.1
node qa/human_browser.mjs
```

The test checks keyboard focus, accessible names and automated WCAG A and AA
rules in desktop and mobile viewports, safe text, stale state, disconnection,
sign-out, revocation and origin isolation. Manual screen reader testing is
still useful for spoken feedback and reading order.

## Disposable H1–H7 qualification

From the checkout run `node clients/human/demo.mjs` and open the loopback
address it prints. Paste the one-time pairing code in the browser. For
another browser, send SIGUSR1 to that demo process for a new code. Use
Control-C to shut down. Restart to reset all sample data and credentials.

The two origin labels and project records are simulated. The browser
and conversational adapter use different disposable local keys and a
real authenticated daemon socket. Capture retries preserve the original
operation and destination while the page stays open. Reloading discards
an unsent draft. Use Refresh to see a second device's changes. The fixture
maps local state transitions to signed operations using an independent
in-memory command table. Only the human at the demo controls those commands.
It has no production transport and never authorizes a live agent,
external calendar edit, payment or communication.

Run the browser checks above, then the following commands.

```sh
node --test clients/human/*.test.mjs
node qa/human_views.mjs
python3 qa/human_work.py
cargo test --locked --manifest-path qa/Cargo.toml --test human_mixed -- --ignored --nocapture
```

The second browser test covers the interactive views at 375 and 1200 pixels,
with automated accessibility checks, offline capture retry, approval,
scheduling, completion and revocation. In one local run, 20 signed MCP
fixture reads took 0.40 ms median and 1.01 ms maximum. This excludes model
and remote service time. The last two commands independently verify shared
contracts using disposable SQLite and workerd. The staged approval test
requires its qualified workflow fixture. Those commands require the H1
and H2 changes in the same checkout. The stacked web branch initially
includes only the H3 through H7 client work.

Roll back by stopping the optional browser process and discarding its
temporary profile. No project schema migration or server scheduling rule
is needed for the client. Keep shared planning validation enabled on all
writers if project data uses explicit maturity.
