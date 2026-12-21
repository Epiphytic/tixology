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
