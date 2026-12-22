import { createRequire } from "node:module";
import { readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import assert from "node:assert/strict";

const [miniflare, bundle] = process.argv.slice(2);
const { Miniflare } = createRequire(import.meta.url)(resolve(miniflare));
const modules = {
  "entry.mjs": {
    type: "esm",
    contents: `
      import { initSync, fetch } from "./archive.js";
      import wasm from "./archive_bg.wasm";
      initSync({ module: wasm });
      export default { fetch };
    `,
  },
};

function include(directory) {
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    const path = join(directory, entry.name);
    if (entry.isDirectory()) include(path);
    else if (entry.name.endsWith(".js") || entry.name.endsWith(".wasm")) {
      const wasm = entry.name.endsWith(".wasm");
      modules[relative(bundle, path)] = {
        type: wasm ? "wasm" : "esm",
        contents: wasm ? readFileSync(path) : readFileSync(path, "utf8"),
      };
    }
  }
}
include(bundle);
const fixture = new Miniflare({
  host: "127.0.0.1",
  port: 0,
  cf: false,
  enableDevRegistry: false,
  telemetry: { enabled: false },
  workers: [{
    config: {
      name: "ticket-archive-adapter",
      compatibilityDate: "2025-04-01",
      env: { ARCHIVE: { type: "r2", name: "ticket-archive-adapter", dev: { remote: false } } },
      manifest: { mainModule: "entry.mjs", modules },
    },
  }],
});
try {
  const response = await fixture.dispatchFetch("http://localhost/");
  assert.equal(response.status, 200, await response.clone().text());
  assert.equal(await response.text(), "verified");
  console.log("Rust archive adapter and offline decoder verified with local workerd R2");
} finally {
  await fixture.dispose();
}
