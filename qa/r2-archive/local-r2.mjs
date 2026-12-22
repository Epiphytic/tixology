import { createRequire } from "node:module";
import readline from "node:readline";

const [modulePath, directory] = process.argv.slice(2);
const { Miniflare } = createRequire(import.meta.url)(modulePath);
const mf = new Miniflare({
  host: "127.0.0.1",
  port: 0,
  cf: false,
  resourcePersistencePath: directory,
  enableDevRegistry: false,
  telemetry: { enabled: false },
  workers: [{
    config: {
      name: "archive-qualification",
      compatibilityDate: "2025-04-01",
      env: {
        ARCHIVE: { type: "r2", name: "archive-qualification", dev: { remote: false } },
      },
      manifest: {
        mainModule: "worker.mjs",
        modules: {
          "worker.mjs": {
            type: "esm",
            contents: "export default { fetch() { return new Response(null, {status: 404}); } };",
          },
        },
      },
    },
  }],
});

const deadline = setTimeout(() => process.exit(1), 30_000).unref();
try {
  const bucket = await mf.getR2Bucket("ARCHIVE");
  const requests = readline.createInterface({ input: process.stdin });
  for await (const line of requests) {
    try {
      const { op, key, envelope } = JSON.parse(line);
      let result = null;
      switch (op) {
        case "ready":
          break;
        case "put":
          await bucket.put(key, Uint8Array.from(envelope), {
            onlyIf: { etagDoesNotMatch: "*" },
          });
          break;
        case "get": {
          const object = await bucket.get(key);
          if (!object || object.size > 1024 * 1024 + 29) throw new Error("missing or oversized object");
          result = Array.from(new Uint8Array(await object.arrayBuffer()));
          break;
        }
        default:
          throw new Error("unknown local R2 operation");
      }
      process.stdout.write(JSON.stringify({ ok: result }) + "\n");
    } catch (error) {
      process.stderr.write(String(error) + "\n");
      process.stdout.write("{}\n");
    }
  }
} finally {
  await mf.dispose();
  clearTimeout(deadline);
}
