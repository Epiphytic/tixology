"""Measure dashboard-web WASM bundle sizes and Chrome load/call budgets."""

import argparse
from datetime import datetime, timezone
import gzip
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import platform as py_platform
from queue import Queue
import secrets
import signal
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
import tomllib

ROOT = Path(__file__).resolve().parents[2]
CHROME = Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")

SHELL_FILES = [
    "index.html", "dashboard.css", "dashboard.mjs", "explorer.mjs",
    "platform.mjs", "session.mjs", "selection.mjs",
]
SHIPPED_FILES = [
    *SHELL_FILES, "client-worker.mjs",
    "auth.js", "auth_bg.wasm", "graph.js", "graph_bg.wasm",
    "platform.js", "platform_bg.wasm",
]
SIZE_BUDGETS_BROTLI = {
    "public_shell": 25 * 1024,
    "authorized_startup_js": 75 * 1024,
    "authorized_startup_wasm": 50 * 1024,
    "deferred_platform_js": 10 * 1024,
    "deferred_platform_wasm": 260 * 1024,
}
LATENCY_BUDGETS_MS = {"cold_platform_load_p95": 250.0, "warm_op_p95": 25.0}

BENCH_HTML = b"""<!doctype html>
<meta charset="utf-8"><title>Dashboard WASM benchmark</title>
<script type="module" src="/bench.mjs"></script>
"""

BENCH_JS = r"""
const q = new URLSearchParams(location.search);
const report = payload => fetch("/result/" + q.get("token"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
});
try {
    const f = await (await fetch("/fixtures.json")).json();
    const t0 = performance.now();
    const mod = await import("/platform.js");
    await mod.default();
    const first = JSON.parse(mod.validate_central_config(f.repoToml));
    const coldMs = performance.now() - t0;
    if (!first.ok) throw new Error("validate_central_config failed");
    const payload = { coldMs };
    if (q.get("warm") === "1") {
        const ops = {
            validate_central_config: () => mod.validate_central_config(f.repoToml),
            project_central_config: () => mod.project_central_config(f.repoToml, f.overlayToml, f.overridesJson),
            validate_plugin_manifest_toml: () => mod.validate_plugin_manifest_toml(f.templateToml),
            project_plugin_registry: () => mod.project_plugin_registry(f.registryReq),
            validate_plugin_registry_startup: () => mod.validate_plugin_registry_startup(f.startupReq),
            evaluate_path_policy: () => mod.evaluate_path_policy(f.pathPolicyReq),
            verify_execution_brief: () => mod.verify_execution_brief(f.briefReq),
        };
        payload.warm = {};
        for (const [name, fn] of Object.entries(ops)) {
            for (let i = 0; i < 5; i += 1) fn();
            const samples = [];
            for (let i = 0; i < 30; i += 1) {
                const s = performance.now();
                const out = JSON.parse(fn());
                samples.push(performance.now() - s);
                if (!out.ok) throw new Error(`${name} failed: ${JSON.stringify(out)}`);
            }
            payload.warm[name] = samples;
        }
    }
    await report({ ok: true, ...payload });
} catch (err) {
    await report({ ok: false, error: String(err) });
}
""".encode()

FIXTURE_NODE_JS = r"""
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
const [assetsDir, repoRoot] = process.argv.slice(2);
const mod = await import(pathToFileURL(join(assetsDir, "platform.js")).href);
await mod.default({ module_or_path: readFileSync(join(assetsDir, "platform_bg.wasm")) });
const repoToml = readFileSync(join(repoRoot, ".tixology/config.toml"), "utf8");
const centralConfig = JSON.parse(mod.validate_central_config(repoToml)).data.effective;
const registrations = [];
for (const kind of ["harness", "cloud", "sandbox", "bridge"]) {
    const dir = join(repoRoot, "plugins", kind);
    for (const name of readdirSync(dir).sort()) {
        const parsed = JSON.parse(mod.validate_plugin_manifest_toml(readFileSync(join(dir, name, "plugin.toml"), "utf8")));
        const schema = JSON.parse(readFileSync(join(dir, name, "schema.json"), "utf8"));
        registrations.push({ manifest: parsed.data.manifest, plugin_schema: schema });
    }
}
process.stdout.write(JSON.stringify({
    registryReq: JSON.stringify({ registrations }),
    startupReq: JSON.stringify({
        registrations,
        central_config: centralConfig,
        policy: {
            platform: "macos",
            permission_ceiling: {
                filesystem: "host_scoped", network: "outbound", process_exec: true,
                env_read: { mode: "all" }, secret_scopes: { mode: "all" },
            },
            require_enabled_registered: true,
            available_secrets: null,
        },
    }),
}));
"""


def brotli_size(path: Path) -> int:
    return len(subprocess.check_output(["brotli", "-q", "11", "-c"], input=path.read_bytes()))


def gzip_size(path: Path) -> int:
    return len(gzip.compress(path.read_bytes(), compresslevel=9, mtime=0))


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def build_fixtures(assets: Path) -> bytes:
    repo_toml = (ROOT / ".tixology/config.toml").read_text(encoding="utf-8")
    tomllib.loads(repo_toml)
    template_toml = (ROOT / "plugins/_template/plugin.toml").read_text(encoding="utf-8")
    overlay_toml = '[agents]\ndefault_count = 2\n[listeners.review]\nharness = "codex"\n'
    overrides_json = json.dumps({"default_count": 3, "review_harness": "agy", "placement": "local"})
    with TemporaryDirectory(prefix="tix-bench-node-") as tmp:
        script = Path(tmp) / "gen.mjs"
        script.write_text(FIXTURE_NODE_JS, encoding="utf-8")
        generated = json.loads(subprocess.check_output(["node", str(script), str(assets), str(ROOT)], text=True))

    gen = "c" * 64
    brief_payload = {
        "format": "execution-brief-v1", "project": "p", "generation": gen, "revision": 1,
        "task": {"id": "t", "document": {}}, "progress": {},
        "policy": {"ready": True, "requirements": [], "conflicts": [], "missing_permissions": []},
        "input_revisions": {"pinned": 1}, "rules": [], "references": [], "dependencies": [],
        "pending_changes": [], "workflow": {}, "state": None, "review": "pending",
        "blockers": None, "verification": None,
    }
    canon = json.dumps(brief_payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    brief_req = json.dumps({
        "envelope": {"payload": brief_payload, "sha256": sha256(canon).hexdigest()},
        "project": "p", "ticket": "t", "generation": gen, "revision": 1,
    })
    path_policy_req = json.dumps({
        "ledger": {"session": "s1", "tracked": [], "announced": [], "pending": [], "reset": None},
        "access": {"kind": "edit", "paths": ["src/a.rs"], "unknown": False},
        "policy_response": {
            "format": "path-policy-v1", "project": "p", "ticket": "t", "revision": 1,
            "ready": True, "unresolved_paths": False, "paths": ["src/a.rs"],
            "requirements": [], "rules": [],
        },
        "project": "p", "ticket": "t", "revision": 1, "ack_token": "0123456789abcdef0123456789abcdef",
    })
    return json.dumps({
        "repoToml": repo_toml, "overlayToml": overlay_toml, "overridesJson": overrides_json,
        "templateToml": template_toml, "registryReq": generated["registryReq"],
        "startupReq": generated["startupReq"], "pathPolicyReq": path_policy_req, "briefReq": brief_req,
    }).encode("utf-8")


def stop_browser(process: subprocess.Popen) -> None:
    if process.poll() is not None:
        return
    os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=8)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)


def run_chrome_benchmarks(assets: Path, fixtures_bytes: bytes, runs: int) -> dict:
    if not CHROME.exists():
        raise RuntimeError(f"Google Chrome not found at {CHROME}")
    results: Queue = Queue()
    token = secrets.token_hex(16)
    media = {
        "/platform.js": (assets / "platform.js", "text/javascript"),
        "/platform_bg.wasm": (assets / "platform_bg.wasm", "application/wasm"),
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def respond(self, status: int, body: bytes = b"", content_type: str = "text/plain") -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/":
                return self.respond(200, BENCH_HTML, "text/html; charset=utf-8")
            if path == "/bench.mjs":
                return self.respond(200, BENCH_JS, "text/javascript")
            if path == "/fixtures.json":
                return self.respond(200, fixtures_bytes, "application/json")
            if path in media:
                fp, ctype = media[path]
                return self.respond(200, fp.read_bytes(), ctype)
            return self.respond(404)

        def do_POST(self) -> None:
            if self.path == f"/result/{token}":
                size = int(self.headers.get("Content-Length", "0"))
                results.put(json.loads(self.rfile.read(size)))
                return self.respond(204)
            return self.respond(404)

    cold_samples: list[float] = []
    warm_samples: dict[str, list[float]] = {}
    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        origin = f"http://127.0.0.1:{server.server_port}"
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with TemporaryDirectory(prefix="tix-wasm-bench-chrome-") as tmp:
                for i in range(runs):
                    profile = Path(tmp) / f"profile-{i}"
                    profile.mkdir(mode=0o700)
                    cmd = [
                        str(CHROME), "--headless=new", f"--user-data-dir={profile}",
                        "--use-mock-keychain", "--disable-background-networking",
                        "--disable-component-update", "--no-proxy-server",
                        "--disable-default-apps", "--disable-extensions",
                        "--disable-popup-blocking", "--no-first-run",
                        f"{origin}/?token={token}&warm={'1' if i == 0 else '0'}",
                    ]
                    with subprocess.Popen(
                        cmd, start_new_session=True,
                        env={"PATH": os.environ["PATH"], "HOME": tmp},
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    ) as proc:
                        try:
                            data = results.get(timeout=20)
                        finally:
                            stop_browser(proc)
                    if not data.get("ok"):
                        raise RuntimeError(f"Chrome run {i} failed: {data}")
                    cold_samples.append(round(float(data["coldMs"]), 3))
                    for name, vals in data.get("warm", {}).items():
                        warm_samples[name] = [round(float(v), 3) for v in vals]
        finally:
            server.shutdown()
            thread.join()

    return {
        "runs": runs,
        "harness": "standalone_module_benchmark",
        "lazy_load_verified_by": "qa/dashboard-web/access_hosts.py",
        "cold_platform_load": {
            "p50_ms": percentile(cold_samples, 50),
            "p95_ms": percentile(cold_samples, 95),
            "max_ms": round(max(cold_samples), 3),
            "samples_ms": cold_samples,
        },
        "warm_operations": {
            name: {
                "samples": len(vals),
                "p50_ms": percentile(vals, 50),
                "p95_ms": percentile(vals, 95),
                "max_ms": round(max(vals), 3),
            }
            for name, vals in warm_samples.items()
        },
    }


def render_markdown(report: dict) -> str:
    env = report["environment"]
    lines = [
        "# Dashboard Web WASM Bundle Size and Load-Time Budgets", "",
        f"Commit: `{report['commit']}`  ",
        f"Generated: `{report['generated_at']}`  ",
        f"Host: `{env['os']}` (`{env['arch']}`)  ",
        f"Chrome: `{env['chrome_version']}`  ",
        f"wasm-bindgen: `{env['wasm_bindgen_version']}`  ",
        f"wasm-opt: `{env['wasm_opt_version']}`  ",
        f"Cold deferred runs: `{report['latency']['runs']}`  ", "",
        "## Asset Sizes", "",
        "| Asset | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) | Stage |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for name in SHIPPED_FILES:
        info = report["assets"][name]
        stage = (
            "Public shell" if name in SHELL_FILES
            else "Authorized startup" if name in ("client-worker.mjs", "auth.js", "auth_bg.wasm")
            else "Deferred graph" if name in ("graph.js", "graph_bg.wasm")
            else "Deferred platform"
        )
        lines.append(f"| `{name}` | {info['raw']} | {info['gzip']} | {info['brotli']} | {stage} |")
    lines.extend(["", "## Brotli Bundle Budgets", "", "| Gate | Measured (bytes) | Budget (bytes) | Result |", "| --- | ---: | ---: | --- |"])
    for key, label in [
        ("public_shell", "Public shell"),
        ("authorized_startup_js", "Authorized startup JS (`shell + worker + auth.js`)"),
        ("authorized_startup_wasm", "Authorized startup WASM (`auth_bg.wasm`)"),
        ("deferred_platform_js", "Deferred platform JS (`platform.js`)"),
        ("deferred_platform_wasm", "Deferred platform WASM (`platform_bg.wasm`)"),
    ]:
        g = report["size_gates"][key]
        lines.append(f"| {label} | {g['bytes']} | {g['budget_bytes']} | `{'pass' if g['ok'] else 'fail'}` |")

    cold = report["latency"]["cold_platform_load"]
    cb = report["latency_budgets_ms"]["cold_platform_load_p95"]
    wb = report["latency_budgets_ms"]["warm_op_p95"]
    lines.extend([
        "", "## Headless Chrome Load-Time and Call Latency", "",
        "Lazy-load (0 pre-demand `platform_bg.wasm` fetches across all non-platform dashboard scenarios) is verified by `qa/dashboard-web/access_hosts.py`; this standalone page measures cold module load and warm operation latency directly.", "",
        "| Measurement | p50 (ms) | p95 (ms) | max (ms) | Budget p95 (ms) | Result |",
        "| --- | ---: | ---: | ---: | ---: | --- |",
        f"| Cold deferred `platform_bg.wasm` load + first check | {cold['p50_ms']:.2f} | {cold['p95_ms']:.2f} | {cold['max_ms']:.2f} | {cb:.2f} | `{'pass' if cold['p95_ms'] <= cb else 'fail'}` |",
    ])
    for op, st in report["latency"]["warm_operations"].items():
        lines.append(f"| Warm `{op}` (30 calls) | {st['p50_ms']:.2f} | {st['p95_ms']:.2f} | {st['max_ms']:.2f} | {wb:.2f} | `{'pass' if st['p95_ms'] <= wb else 'fail'}` |")
    lines.extend([
        "", "## Reproduce", "", "```sh",
        "python3 -B qa/dashboard-web/benchmark_platform_wasm.py --update-published",
        "```", "",
        "If `wasm-bindgen` on `PATH` does not match `0.2.130`, set `WASM_BINDGEN` to the `0.2.130` executable.", "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--update-published", action="store_true")
    args = parser.parse_args()

    dirty = bool(subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip())
    if args.update_published and dirty:
        raise SystemExit("Refusing --update-published on a dirty Git tree; commit changes first.")
    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    wb_ver = subprocess.check_output([os.environ.get("WASM_BINDGEN", "wasm-bindgen"), "--version"], text=True).strip()
    wo_ver = subprocess.check_output(["wasm-opt", "--version"], text=True).strip()
    chrome_ver = subprocess.check_output([str(CHROME), "--version"], text=True).strip() if CHROME.exists() else "missing"

    with TemporaryDirectory(prefix="tix-dashboard-bench-") as tmp:
        out = Path(tmp)
        env = dict(os.environ, TIX_DASHBOARD_SYNTHETIC_VECTOR="0")
        subprocess.run(["bash", str(ROOT / "qa/dashboard-web/build.sh"), str(out)], cwd=ROOT, env=env, check=True)
        assets = {
            name: {"raw": (out / name).stat().st_size, "gzip": gzip_size(out / name), "brotli": brotli_size(out / name)}
            for name in SHIPPED_FILES
        }
        shell_br = sum(assets[n]["brotli"] for n in SHELL_FILES)
        measured = {
            "public_shell": shell_br,
            "authorized_startup_js": shell_br + assets["client-worker.mjs"]["brotli"] + assets["auth.js"]["brotli"],
            "authorized_startup_wasm": assets["auth_bg.wasm"]["brotli"],
            "deferred_platform_js": assets["platform.js"]["brotli"],
            "deferred_platform_wasm": assets["platform_bg.wasm"]["brotli"],
        }
        size_gates = {
            k: {"bytes": v, "budget_bytes": SIZE_BUDGETS_BROTLI[k], "ok": v <= SIZE_BUDGETS_BROTLI[k]}
            for k, v in measured.items()
        }
        latency = run_chrome_benchmarks(out, build_fixtures(out), args.runs)

    report = {
        "schema_version": 1, "commit": commit, "dirty": dirty,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": py_platform.platform(), "arch": py_platform.machine(),
            "chrome_version": chrome_ver, "wasm_bindgen_version": wb_ver, "wasm_opt_version": wo_ver,
        },
        "assets": assets, "size_gates": size_gates,
        "latency_budgets_ms": LATENCY_BUDGETS_MS, "latency": latency,
    }
    if args.update_published:
        bench_dir = ROOT / "docs/benchmarks"
        bench_dir.mkdir(parents=True, exist_ok=True)
        (bench_dir / "dashboard-web-wasm.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (bench_dir / "dashboard-web-wasm.md").write_text(render_markdown(report), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    failures = [f"size gate {k}: {g['bytes']} > {g['budget_bytes']}" for k, g in size_gates.items() if not g["ok"]]
    if latency["cold_platform_load"]["p95_ms"] > LATENCY_BUDGETS_MS["cold_platform_load_p95"]:
        failures.append(f"cold load p95: {latency['cold_platform_load']['p95_ms']} > {LATENCY_BUDGETS_MS['cold_platform_load_p95']}")
    for op, st in latency["warm_operations"].items():
        if st["p95_ms"] > LATENCY_BUDGETS_MS["warm_op_p95"]:
            failures.append(f"warm op {op} p95: {st['p95_ms']} > {LATENCY_BUDGETS_MS['warm_op_p95']}")
    if failures:
        raise SystemExit("Budget check failed:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
