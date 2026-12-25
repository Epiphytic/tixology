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
    "index.html",
    "dashboard.css",
    "dashboard.mjs",
    "explorer.mjs",
    "platform.mjs",
    "session.mjs",
    "selection.mjs",
]
SHIPPED_FILES = [
    *SHELL_FILES,
    "client-worker.mjs",
    "auth.js",
    "auth_bg.wasm",
    "graph.js",
    "graph_bg.wasm",
    "platform.js",
    "platform_bg.wasm",
]

SIZE_BUDGETS_BROTLI = {
    "public_shell": 25 * 1024,
    "authorized_startup_js": 75 * 1024,
    "authorized_startup_wasm": 50 * 1024,
    "deferred_platform_js": 10 * 1024,
    "deferred_platform_wasm": 260 * 1024,
}
LATENCY_BUDGETS_MS = {
    "cold_platform_load_p95": 250.0,
    "warm_op_p95": 25.0,
}

BENCH_HTML = b"""<!doctype html>
<meta charset="utf-8">
<title>Dashboard WASM benchmark</title>
<script type="module" src="/bench.mjs"></script>
"""

BENCH_JS = r"""
const query = new URLSearchParams(location.search);
const token = query.get("token");
const isWarm = query.get("warm") === "1";

async function report(payload) {
    await fetch("/result/" + token, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
    });
}

try {
    const loadedBefore = performance.getEntriesByType("resource")
        .some(entry => entry.name.endsWith("/platform_bg.wasm"));
    if (loadedBefore) throw new Error("platform_bg.wasm loaded before demand");

    const fixtures = await (await fetch("/fixtures.json")).json();

    const loadStart = performance.now();
    const mod = await import("/platform.js");
    await mod.default();
    const firstOut = JSON.parse(mod.validate_central_config(fixtures.repoToml));
    const coldMs = performance.now() - loadStart;
    if (!firstOut.ok) throw new Error("validate_central_config failed");

    const payload = { loadedBefore, coldMs };
    if (isWarm) {
        const ops = {
            validate_central_config: () => mod.validate_central_config(fixtures.repoToml),
            project_central_config: () => mod.project_central_config(fixtures.repoToml, fixtures.overlayToml, fixtures.overridesJson),
            validate_plugin_manifest_toml: () => mod.validate_plugin_manifest_toml(fixtures.templateToml),
            project_plugin_registry: () => mod.project_plugin_registry(fixtures.registryReq),
            validate_plugin_registry_startup: () => mod.validate_plugin_registry_startup(fixtures.startupReq),
            evaluate_path_policy: () => mod.evaluate_path_policy(fixtures.pathPolicyReq),
            verify_execution_brief: () => mod.verify_execution_brief(fixtures.briefReq),
        };
        const warm = {};
        for (const [name, fn] of Object.entries(ops)) {
            for (let i = 0; i < 5; i += 1) fn();
            const samples = [];
            for (let i = 0; i < 30; i += 1) {
                const t0 = performance.now();
                const out = JSON.parse(fn());
                samples.push(performance.now() - t0);
                if (!out.ok) throw new Error(`warm op ${name} failed: ${JSON.stringify(out)}`);
            }
            warm[name] = samples;
        }
        payload.warm = warm;
    }
    await report({ ok: true, ...payload });
} catch (error) {
    await report({ ok: false, error: String(error) });
}
""".encode()


def brotli_size(path: Path) -> int:
    raw = path.read_bytes()
    out = subprocess.check_output(["brotli", "-q", "11", "-c"], input=raw)
    return len(out)


def gzip_size(path: Path) -> int:
    return len(gzip.compress(path.read_bytes(), compresslevel=9, mtime=0))


def percentile(values: list[float], pct: float) -> float:
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 3)


def canonical_json_bytes(value) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_fixtures(assets: Path) -> bytes:
    repo_toml = (ROOT / ".tixology/config.toml").read_text(encoding="utf-8")
    template_toml = (ROOT / "plugins/_template/plugin.toml").read_text(encoding="utf-8")
    overlay_toml = '[agents]\ndefault_count = 2\n[listeners.review]\nharness = "codex"\n'
    overrides_json = json.dumps({"default_count": 3, "review_harness": "agy", "placement": "local"})

    # Convert plugin manifests via platform_bg.wasm in Node so fixture shapes match Rust exactly.
    node_script = r"""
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
                filesystem: "host_scoped",
                network: "outbound",
                process_exec: true,
                env_read: { mode: "all" },
                secret_scopes: { mode: "all" },
            },
            require_enabled_registered: true,
            available_secrets: null,
        },
    }),
}));
"""
    with TemporaryDirectory(prefix="tix-bench-node-") as tmp:
        script_path = Path(tmp) / "gen.mjs"
        script_path.write_text(node_script, encoding="utf-8")
        generated = json.loads(subprocess.check_output(["node", str(script_path), str(assets), str(ROOT)], text=True))

    generation = "c" * 64
    brief_payload = {
        "format": "execution-brief-v1",
        "project": "p",
        "generation": generation,
        "revision": 1,
        "task": {"id": "t", "document": {}},
        "progress": {},
        "policy": {"ready": True, "requirements": [], "conflicts": [], "missing_permissions": []},
        "input_revisions": {"pinned": 1},
        "rules": [],
        "references": [],
        "dependencies": [],
        "pending_changes": [],
        "workflow": {},
        "state": None,
        "review": "pending",
        "blockers": None,
        "verification": None,
    }
    brief_sha = sha256(canonical_json_bytes(brief_payload)).hexdigest()
    path_policy_req = json.dumps({
        "ledger": {"session": "s1", "tracked": [], "announced": [], "pending": [], "reset": None},
        "access": {"kind": "edit", "paths": ["src/a.rs"], "unknown": False},
        "policy_response": {
            "format": "path-policy-v1",
            "project": "p",
            "ticket": "t",
            "revision": 1,
            "ready": True,
            "unresolved_paths": False,
            "paths": ["src/a.rs"],
            "requirements": [],
            "rules": [],
        },
        "project": "p",
        "ticket": "t",
        "revision": 1,
        "ack_token": "0123456789abcdef0123456789abcdef",
    })
    brief_req = json.dumps({
        "envelope": {"payload": brief_payload, "sha256": brief_sha},
        "project": "p",
        "ticket": "t",
        "generation": generation,
        "revision": 1,
    })

    # Sanity-check TOML parses cleanly.
    tomllib.loads(repo_toml)
    return json.dumps({
        "repoToml": repo_toml,
        "overlayToml": overlay_toml,
        "overridesJson": overrides_json,
        "templateToml": template_toml,
        "registryReq": generated["registryReq"],
        "startupReq": generated["startupReq"],
        "pathPolicyReq": path_policy_req,
        "briefReq": brief_req,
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
                file_path, ctype = media[path]
                return self.respond(200, file_path.read_bytes(), ctype)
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
                    warm_flag = "1" if i == 0 else "0"
                    url = f"{origin}/?token={token}&warm={warm_flag}"
                    cmd = [
                        str(CHROME),
                        "--headless=new",
                        f"--user-data-dir={profile}",
                        "--use-mock-keychain",
                        "--disable-background-networking",
                        "--disable-component-update",
                        "--no-proxy-server",
                        "--disable-default-apps",
                        "--disable-extensions",
                        "--disable-popup-blocking",
                        "--no-first-run",
                        url,
                    ]
                    with subprocess.Popen(
                        cmd,
                        start_new_session=True,
                        env={"PATH": os.environ["PATH"], "HOME": tmp},
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL,
                    ) as proc:
                        try:
                            data = results.get(timeout=20)
                        finally:
                            stop_browser(proc)
                    if not data.get("ok"):
                        raise RuntimeError(f"Chrome run {i} failed: {data}")
                    if data.get("loadedBefore"):
                        raise RuntimeError(f"Chrome run {i} loaded platform_bg.wasm before demand")
                    cold_samples.append(round(float(data["coldMs"]), 3))
                    if "warm" in data:
                        for name, vals in data["warm"].items():
                            warm_samples[name] = [round(float(v), 3) for v in vals]
        finally:
            server.shutdown()
            thread.join()

    warm_summary = {
        name: {
            "samples": len(vals),
            "p50_ms": percentile(vals, 50),
            "p95_ms": percentile(vals, 95),
            "max_ms": round(max(vals), 3),
        }
        for name, vals in warm_samples.items()
    }
    return {
        "runs": runs,
        "loaded_before_demand": False,
        "cold_platform_load": {
            "p50_ms": percentile(cold_samples, 50),
            "p95_ms": percentile(cold_samples, 95),
            "max_ms": round(max(cold_samples), 3),
            "samples_ms": cold_samples,
        },
        "warm_operations": warm_summary,
    }


def render_markdown(report: dict) -> str:
    lines = [
        "# Dashboard Web WASM Bundle Size and Load-Time Budgets",
        "",
        f"Commit: `{report['commit']}`  ",
        f"Generated: `{report['generated_at']}`  ",
        f"Host: `{report['environment']['os']}` (`{report['environment']['arch']}`)  ",
        f"Chrome: `{report['environment']['chrome_version']}`  ",
        f"wasm-bindgen: `{report['environment']['wasm_bindgen_version']}`  ",
        f"wasm-opt: `{report['environment']['wasm_opt_version']}`  ",
        f"Cold deferred runs: `{report['latency']['runs']}`  ",
        "",
        "## Asset Sizes",
        "",
        "| Asset | Raw (bytes) | Gzip -9 (bytes) | Brotli -q 11 (bytes) | Stage |",
        "| --- | ---: | ---: | ---: | --- |",
    ]
    for name in SHIPPED_FILES:
        info = report["assets"][name]
        if name in SHELL_FILES:
            stage = "Public shell"
        elif name in ("client-worker.mjs", "auth.js", "auth_bg.wasm"):
            stage = "Authorized startup"
        elif name in ("graph.js", "graph_bg.wasm"):
            stage = "Deferred graph"
        else:
            stage = "Deferred platform"
        lines.append(f"| `{name}` | {info['raw']} | {info['gzip']} | {info['brotli']} | {stage} |")

    lines.extend([
        "",
        "## Brotli Bundle Budgets",
        "",
        "| Gate | Measured (bytes) | Budget (bytes) | Result |",
        "| --- | ---: | ---: | --- |",
    ])
    for key, label in [
        ("public_shell", "Public shell"),
        ("authorized_startup_js", "Authorized startup JS (`shell + worker + auth.js`)"),
        ("authorized_startup_wasm", "Authorized startup WASM (`auth_bg.wasm`)"),
        ("deferred_platform_js", "Deferred platform JS (`platform.js`)"),
        ("deferred_platform_wasm", "Deferred platform WASM (`platform_bg.wasm`)"),
    ]:
        gate = report["size_gates"][key]
        status = "pass" if gate["ok"] else "fail"
        lines.append(f"| {label} | {gate['bytes']} | {gate['budget_bytes']} | `{status}` |")

    cold = report["latency"]["cold_platform_load"]
    cold_budget = report["latency_budgets_ms"]["cold_platform_load_p95"]
    lines.extend([
        "",
        "## Headless Chrome Load-Time and Call Latency",
        "",
        f"Pre-demand `platform_bg.wasm` fetch: `0` (verified across `{report['latency']['runs']}` cold profiles).",
        "",
        "| Measurement | p50 (ms) | p95 (ms) | max (ms) | Budget p95 (ms) | Result |",
        "| --- | ---: | ---: | ---: | ---: | --- |",
        f"| Cold deferred `platform_bg.wasm` load + first check | {cold['p50_ms']:.2f} | {cold['p95_ms']:.2f} | {cold['max_ms']:.2f} | {cold_budget:.2f} | `{'pass' if cold['p95_ms'] <= cold_budget else 'fail'}` |",
    ])
    warm_budget = report["latency_budgets_ms"]["warm_op_p95"]
    for op, stats in report["latency"]["warm_operations"].items():
        status = "pass" if stats["p95_ms"] <= warm_budget else "fail"
        lines.append(f"| Warm `{op}` (30 calls) | {stats['p50_ms']:.2f} | {stats['p95_ms']:.2f} | {stats['max_ms']:.2f} | {warm_budget:.2f} | `{status}` |")

    lines.extend([
        "",
        "## Reproduce",
        "",
        "```sh",
        "python3 -B qa/dashboard-web/benchmark_platform_wasm.py --update-published",
        "```",
        "",
        "If `wasm-bindgen` on `PATH` does not match `0.2.130`, set `WASM_BINDGEN` to the `0.2.130` executable.",
        "",
    ])
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=20)
    parser.add_argument("--update-published", action="store_true")
    args = parser.parse_args()

    commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    wasm_bindgen = os.environ.get("WASM_BINDGEN", "wasm-bindgen")
    wb_ver = subprocess.check_output([wasm_bindgen, "--version"], text=True).strip()
    wo_ver = subprocess.check_output(["wasm-opt", "--version"], text=True).strip()
    chrome_ver = subprocess.check_output([str(CHROME), "--version"], text=True).strip() if CHROME.exists() else "missing"

    with TemporaryDirectory(prefix="tix-dashboard-bench-") as tmp:
        out = Path(tmp)
        env = dict(os.environ)
        env["TIX_DASHBOARD_SYNTHETIC_VECTOR"] = "0"
        subprocess.run(["bash", str(ROOT / "qa/dashboard-web/build.sh"), str(out)], cwd=ROOT, env=env, check=True)

        assets = {}
        for name in SHIPPED_FILES:
            path = out / name
            assets[name] = {
                "raw": path.stat().st_size,
                "gzip": gzip_size(path),
                "brotli": brotli_size(path),
            }

        shell_br = sum(assets[name]["brotli"] for name in SHELL_FILES)
        startup_js_br = shell_br + assets["client-worker.mjs"]["brotli"] + assets["auth.js"]["brotli"]
        measured = {
            "public_shell": shell_br,
            "authorized_startup_js": startup_js_br,
            "authorized_startup_wasm": assets["auth_bg.wasm"]["brotli"],
            "deferred_platform_js": assets["platform.js"]["brotli"],
            "deferred_platform_wasm": assets["platform_bg.wasm"]["brotli"],
        }
        size_gates = {
            key: {
                "bytes": value,
                "budget_bytes": SIZE_BUDGETS_BROTLI[key],
                "ok": value <= SIZE_BUDGETS_BROTLI[key],
            }
            for key, value in measured.items()
        }

        fixtures = build_fixtures(out)
        latency = run_chrome_benchmarks(out, fixtures, args.runs)

    report = {
        "schema_version": 1,
        "commit": commit,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "environment": {
            "os": py_platform.platform(),
            "arch": py_platform.machine(),
            "chrome_version": chrome_ver,
            "wasm_bindgen_version": wb_ver,
            "wasm_opt_version": wo_ver,
        },
        "assets": assets,
        "size_gates": size_gates,
        "latency_budgets_ms": LATENCY_BUDGETS_MS,
        "latency": latency,
    }

    if args.update_published:
        bench_dir = ROOT / "docs/benchmarks"
        bench_dir.mkdir(parents=True, exist_ok=True)
        (bench_dir / "dashboard-web-wasm.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        (bench_dir / "dashboard-web-wasm.md").write_text(render_markdown(report), encoding="utf-8")
    else:
        print(json.dumps(report, indent=2))

    failures = []
    for key, gate in size_gates.items():
        if not gate["ok"]:
            failures.append(f"size gate {key}: {gate['bytes']} > {gate['budget_bytes']}")
    if latency["cold_platform_load"]["p95_ms"] > LATENCY_BUDGETS_MS["cold_platform_load_p95"]:
        failures.append(
            f"cold load p95: {latency['cold_platform_load']['p95_ms']} > {LATENCY_BUDGETS_MS['cold_platform_load_p95']}"
        )
    for op, stats in latency["warm_operations"].items():
        if stats["p95_ms"] > LATENCY_BUDGETS_MS["warm_op_p95"]:
            failures.append(f"warm op {op} p95: {stats['p95_ms']} > {LATENCY_BUDGETS_MS['warm_op_p95']}")
    if failures:
        raise SystemExit("Budget check failed:\n" + "\n".join(failures))


if __name__ == "__main__":
    main()
