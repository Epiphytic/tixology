#!/usr/bin/env python3
"""Verify local code index reproducibility in two disposable checkouts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

if __package__:
    from . import disposable_checkout
else:
    import disposable_checkout


OUTPUT = Path("docs/ontology/code")
CODE = "https://tixology.dev/ontology/code"
ROOT = "manifest/root.json"
DIGEST = re.compile(r"[0-9a-f]{64}")
ANALYZER = "rust-analyzer 1.96.1 (31fca3ad 2026-06-26)"
SETTINGS = {
    "generator": "tix-code-index-v1",
    "extractors": [
        "pulldown-cmark=0.13.6",
        "tree-sitter=0.25.10",
        "tree-sitter-python=0.25.0",
        "scip-decoder-v1",
        "tix-symbol-v1",
    ],
    "analyzer": ANALYZER,
}

# Pinned disposable coverage from #301, with CLI counts refreshed by #303 (4cbd90e1).
PINNED_PROFILES = (
    ('Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 72),
    ('Cargo.toml {"features":["rdf"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 449),
    ('crates/cli/Cargo.toml {"features":[],"noDefault":false,"target":"aarch64-apple-darwin"}', 25137),
    ('crates/cli/Cargo.toml {"features":[],"noDefault":false,"target":"aarch64-unknown-linux-gnu"}', 25484),
    ('crates/cli/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-apple-darwin"}', 25137),
    ('crates/cli/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 25484),
    ('crates/cli/Cargo.toml {"features":["workflow-role-preview"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 28874),
    ('crates/domain/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 28445),
    ('crates/domain/Cargo.toml {"features":["mirror-fixture"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 28452),
    ('crates/domain/Cargo.toml {"features":["workflow-role-preview"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 44272),
    ('crates/identity/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 1772),
    ('crates/native/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 2965),
    ('crates/native/Cargo.toml {"features":["mirror-fixture"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 2978),
    ('crates/native/Cargo.toml {"features":["workflow-role-preview"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 3100),
    ('crates/ontology/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 360),
    ('crates/worker/Cargo.toml {"features":[],"noDefault":false,"target":"wasm32-unknown-unknown"}', 1572),
    ('crates/worker/Cargo.toml {"features":["mirror-fixture"],"noDefault":false,"target":"wasm32-unknown-unknown"}', 1579),
    ('crates/worker/Cargo.toml {"features":["mirror-fixture","storage-probe","workflow-role-preview"],"noDefault":false,"target":"wasm32-unknown-unknown"}', 1674),
    ('crates/worker/Cargo.toml {"features":["storage-probe"],"noDefault":false,"target":"wasm32-unknown-unknown"}', 1623),
    ('crates/worker/Cargo.toml {"features":["workflow-role-preview"],"noDefault":false,"target":"wasm32-unknown-unknown"}', 1616),
    ('crates/workflow-lean/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 825),
    ('crates/workflow/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 1089),
    ('crates/workflow/Cargo.toml {"features":["lean-model","workflow-role-preview"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 2552),
    ('crates/workflow/Cargo.toml {"features":["workflow-role-preview"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 2506),
    ('qa/Cargo.toml {"features":[],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 9637),
    ('qa/Cargo.toml {"features":["workflow-role-preview"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 10439),
    ('qa/Cargo.toml {"features":["workflow-transition-inventory"],"noDefault":false,"target":"x86_64-unknown-linux-gnu"}', 9637),
)

PROFILE_ROW = re.compile(
    rf'<{re.escape(CODE)}/rust/([0-9a-f]{{64}})> code:profile '
    r'("(?:\\.|[^"\\])*") ; code:coverageIssueCount ([0-9]+) \.'
)

PROFILE_PREDICATE = re.compile(
    rf'^<[^>]+> (?:code:|<{re.escape(CODE)}/)(?:profile|coverageIssueCount)(?:>| )'
)


class VerificationError(RuntimeError):
    pass


def local_env():
    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith(("GIT_", "TIXOLOGY_"))
        and key not in ("CARGO_TARGET_DIR", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER")
    }
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
               GIT_TERMINAL_PROMPT="0", CARGO_NET_OFFLINE="true")
    return env


def execute(args, cwd, *, env=None):
    result = subprocess.run(
        args, cwd=cwd, env=local_env() if env is None else env,
        stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False,
    )
    if result.returncode:
        raise VerificationError(f"{' '.join(map(str, args))}: {result.stderr.strip() or result.stdout.strip()}")
    return result.stdout.strip()


def sha256(raw):
    return hashlib.sha256(raw).hexdigest()


def executable(path, name):
    if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
        raise VerificationError(f"{name} must be an absolute path to an executable file: {path}")
    return path.resolve(strict=True)


def pin_cli(path, expected):
    path = executable(path, "CLI")
    with path.open("rb") as stream:
        actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not DIGEST.fullmatch(expected) or actual != expected:
        raise VerificationError(f"CLI SHA-256 mismatch: expected {expected}, got {actual}")
    return path


def root_digest(raw):
    domain = b"tix-code-manifest/root/v1"
    return sha256(b"".join(len(field).to_bytes(8, "big") + field for field in (domain, raw)))


def read_limited(path, limit):
    if path.is_symlink() or not path.is_file():
        raise VerificationError(f"unsafe artifact {path}")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise VerificationError(f"artifact exceeds {limit} bytes: {path}")
    return data


def artifact_files(output):
    if output.is_symlink() or not output.is_dir():
        raise VerificationError(f"unsafe code output directory {output}")
    for entry in sorted(output.iterdir()):
        if entry.name == "index.ttl":
            yield entry.name, entry, 262_144
            continue
        if entry.name not in ("markdown", "python", "rust", "links", "manifest"):
            raise VerificationError(f"foreign code output {entry}")
        if entry.is_symlink() or not entry.is_dir():
            raise VerificationError(f"unsafe output directory {entry}")
        suffix, index, limit = (".json", "root.json", 65_536) if entry.name == "manifest" else (".ttl", "index.ttl", 262_144)
        for file in sorted(entry.iterdir()):
            if file.name != index and not (file.suffix == suffix and DIGEST.fullmatch(file.stem)):
                raise VerificationError(f"foreign artifact {file}")
            yield file.relative_to(output).as_posix(), file, limit


def snapshot(output, root):
    files = {}
    total = 0
    for relative, path, limit in artifact_files(output):
        raw = read_limited(path, limit)
        if relative == ROOT and root_digest(raw) != root:
            raise VerificationError("printed root digest differs from manifest bytes")
        files[relative] = sha256(raw)
        total += len(raw)
    if not DIGEST.fullmatch(root) or ROOT not in files or "index.ttl" not in files:
        raise VerificationError("missing valid root digest or index artifact")
    return {"root": root, "files": files, "bytes": total}


def compare(a, b):
    if a["root"] != b["root"]:
        raise VerificationError(f"root digest differs: {a['root']} vs {b['root']}")
    first, second = a["files"], b["files"]
    if first.keys() != second.keys():
        raise VerificationError(f"artifact membership differs: {', '.join(sorted(first.keys() ^ second.keys()))}")
    changed = [path for path in sorted(first) if first[path] != second[path]]
    if changed:
        raise VerificationError(f"artifact bytes differ: {', '.join(changed)}")


def check_settings(output):
    expected = {**SETTINGS, "profiles": [profile for profile, _ in PINNED_PROFILES]}
    manifest = json.loads(read_limited(output / ROOT, 65_536))
    settings = manifest["input"]["settings"]
    if settings != expected:
        keys = sorted(key for key in settings.keys() | expected.keys() if settings.get(key) != expected.get(key))
        raise VerificationError(f"pinned profile settings differ: {', '.join(keys)}")
    names = {sha256(path.encode()): path for path in manifests()}
    actual = {}
    for relative, path, limit in artifact_files(output):
        if not relative.startswith("rust/"):
            continue
        for line in read_limited(path, limit).decode("utf-8").splitlines():
            if not PROFILE_PREDICATE.match(line):
                continue
            match = PROFILE_ROW.fullmatch(line)
            if match is None or match[1] not in names:
                raise VerificationError(f"invalid coverage row in {relative}: {line[:160]}")
            row = f"{names[match[1]]} {json.loads(match[2])}"
            if row in actual:
                raise VerificationError(f"duplicate Rust coverage row: {row}")
            actual[row] = int(match[3])
    expected = dict(PINNED_PROFILES)
    if actual != expected:
        changed = sorted(row for row in actual.keys() | expected.keys() if actual.get(row) != expected.get(row))
        details = "; ".join(f"{row}: expected {expected.get(row)}, got {actual.get(row)}" for row in changed)
        raise VerificationError(f"pinned Rust coverage differs: {details}")


def manifests():
    return sorted({row.split(" ", 1)[0] for row, _ in PINNED_PROFILES})


def preflight(checkout, paths):
    for path in paths:
        try:
            execute(["cargo", "metadata", "--format-version", "1", "--locked", "--offline",
                     "--manifest-path", path, "--filter-platform", "x86_64-unknown-linux-gnu"], checkout)
        except (OSError, VerificationError) as error:
            raise VerificationError(f"{path}: offline Cargo metadata failed. Use a warm Cargo cache and retry.\n{error}") from error


def worker(args):
    tree = Path.cwd().resolve()
    tmp = Path(os.environ.get("TMPDIR", "")).resolve()
    if tree.name != "source" or tree.parent / "tmp" != tmp:
        raise VerificationError("worker requires a disposable checkout")
    args.report.write_text(json.dumps({"checkout": str(tree)}))
    if execute(["git", "rev-parse", "HEAD"], tree) != args.commit or execute(["git", "remote"], tree):
        raise VerificationError("worker checkout does not match the pinned commit or has a remote")
    cli = pin_cli(args.cli, args.cli_sha256)
    analyzer = executable(args.rust_analyzer, "rust-analyzer")
    if execute([analyzer, "--version"], tree) != ANALYZER:
        raise VerificationError(f"expected {ANALYZER}")
    preflight(tree, manifests())
    command = [cli, "code", "index"]
    started = time.monotonic()
    root = execute([*command, "refresh", "--rust-analyzer", analyzer], tree)
    refresh_seconds = time.monotonic() - started
    output = tree / OUTPUT
    report = snapshot(output, root)
    check_settings(output)
    print(f"{args.label} refreshed {len(report['files'])} artifacts in {refresh_seconds:.2f}s, root {root}", flush=True)
    if args.baseline:
        first = json.loads(args.baseline.read_text())
        compare(first, report)
        trusted = first["root"]
        started = time.monotonic()
        if execute([*command, "check", "--rust-analyzer", analyzer], tree) != trusted:
            raise VerificationError("checkout B check differs from the independently generated root")
        print(f"{args.label} check passed in {time.monotonic() - started:.2f}s", flush=True)
        verify = [*command, "verify", "--root-sha256", trusted]
        members = [path for path in report["files"] if path.endswith(".ttl")]
        for path in members:
            execute([*verify, path], tree)
        print(f"{args.label} proved {len(members)} Turtle files", flush=True)
        env = {**local_env(), "TIX_CODE_VERIFY_ROOT_SHA256": trusted}
        validation = execute(
            ["cargo", "test", "--locked", "--offline", "--manifest-path", "qa/Cargo.toml",
             "--test", "repository_ontology", "validates_regenerated_code_ontology",
             "--", "--ignored", "--nocapture"], tree, env=env,
        )
        if not re.search(r"^test result: ok\. 1 passed;", validation, re.MULTILINE):
            raise VerificationError(f"expected one regenerated graph validation to pass:\n{validation}")
        print(validation, flush=True)
    compare(report, snapshot(output, root))
    pin_cli(cli, args.cli_sha256)
    args.report.write_text(json.dumps({**report, "checkout": str(tree)}, sort_keys=True))


def reproduce(args, commands):
    args.cli = pin_cli(args.cli, args.cli_sha256)
    args.rust_analyzer = executable(args.rust_analyzer, "rust-analyzer")
    script = Path(__file__).resolve()
    with tempfile.TemporaryDirectory(prefix="tix-code-repro-") as tmp:
        scratch = Path(tmp).resolve()
        reports = []
        for label in ("A", "B"):
            path = scratch / f"{label}.json"
            argv = [sys.executable, "-B", script, "--commit", args.commit, "--cli", args.cli,
                    "--cli-sha256", args.cli_sha256, "--rust-analyzer", args.rust_analyzer,
                    "--report", path, "--label", label]
            if reports:
                argv += ["--baseline", scratch / "A.json"]
            try:
                status = disposable_checkout.verify(commands, args.commit, argv)
            finally:
                report = json.loads(path.read_text()) if path.exists() else {}
                checkout = report.get("checkout")
                if checkout and os.path.lexists(Path(checkout).parent):
                    raise VerificationError(f"disposable checkout was not cleaned: {checkout}")
            if status or "files" not in report:
                raise VerificationError(f"checkout {label} verification failed with status {status}")
            print(f"{label} cleaned disposable checkout {checkout}", flush=True)
            reports.append(report)
        if reports[0]["checkout"] == reports[1]["checkout"]:
            raise VerificationError("disposable checkout paths are identical")
        compare(*reports)
    if scratch.exists():
        raise VerificationError(f"verification scratch was not cleaned: {scratch}")
    print(f"Reproduced {len(report['files'])} files, {report['bytes']} bytes, root {report['root']}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True, help="full Git commit ID")
    parser.add_argument("--cli", required=True, type=Path)
    parser.add_argument("--cli-sha256", required=True)
    parser.add_argument("--rust-analyzer", required=True, type=Path)
    parser.add_argument("--report", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--baseline", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--label", choices=("A", "B"), help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", args.commit):
        parser.error("--commit must be a full Git object ID")
    commands = disposable_checkout.Commands()
    try:
        if args.report:
            worker(args)
        else:
            for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                signal.signal(signum, commands.on_signal)
            reproduce(args, commands)
    except disposable_checkout.Interrupted:
        return 128 + commands.interrupted
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, VerificationError) as error:
        print(f"Code index reproducibility: {error}", file=sys.stderr)
        return 128 + commands.interrupted if commands.interrupted else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
