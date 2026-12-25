"""Run the reproducible comparative search benchmark suite (tix vs semble vs rg).

Measures accuracy (Exact@1, Exact@5, Recall@5, MRR), relevance (NDCG@5, Precision@5,
negative true-negative rate), token efficiency (bytes and ceil(bytes/4) estimated tokens),
and latency (cold ms, warm p50/p95/mean ms) across:
  - 5 dev query classes (25 queries): exact_symbol, concept, ontology_capability,
    cross_file_ownership, negative_ambiguous
  - Held-out generalization set (10 queries across all 5 classes on disjoint modules)
  - Host-backed unified search (POST /search mode=unified) across BOTH SQLite and local workerd
    with real checked-in repository ontology modules imported into /spec/repository/

Use --update-published to update docs/benchmarks/code-search.json and
docs/benchmarks/code-search.md while preserving commit-tagged progression history.
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
for extra in (ROOT / "qa", ROOT / "crates/native/scripts"):
    if str(extra) not in sys.path:
        sys.path.insert(0, str(extra))

def default_semble_path() -> Path:
    found = shutil.which("semble")
    return Path(found) if found else (Path.home() / ".local/bin/semble")


DEFAULT_SEMBLE = default_semble_path()
DEFAULT_HF_HOME = Path(os.environ.get("HF_HOME", str(Path.home() / ".cache/huggingface")))
PUBLISHED_JSON = ROOT / "docs/benchmarks/code-search.json"
PUBLISHED_MD = ROOT / "docs/benchmarks/code-search.md"

ONTOLOGY_MODULES = [
    "docs/ontology/specification/repository-ontologies.ttl",
    "docs/ontology/specification/context-history.ttl",
    "docs/ontology/specification/rdf-publication.ttl",
    "docs/ontology/specification/workflows.ttl",
    "docs/ontology/specification/identity-authority.ttl",
]

# Each entry: (category, query, expected_paths, is_negative)
DEV_QUERIES: list[tuple[str, str, list[str], bool]] = [
    # exact_symbol (Rust, Python, JS/ESM, Shell, SQL)
    ("exact_symbol", "stat_source", ["crates/cli/src/code_graph/search.rs"], False),
    ("exact_symbol", "check_settings", ["qa/code_reproducibility.py"], False),
    ("exact_symbol", "invitationFields", ["crates/dashboard-web/browser/session.mjs"], False),
    ("exact_symbol", "verify_codex_release", ["setup.sh"], False),
    ("exact_symbol", "rdf_search_entities", ["migrations/0164_rdf_ontology_search.sql"], False),
    # concept
    ("concept", "incremental code search cache", ["crates/code-search/src/cache.rs"], False),
    ("concept", "role standby queue supervision", ["integrations/agent-turn/scripts/role_standby.py"], False),
    ("concept", "RDF ontology unified search index", ["crates/domain/src/imports/rdf_index.rs", "crates/domain/src/search/unified.rs"], False),
    ("concept", "batch dev ontology publication", ["deploy/cloudflare/ontology_batch.py"], False),
    ("concept", "detached review handoff", ["integrations/agent-turn/scripts/detached_handoff.py", "integrations/native-pool/detached_reviewer.py"], False),
    # ontology_capability
    ("ontology_capability", "repositoryOntologyChecksumPublication", ["docs/ontology/specification/repository-ontologies.ttl"], False),
    ("ontology_capability", "repositoryCodeSearch", ["docs/ontology/specification/repository-ontologies.ttl"], False),
    ("ontology_capability", "unifiedKnowledgeSearch", ["docs/ontology/specification/context-history.ttl"], False),
    ("ontology_capability", "maintainIndependentOntologyReview", ["docs/ontology/history/repository-ontologies.ttl"], False),
    ("ontology_capability", "indexRdfOntologiesAndRustCodeSearch", ["docs/ontology/history/repository-ontologies.ttl"], False),
    # cross_file_ownership
    ("cross_file_ownership", "crates/code-search/src/rank.rs", ["crates/code-search/src/rank.rs"], False),
    ("cross_file_ownership", "migrations/0164_rdf_ontology_search.sql", ["migrations/0164_rdf_ontology_search.sql", "crates/domain/src/imports/rdf_index.rs"], False),
    ("cross_file_ownership", "integrations/agent-turn/skills/code-search/SKILL.md", ["integrations/agent-turn/skills/code-search/SKILL.md"], False),
    ("cross_file_ownership", "read-ontology.py", ["integrations/agent-turn/scripts/read-ontology.py"], False),
    ("cross_file_ownership", "tixology-code-search", ["crates/code-search/Cargo.toml", "crates/cli/Cargo.toml", "crates/domain/Cargo.toml"], False),
    # negative_ambiguous (3 negative + 2 ambiguous)
    ("negative_ambiguous", "zxq9_nonexistent_quantum_symbol_7711", [], True),
    ("negative_ambiguous", "frobnicator_impossible_token_994422", [], True),
    ("negative_ambiguous", "urn:tixology:repo:noSuchCapability987654", [], True),
    ("negative_ambiguous", "parse_turtle", ["crates/workflow/src/lib.rs"], False),
    ("negative_ambiguous", "read_private", ["crates/agentd/src/files.rs"], False),
]

# Disjoint held-out generalization queries covering modules not in DEV_QUERIES or UNIFIED_QUERIES.
HELD_OUT_QUERIES: list[tuple[str, str, list[str], bool]] = [
    ("exact_symbol", "sign_artifact_chunk", ["crates/identity/src/lib.rs"], False),
    ("exact_symbol", "verify_secret_event", ["crates/identity/src/lib.rs"], False),
    ("concept", "agent supervisor custody acknowledge", ["crates/agent-supervisor/src/custody.rs"], False),
    ("concept", "workspace storage partition envelope", ["crates/ticket-archive/src/objects.rs"], False),
    ("ontology_capability", "boundHostLeaseRenewal", ["docs/ontology/specification/agent-hosts.ttl"], False),
    ("ontology_capability", "executionTraceReports", ["docs/ontology/specification/ci-verification.ttl"], False),
    ("cross_file_ownership", "crates/agent-supervisor/src/custody.rs", ["crates/agent-supervisor/src/custody.rs"], False),
    ("cross_file_ownership", "crates/identity/src/lib.rs", ["crates/identity/src/lib.rs"], False),
    ("negative_ambiguous", "plutonium_unobtanium_missing_fn_8833", [], True),
    ("negative_ambiguous", "inspect_journal", ["crates/agent-journal/src/inspection.rs"], False),
]

# Host-backed unified search queries (tested on BOTH SQLite and local workerd).
UNIFIED_QUERIES: list[tuple[str, str, list[str], bool]] = [
    ("ontology_capability", "repositoryCodeSearch", ["urn:tixology:repo:repositoryCodeSearch"], False),
    ("ontology_capability", "repositoryOntologyChecksumPublication", ["urn:tixology:repo:repositoryOntologyChecksumPublication"], False),
    ("ontology_capability", "unifiedKnowledgeSearch", ["urn:tixology:repo:unifiedKnowledgeSearch"], False),
    ("ontology_capability", "repositoryHistorySnapshots", ["urn:tixology:repo:repositoryHistorySnapshots"], False),
    ("cross_file_ownership", "rank.rs", ["urn:tixology:repo:repositoryCodeSearch"], False),
    ("concept", "unified search index RDF", ["urn:tixology:repo:unifiedKnowledgeSearch"], False),
    ("concept", "benchmark search telemetry fixture", ["search-bench-task"], False),
    ("negative_ambiguous", "zxq9_nonexistent_unified_term_7711", [], True),
    ("negative_ambiguous", "unmatched_ontology_capability_998877", [], True),
    ("ontology_capability", "repositoryDevPublicationBatch", ["urn:tixology:repo:repositoryDevPublicationBatch"], False),
]


def estimated_tokens(num_bytes: int) -> int:
    return (num_bytes + 3) // 4


def percentile_ms(samples: list[float], pct: float) -> float:
    if not samples:
        return 0.0
    ordered = sorted(samples)
    if len(ordered) == 1:
        return ordered[0]
    pos = (max(0.0, min(100.0, pct)) / 100.0) * (len(ordered) - 1)
    lo = math.floor(pos)
    hi = math.ceil(pos)
    if lo == hi:
        return ordered[lo]
    frac = pos - lo
    return ordered[lo] * (1.0 - frac) + ordered[hi] * frac


def ndcg_at_k(relevances: list[float], total_relevant: int, k: int = 5) -> float:
    if total_relevant == 0 or k == 0:
        return 1.0
    dcg = sum(
        (rel / math.log2(idx + 2))
        for idx, rel in enumerate(relevances[:k])
        if rel > 0.0
    )
    idcg = sum(1.0 / math.log2(idx + 2) for idx in range(min(total_relevant, k)))
    return 0.0 if idcg == 0.0 else dcg / idcg


def chunk_turtle(content: str, max_bytes: int = 36_000) -> list[str]:
    """Split a Turtle document into valid self-contained chunks within `max_bytes`."""
    prefix_lines: list[str] = []
    body_blocks: list[str] = []
    current_block: list[str] = []
    in_prefix = True
    for line in content.splitlines():
        stripped = line.strip()
        if in_prefix and (stripped.startswith("@prefix ") or stripped.startswith("PREFIX ")):
            prefix_lines.append(line)
            continue
        if in_prefix and not stripped:
            continue
        in_prefix = False
        if not stripped:
            if current_block:
                body_blocks.append("\n".join(current_block))
                current_block = []
        else:
            current_block.append(line)
    if current_block:
        body_blocks.append("\n".join(current_block))

    header = ("\n".join(prefix_lines) + "\n\n") if prefix_lines else ""
    header_bytes = len(header.encode("utf-8"))
    if not body_blocks:
        return [content] if len(content.encode("utf-8")) <= max_bytes else [header]

    chunks: list[str] = []
    acc: list[str] = []
    acc_bytes = header_bytes
    for block in body_blocks:
        block_bytes = len(block.encode("utf-8")) + 2
        if header_bytes + block_bytes > max_bytes:
            raise ValueError(f"single Turtle block exceeds max_bytes={max_bytes}: {block_bytes}")
        if acc and acc_bytes + block_bytes > max_bytes:
            chunks.append(header + "\n\n".join(acc) + "\n")
            acc = [block]
            acc_bytes = header_bytes + block_bytes
        else:
            acc.append(block)
            acc_bytes += block_bytes
    if acc:
        chunks.append(header + "\n\n".join(acc) + "\n")
    return chunks


def normalize_path(path: str) -> str:
    return path.strip().lstrip("./")


def evaluate_hits(
    expected: list[str], is_negative: bool, returned_paths: list[str], k: int = 5
) -> dict:
    top_k: list[str] = []
    for p in returned_paths:
        norm = normalize_path(p)
        if norm and norm not in top_k:
            top_k.append(norm)
        if len(top_k) >= k:
            break
    if is_negative:
        return {
            "is_negative": True,
            "true_negative": len(top_k) == 0,
            "exact_at_1": None,
            "exact_at_5": None,
            "recall_at_5": None,
            "rr": None,
            "ndcg_at_5": None,
            "precision_at_5": None,
        }
    exp_set = {normalize_path(p) for p in expected}
    seen_relevant: set[str] = set()
    relevances: list[float] = []
    first_rank: int | None = None
    relevant_slots = 0
    for idx, path in enumerate(top_k, 1):
        hit = path in exp_set
        if hit:
            relevant_slots += 1
            if first_rank is None:
                first_rank = idx
            if path not in seen_relevant:
                seen_relevant.add(path)
                relevances.append(1.0)
            else:
                relevances.append(0.0)
        else:
            relevances.append(0.0)
    return {
        "is_negative": False,
        "true_negative": None,
        "exact_at_1": 1.0 if first_rank == 1 else 0.0,
        "exact_at_5": 1.0 if first_rank is not None else 0.0,
        "recall_at_5": len(seen_relevant) / len(exp_set) if exp_set else 1.0,
        "rr": (1.0 / first_rank) if first_rank is not None else 0.0,
        "ndcg_at_5": ndcg_at_k(relevances, len(exp_set), k),
        "precision_at_5": (relevant_slots / len(top_k)) if top_k else 0.0,
    }


def parse_tix_text_paths(text: str) -> list[str]:
    paths: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("No matches"):
            continue
        # Format: path:line [lang:kind] signature
        head = line.split(" ", 1)[0]
        path = head.rsplit(":", 1)[0]
        if path:
            paths.append(normalize_path(path))
    return paths


def parse_rg_paths(text: str) -> list[str]:
    seen: list[str] = []
    for line in text.splitlines():
        if ":" not in line:
            continue
        path = normalize_path(line.split(":", 1)[0])
        if path and path not in seen:
            seen.append(path)
        if len(seen) >= 5:
            break
    return seen


def run_tix_query(tix_bin: Path, query: str, cwd: Path) -> tuple[list[str], int, float]:
    cmd = [str(tix_bin), "code", "search", query, "--limit", "5", "--no-telemetry"]
    start = perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    elapsed_ms = (perf_counter() - start) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"tix code search failed ({query}): {proc.stderr.strip()}")
    raw = proc.stdout
    return parse_tix_text_paths(raw), len(raw.encode("utf-8")), elapsed_ms


def run_rg_query(rg_bin: str, query: str, cwd: Path) -> tuple[list[str], int, float]:
    tokens = [t for t in re.split(r"[^A-Za-z0-9_./:-]+", query) if len(t) >= 2]
    globs = ["--glob", "!docs/ontology/code/**", "--glob", "!target/**"]
    if " " in query.strip() and len(tokens) > 1:
        pattern = "|".join(re.escape(t) for t in tokens)
        content_cmd = [
            rg_bin, "-n", "--no-heading", "--sort", "path", "--max-count", "1", "--max-columns", "240",
            *globs, pattern, ".",
        ]
    else:
        content_cmd = [
            rg_bin, "-n", "--no-heading", "--sort", "path", "--fixed-strings", "--max-count", "1",
            "--max-columns", "240", *globs, query, ".",
        ]
    files_cmd = [rg_bin, "--files", "--sort", "path", *globs]
    q_lower = query.strip().lower()
    is_path_like = "/" in q_lower or any(
        q_lower.endswith(ext) for ext in (".rs", ".py", ".md", ".sql", ".mjs", ".sh", ".ttl", ".toml")
    )

    start = perf_counter()
    files_proc = subprocess.run(files_cmd, cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    if files_proc.returncode not in (0, 1):
        raise RuntimeError(f"rg --files failed ({query}): {files_proc.stderr.strip()}")
    matched_files = [
        normalize_path(p)
        for p in files_proc.stdout.splitlines()
        if q_lower and q_lower in normalize_path(p).lower()
    ]
    content_proc = subprocess.run(content_cmd, cwd=cwd, capture_output=True, text=True, timeout=60, check=False)
    elapsed_ms = (perf_counter() - start) * 1000.0
    if content_proc.returncode not in (0, 1):
        raise RuntimeError(f"rg failed ({query}): {content_proc.stderr.strip()}")

    content_lines = content_proc.stdout.splitlines()
    seen: list[str] = []
    out_lines: list[str] = []

    def add_files() -> None:
        for fp in matched_files:
            if fp and fp not in seen:
                seen.append(fp)
                out_lines.append(fp)
            if len(seen) >= 5:
                return

    def add_content() -> None:
        for line in content_lines:
            if ":" not in line:
                continue
            fp = normalize_path(line.split(":", 1)[0])
            if fp and fp not in seen:
                seen.append(fp)
                out_lines.append(line)
            if len(seen) >= 5:
                return

    if is_path_like:
        add_files()
        if len(seen) < 5:
            add_content()
    else:
        add_content()
        if len(seen) < 5:
            add_files()

    capped = "\n".join(out_lines[:5]) + ("\n" if out_lines else "")
    return seen[:5], len(capped.encode("utf-8")), elapsed_ms


def run_semble_query(
    semble_bin: Path, query: str, cwd: Path, env: dict[str, str]
) -> tuple[list[str], int, float]:
    cmd = [
        str(semble_bin), "search", query, ".", "-k", "5",
        "--max-snippet-lines", "10", "--content", "code", "docs",
    ]
    start = perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=300, check=False)
    elapsed_ms = (perf_counter() - start) * 1000.0
    if proc.returncode != 0:
        raise RuntimeError(f"semble failed ({query}): {proc.stderr.strip()[-500:]}")
    raw = proc.stdout
    # Semble prints status messages on stdout occasionally before JSON object.
    json_start = raw.find("{")
    if json_start < 0:
        raise RuntimeError(f"semble returned non-JSON output for {query}: {raw[:200]}")
    payload = json.loads(raw[json_start:])
    paths = [normalize_path(r.get("file_path", "")) for r in payload.get("results", [])[:5]]
    return paths, len(raw[json_start:].encode("utf-8")), elapsed_ms


def aggregate_tool(rows: list[dict], cold_ms: float) -> dict:
    pos = [r for r in rows if not r["eval"]["is_negative"]]
    neg = [r for r in rows if r["eval"]["is_negative"]]
    times = [r["elapsed_ms"] for r in rows]
    byte_sizes = [float(r["bytes"]) for r in rows]
    tok_sizes = [float(estimated_tokens(r["bytes"])) for r in rows]
    mean = lambda vals: (sum(vals) / len(vals)) if vals else 0.0
    return {
        "queries": len(rows),
        "positive_queries": len(pos),
        "negative_queries": len(neg),
        "exact_at_1": mean([r["eval"]["exact_at_1"] for r in pos]),
        "exact_at_5": mean([r["eval"]["exact_at_5"] for r in pos]),
        "recall_at_5": mean([r["eval"]["recall_at_5"] for r in pos]),
        "mrr": mean([r["eval"]["rr"] for r in pos]),
        "ndcg_at_5": mean([r["eval"]["ndcg_at_5"] for r in pos]),
        "precision_at_5": mean([r["eval"]["precision_at_5"] for r in pos]),
        "true_negative_rate": (
            sum(1 for r in neg if r["eval"]["true_negative"]) / len(neg) if neg else 1.0
        ),
        "mean_bytes": mean(byte_sizes),
        "p95_bytes": percentile_ms(byte_sizes, 95.0),
        "mean_estimated_tokens": mean(tok_sizes),
        "p95_estimated_tokens": percentile_ms(tok_sizes, 95.0),
        "cold_ms": cold_ms,
        "p50_ms": percentile_ms(times, 50.0),
        "p95_ms": percentile_ms(times, 95.0),
        "mean_ms": mean(times),
    }


def aggregate_categories(rows: list[dict]) -> dict:
    grouped: dict[str, dict[str, list[dict]]] = defaultdict(lambda: defaultdict(list))
    for r in rows:
        grouped[r["category"]][r["tool"]].append(r)
    out: dict[str, dict[str, dict]] = {}
    for cat in sorted(grouped):
        out[cat] = {}
        for tool in sorted(grouped[cat]):
            sub = grouped[cat][tool]
            pos = [r for r in sub if not r["eval"]["is_negative"]]
            neg = [r for r in sub if r["eval"]["is_negative"]]
            times = [r["elapsed_ms"] for r in sub]
            mean = lambda vals: (sum(vals) / len(vals)) if vals else 0.0
            out[cat][tool] = {
                "queries": len({r["query"] for r in sub}),
                "exact_at_5": mean([r["eval"]["exact_at_5"] for r in pos]),
                "recall_at_5": mean([r["eval"]["recall_at_5"] for r in pos]),
                "mrr": mean([r["eval"]["rr"] for r in pos]),
                "ndcg_at_5": mean([r["eval"]["ndcg_at_5"] for r in pos]),
                "precision_at_5": mean([r["eval"]["precision_at_5"] for r in pos]),
                "true_negative_rate": (
                    sum(1 for r in neg if r["eval"]["true_negative"]) / len(neg) if neg else None
                ),
                "mean_bytes": mean([float(r["bytes"]) for r in sub]),
                "mean_estimated_tokens": mean([float(estimated_tokens(r["bytes"])) for r in sub]),
                "p50_ms": percentile_ms(times, 50.0),
                "p95_ms": percentile_ms(times, 95.0),
            }
    return out


def run_unified_host_benchmarks(rounds: int, source_root: Path = ROOT) -> dict[str, dict]:
    from run import native, suite_worker
    from signing import OPERATOR, build_signer
    from slot2_exact_claim import BUILDER, signed

    project = "/projects/bench-search"
    signer = build_signer()
    open_worker = suite_worker()
    host_outputs: dict[str, dict] = {}
    hit_signatures: dict[str, list[list[str]]] = {}

    for host_name in ("sqlite", "workerd"):
        with tempfile.TemporaryDirectory(prefix=f"tix-bench-{host_name}-") as state_dir:
            host_ctx = (
                native(Path(state_dir))
                if host_name == "sqlite"
                else open_worker(Path(state_dir))
            )
            with host_ctx as origin:
                def call(method: str, route: str, body=None, *, actor: int = 1, expect: int = 200):
                    return signed(origin, signer, method, project + route, body, actor=actor, expect=expect)

                call("POST", "/bootstrap", {"recipient": OPERATOR}, expect=201)
                call("POST", "/nodes", {
                    "id": "search-bench-task",
                    "path": "/task/public/search-bench-task/",
                    "title": "Benchmark search telemetry fixture",
                    "document": {"description": "Comparative search benchmark task fixture."},
                }, expect=201)
                call("POST", "/grants", {
                    "id": "grant-spec", "parent_id": "root-spec", "branch": "/spec/repository/",
                    "recipient": BUILDER, "actions": ["read"],
                }, expect=201)
                call("POST", "/grants", {
                    "id": "grant-task", "parent_id": "root-task", "branch": "/task/public/",
                    "recipient": BUILDER, "actions": ["read"],
                }, expect=201)
                call("POST", "/grants", {
                    "id": "grant-history", "parent_id": "root-history", "branch": "/history/public/",
                    "recipient": BUILDER, "actions": ["read"],
                }, expect=201)

                # Import real checked-in repository specification ontology modules in bounded Turtle chunks.
                for idx, rel in enumerate(ONTOLOGY_MODULES):
                    content = (source_root / rel).read_text(encoding="utf-8")
                    chunks = chunk_turtle(content)
                    for part_idx, chunk in enumerate(chunks):
                        call("POST", "/imports", {
                            "destination": "/spec/repository/",
                            "source": f"spec-bench-{idx}-{part_idx}",
                            "format": "turtle",
                            "content": chunk,
                        })

                # Warm-up query (unmeasured).
                call("POST", "/search", {"query": "repositoryCodeSearch", "mode": "unified", "limit": 5}, actor=2)

                rows: list[dict] = []
                sigs: list[list[str]] = []
                for r_idx in range(rounds):
                    for cat, query, expected, is_neg in UNIFIED_QUERIES:
                        start = perf_counter()
                        reply = call(
                            "POST", "/search",
                            {"query": query, "mode": "unified", "limit": 5},
                            actor=2,
                        )
                        elapsed_ms = (perf_counter() - start) * 1000.0
                        raw_bytes = len(json.dumps(reply, separators=(",", ":")).encode("utf-8"))
                        ids = [h["id"] for h in reply.get("hits", [])[:5]]
                        if r_idx == 0:
                            sigs.append(ids)
                        rows.append({
                            "category": cat,
                            "query": query,
                            "eval": evaluate_hits(expected, is_neg, ids),
                            "bytes": raw_bytes,
                            "elapsed_ms": elapsed_ms,
                        })

                hit_signatures[host_name] = sigs
                pos = [r for r in rows if not r["eval"]["is_negative"]]
                neg = [r for r in rows if r["eval"]["is_negative"]]
                times = [r["elapsed_ms"] for r in rows]
                mean = lambda vals: (sum(vals) / len(vals)) if vals else 0.0
                host_outputs[host_name] = {
                    "host": host_name,
                    "queries": len(UNIFIED_QUERIES),
                    "positive_queries": sum(1 for _, _, _, n in UNIFIED_QUERIES if not n),
                    "negative_queries": sum(1 for _, _, _, n in UNIFIED_QUERIES if n),
                    "exact_at_5": mean([r["eval"]["exact_at_5"] for r in pos]),
                    "recall_at_5": mean([r["eval"]["recall_at_5"] for r in pos]),
                    "mrr": mean([r["eval"]["rr"] for r in pos]),
                    "ndcg_at_5": mean([r["eval"]["ndcg_at_5"] for r in pos]),
                    "true_negative_rate": (
                        sum(1 for r in neg if r["eval"]["true_negative"]) / len(neg) if neg else 1.0
                    ),
                    "mean_bytes": mean([float(r["bytes"]) for r in rows]),
                    "mean_estimated_tokens": mean([float(estimated_tokens(r["bytes"])) for r in rows]),
                    "p50_ms": percentile_ms(times, 50.0),
                    "p95_ms": percentile_ms(times, 95.0),
                    "mean_ms": mean(times),
                    "parity_verified": False,
                }

    parity = hit_signatures.get("sqlite") == hit_signatures.get("workerd")
    if not parity:
        raise RuntimeError(
            f"SQLite vs workerd unified search parity mismatch:\n"
            f"sqlite={hit_signatures.get('sqlite')}\nworkerd={hit_signatures.get('workerd')}"
        )
    for host_name in host_outputs:
        host_outputs[host_name]["parity_verified"] = True
    return host_outputs


def render_markdown(report: dict) -> str:
    latest = report["latest"]
    short = latest["commit_sha"][:12]
    lines = [
        "# Comparative Code and Ontology Search Benchmarks",
        "",
        "This file records the latest comparative search benchmark results for `tix`, `semble`, and `rg`.",
        "",
        f"- Latest commit: `{short}`",
        f"- Recorded at: `{latest['recorded_at_utc']}`",
        "- Machine-readable source: `docs/benchmarks/code-search.json`",
        "- Benchmark script: `qa/code_search_comparative_benchmark.py`",
        "",
        "## Workload",
        "",
        "| Tracked files | Dev queries | Held-out queries | Unified host queries | Warm rounds | Ontology modules |",
        "| ---: | ---: | ---: | ---: | ---: | ---: |",
        f"| {latest['workload']['tracked_files']} | {latest['workload']['dev_queries']} | {latest['workload']['held_out_queries']} | {latest['workload']['unified_queries']} | {latest['workload']['warm_rounds']} | {latest['workload']['ontology_modules_imported']} |",
        "",
        "## Exact commands",
        "",
    ]
    for tool, cmd in sorted(latest["commands"].items()):
        lines.append(f"- `{tool}`: `{cmd}`")
    lines.append("")

    for heading, key in (("Dev query set", "dev"), ("Held-out query set", "held_out")):
        lines.extend([
            f"## {heading}",
            "",
            "| Tool | Exact@1 | Exact@5 | Recall@5 | MRR | NDCG@5 | Prec@5 | True neg rate | Mean bytes | Mean tokens | Cold ms | p50 ms | p95 ms |",
            "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for tool in sorted(latest[key]):
            s = latest[key][tool]
            lines.append(
                f"| {tool} | {s['exact_at_1']:.3f} | {s['exact_at_5']:.3f} | {s['recall_at_5']:.3f} | "
                f"{s['mrr']:.3f} | {s['ndcg_at_5']:.3f} | {s['precision_at_5']:.3f} | {s['true_negative_rate']:.3f} | "
                f"{s['mean_bytes']:.1f} | {s['mean_estimated_tokens']:.1f} | {s['cold_ms']:.1f} | "
                f"{s['p50_ms']:.1f} | {s['p95_ms']:.1f} |"
            )
        lines.append("")

    lines.extend([
        "## Unified search across SQLite and local workerd",
        "",
        "| Host | Queries | Exact@5 | Recall@5 | MRR | NDCG@5 | True neg rate | Mean tokens | p50 ms | p95 ms | Parity |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ])
    for host in sorted(latest["unified_hosts"]):
        s = latest["unified_hosts"][host]
        lines.append(
            f"| {host} | {s['queries']} | {s['exact_at_5']:.3f} | {s['recall_at_5']:.3f} | "
            f"{s['mrr']:.3f} | {s['ndcg_at_5']:.3f} | {s['true_negative_rate']:.3f} | "
            f"{s['mean_estimated_tokens']:.1f} | {s['p50_ms']:.1f} | {s['p95_ms']:.1f} | "
            f"{'yes' if s['parity_verified'] else 'no'} |"
        )
    lines.append("")

    if latest.get("categories"):
        lines.extend([
            "## Results by query class (dev set)",
            "",
            "| Query class | Tool | Queries | Recall@5 | MRR | NDCG@5 | Mean tokens | p50 ms |",
            "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
        ])
        for cat in sorted(latest["categories"]):
            for tool in sorted(latest["categories"][cat]):
                s = latest["categories"][cat][tool]
                lines.append(
                    f"| {cat} | {tool} | {s['queries']} | {s['recall_at_5']:.3f} | {s['mrr']:.3f} | "
                    f"{s['ndcg_at_5']:.3f} | {s['mean_estimated_tokens']:.1f} | {s['p50_ms']:.1f} |"
                )
        lines.append("")

    lines.extend([
        "## Progression history",
        "",
        "| Commit | Recorded | tix dev R@5 | tix dev MRR | tix dev tok | tix dev p50 ms | tix held-out R@5 | semble R@5 | rg R@5 | sqlite p50 ms | workerd p50 ms | Note |",
        "| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ])
    for row in report["history"]:
        rsha = row["commit_sha"][:8]
        note = row.get("note", "").replace("|", "/")
        lines.append(
            f"| `{rsha}` | {row['recorded_at_utc']} | {row['tix_dev_recall_at_5']:.3f} | "
            f"{row['tix_dev_mrr']:.3f} | {row['tix_dev_mean_tokens']:.1f} | {row['tix_dev_p50_ms']:.1f} | "
            f"{row['tix_held_out_recall_at_5']:.3f} | {row['semble_dev_recall_at_5']:.3f} | "
            f"{row['rg_dev_recall_at_5']:.3f} | {row['sqlite_unified_p50_ms']:.1f} | "
            f"{row['workerd_unified_p50_ms']:.1f} | {note} |"
        )
    lines.extend([
        "",
        "## Update requirement",
        "",
        "Every future search or ontology improvement ticket and pull request must re-run `python3 -B qa/code_search_comparative_benchmark.py --update-published`.",
        "Commit the updated `docs/benchmarks/code-search.json` and `docs/benchmarks/code-search.md` files and keep previous rows in the progression history table.",
    ])
    if latest.get("notes"):
        lines.extend(["", "## Notes", ""])
        for n in latest["notes"]:
            lines.append(f"- {n}")
    lines.append("")
    return "\n".join(lines)


def update_published_report(run: dict, note: str, json_path: Path, md_path: Path) -> dict:
    history: list[dict] = []
    if json_path.is_file():
        existing = json.loads(json_path.read_text(encoding="utf-8"))
        history = [
            row for row in existing.get("history", [])
            if (row.get("commit_sha"), row.get("recorded_at_utc"))
            != (run["commit_sha"], run["recorded_at_utc"])
        ]
    history.append({
        "commit_sha": run["commit_sha"],
        "recorded_at_utc": run["recorded_at_utc"],
        "tix_dev_recall_at_5": run["dev"]["tix"]["recall_at_5"],
        "tix_dev_mrr": run["dev"]["tix"]["mrr"],
        "tix_dev_ndcg_at_5": run["dev"]["tix"]["ndcg_at_5"],
        "tix_dev_mean_tokens": run["dev"]["tix"]["mean_estimated_tokens"],
        "tix_dev_p50_ms": run["dev"]["tix"]["p50_ms"],
        "tix_held_out_recall_at_5": run["held_out"]["tix"]["recall_at_5"],
        "tix_held_out_mrr": run["held_out"]["tix"]["mrr"],
        "semble_dev_recall_at_5": run["dev"]["semble"]["recall_at_5"],
        "semble_dev_mrr": run["dev"]["semble"]["mrr"],
        "rg_dev_recall_at_5": run["dev"]["rg"]["recall_at_5"],
        "rg_dev_mrr": run["dev"]["rg"]["mrr"],
        "sqlite_unified_p50_ms": run["unified_hosts"]["sqlite"]["p50_ms"],
        "workerd_unified_p50_ms": run["unified_hosts"]["workerd"]["p50_ms"],
        "note": note,
    })
    report = {
        "schema_version": 1,
        "updated_at_utc": run["recorded_at_utc"],
        "latest": run,
        "history": history,
    }
    json_path.parent.mkdir(parents=True, exist_ok=True)
    json_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return report


def prepare_isolated_checkout(source_root: Path, commit_sha: str, dest: Path) -> int:
    """Extract `commit_sha` into a clean temp Git repo with benchmark harness & results removed."""
    dest.mkdir(parents=True, exist_ok=True)
    archive = subprocess.Popen(
        ["git", "archive", "--format=tar", commit_sha],
        cwd=source_root,
        stdout=subprocess.PIPE,
    )
    untar = subprocess.run(
        ["tar", "-xf", "-", "-C", str(dest)],
        stdin=archive.stdout,
        check=False,
    )
    if archive.stdout:
        archive.stdout.close()
    if archive.wait() != 0 or untar.returncode != 0:
        raise RuntimeError(f"failed to extract git archive for {commit_sha}")

    # Remove harness and published benchmark outputs to eliminate self-matching contamination.
    for rel in (
        "qa/code_search_comparative_benchmark.py",
        "qa/test_code_search_comparative_benchmark.py",
        "docs/benchmarks",
    ):
        target = dest / rel
        if target.is_dir():
            shutil.rmtree(target)
        elif target.exists():
            target.unlink()

    subprocess.run(["git", "init", "-q"], cwd=dest, check=True)
    subprocess.run(["git", "config", "user.email", "bench@example.invalid"], cwd=dest, check=True)
    subprocess.run(["git", "config", "user.name", "bench"], cwd=dest, check=True)
    subprocess.run(["git", "add", "-A"], cwd=dest, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "isolated benchmark snapshot"], cwd=dest, check=True)
    tracked_files = len(
        subprocess.check_output(["git", "ls-files"], cwd=dest, text=True).splitlines()
    )
    return tracked_files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tix", type=Path, default=ROOT / "crates/cli/target/debug/tix")
    parser.add_argument("--semble", type=Path, default=DEFAULT_SEMBLE)
    parser.add_argument("--hf-home", type=Path, default=DEFAULT_HF_HOME)
    parser.add_argument("--commit", default=None, help="Git commit SHA to benchmark (default: HEAD)")
    parser.add_argument("--rounds", type=int, default=3)
    parser.add_argument("--note", default="Comparative baseline (tix vs semble vs rg; SQLite + workerd)")
    parser.add_argument("--update-published", action="store_true")
    parser.add_argument("--skip-hosts", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    rg_bin = shutil.which("rg")
    if not rg_bin:
        raise RuntimeError("rg (ripgrep) not found on PATH")
    tix_bin = args.tix.resolve()
    if not tix_bin.is_file():
        raise RuntimeError(f"tix binary not found: {tix_bin}")
    semble_bin = args.semble.resolve()
    if not semble_bin.is_file():
        raise RuntimeError(f"semble binary not found: {semble_bin}")
    if not args.hf_home.is_dir():
        raise RuntimeError(f"HF_HOME cache not found: {args.hf_home}")

    if args.update_published and args.commit is None:
        dirty = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT, text=True).strip()
        if dirty:
            raise RuntimeError(
                "refusing --update-published on a dirty working tree; commit changes or pass --commit <SHA>"
            )

    target_ref = args.commit or "HEAD"
    commit_sha = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"{target_ref}^{{commit}}"], cwd=ROOT, text=True
    ).strip()
    recorded_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    with tempfile.TemporaryDirectory(prefix="tix-semble-bench-") as tmp:
        tmp_path = Path(tmp)
        repo_path = tmp_path / "repo"
        print(f"Preparing isolated clean checkout of {commit_sha[:12]}...", file=sys.stderr, flush=True)
        tracked_files = prepare_isolated_checkout(ROOT, commit_sha, repo_path)

        semble_env = {
            "PATH": os.environ.get("PATH", ""),
            "TMPDIR": str(tmp_path),
            "HOME": str(tmp_path / "home"),
            "XDG_CONFIG_HOME": str(tmp_path / "config"),
            "XDG_CACHE_HOME": str(tmp_path / "cache"),
            "HF_HOME": str(args.hf_home),
            "HF_HUB_OFFLINE": "1",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for sub in ("home", "config", "cache"):
            (tmp_path / sub).mkdir(mode=0o700, parents=True, exist_ok=True)

        # Fresh isolated repo guarantees tix cache and semble index start 100% empty.
        print("Measuring cold queries...", file=sys.stderr, flush=True)
        _, _, tix_cold_ms = run_tix_query(tix_bin, DEV_QUERIES[0][1], repo_path)
        _, _, semble_cold_ms = run_semble_query(semble_bin, DEV_QUERIES[0][1], repo_path, semble_env)
        _, _, rg_cold_ms = run_rg_query(rg_bin, DEV_QUERIES[0][1], repo_path)

        def collect_split(queries: list[tuple[str, str, list[str], bool]], label: str) -> tuple[dict, list[dict]]:
            rows: list[dict] = []
            for r_idx in range(args.rounds):
                print(f"Warm {label} round {r_idx + 1}/{args.rounds}...", file=sys.stderr, flush=True)
                for cat, query, expected, is_neg in queries:
                    for tool in ("tix", "semble", "rg"):
                        if tool == "tix":
                            paths, nbytes, ms = run_tix_query(tix_bin, query, repo_path)
                        elif tool == "semble":
                            paths, nbytes, ms = run_semble_query(semble_bin, query, repo_path, semble_env)
                        else:
                            paths, nbytes, ms = run_rg_query(rg_bin, query, repo_path)
                        rows.append({
                            "tool": tool,
                            "category": cat,
                            "query": query,
                            "eval": evaluate_hits(expected, is_neg, paths),
                            "bytes": nbytes,
                            "elapsed_ms": ms,
                        })
            summary = {
                "tix": aggregate_tool([r for r in rows if r["tool"] == "tix"], tix_cold_ms),
                "semble": aggregate_tool([r for r in rows if r["tool"] == "semble"], semble_cold_ms),
                "rg": aggregate_tool([r for r in rows if r["tool"] == "rg"], rg_cold_ms),
            }
            return summary, rows

        dev_summary, dev_rows = collect_split(DEV_QUERIES, "dev")
        held_out_summary, _ = collect_split(HELD_OUT_QUERIES, "held_out")
        categories = aggregate_categories(dev_rows)

        # Measure telemetry-enabled overhead inside the isolated checkout (developer log untouched).
        tix_tel_start = perf_counter()
        subprocess.run(
            [str(tix_bin), "code", "search", "stat_source", "--limit", "5"],
            cwd=repo_path, capture_output=True, text=True, timeout=60, check=False,
        )
        telemetry_sample_ms = (perf_counter() - tix_tel_start) * 1000.0

        if args.skip_hosts:
            unified_hosts = {}
        else:
            print("Measuring unified search on SQLite and local workerd...", file=sys.stderr, flush=True)
            unified_hosts = run_unified_host_benchmarks(args.rounds, repo_path)

    run = {
        "commit_sha": commit_sha,
        "recorded_at_utc": recorded_at,
        "commands": {
            "tix": "tix code search <query> --limit 5 --no-telemetry",
            "semble": "semble search <query> . -k 5 --max-snippet-lines 10 --content code docs",
            "rg": "rg --sort path (-n --no-heading --max-count 1 --max-columns 240 + --files) --glob !docs/ontology/code/** --glob !target/** <query> . (top 5 unique files)",
        },
        "workload": {
            "tracked_files": tracked_files,
            "dev_queries": len(DEV_QUERIES),
            "held_out_queries": len(HELD_OUT_QUERIES),
            "unified_queries": len(UNIFIED_QUERIES),
            "warm_rounds": args.rounds,
            "ontology_modules_imported": len(ONTOLOGY_MODULES),
        },
        "dev": dev_summary,
        "held_out": held_out_summary,
        "categories": categories,
        "unified_hosts": unified_hosts,
        "notes": [
            "Ran inside an isolated clean git archive checkout with qa/code_search_comparative_benchmark.py, qa/test_code_search_comparative_benchmark.py, and docs/benchmarks/ removed before indexing.",
            "tix cache and semble index started 100% empty inside the isolated checkout; developer telemetry logs were untouched.",
            "Semble ran with isolated HOME/XDG dirs and offline HF_HOME cache (--content code docs).",
            "Token counts use the conservative ceil(bytes / 4) estimator on raw returned stdout/JSON bytes; Precision@5 deduplicates returned file paths across all tools.",
            f"Single telemetry-enabled tix code search sample wall time (isolated checkout): {telemetry_sample_ms:.1f} ms.",
            "SQLite and local workerd unified search imported 5 checked-in docs/ontology/specification/*.ttl modules into /spec/repository/ and verified identical hit ordering on every query.",
        ],
    }

    if args.update_published:
        if args.skip_hosts:
            raise RuntimeError("--update-published requires SQLite and local workerd unified host results")
        report = update_published_report(run, args.note, PUBLISHED_JSON, PUBLISHED_MD)
        print(f"Updated {PUBLISHED_JSON} and {PUBLISHED_MD} (history={len(report['history'])})")
    elif args.output:
        args.output.write_text(json.dumps(run, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        print(json.dumps(run, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
