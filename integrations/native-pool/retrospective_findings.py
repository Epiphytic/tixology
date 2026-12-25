"""Preview or publish validated retrospective evidence with a dedicated Tix writer."""

import argparse
from collections import defaultdict
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import retrospective_history as history
import retrospective_review as review

MARK = "[tix-retrospective]"
TERMS = dict(
    help="help|documentation|docs",
    syntax="syntax|argument|flag|option",
    steps="steps|workflow",
    human="approval|prompt|keychain",
    tokens="token|verbosity",
    retry="retry|retries|failures",
)
CHECK = dict(
    help="Help includes a runnable example, arguments and defaults.",
    syntax="Invalid input reports the correct invocation and a working example.",
    steps="One invocation completes the workflow and safely resumes after interruption.",
    human="A second authorized attempt needs no prompt. Expired authority requires approval.",
    tokens="Default output is bounded and full evidence remains retrievable.",
    retry="The first failure identifies the prerequisite and the next valid action.",
)


def require(condition):
    if not condition:
        raise ValueError("Invalid evidence, scope or capture response")


def snapshot(scope, read, key):
    with closing(sqlite3.connect(":memory:")) as db:
        for _ in range(10):
            data = history.scan(db, scope, key, read, pages=20)
            if not any(g.endswith(":more_pages") for g in data["gaps"]):
                return data
    raise ValueError("Incomplete source history")


def catalog(read, parent, text=None):
    node = read("show", parent, "--json")
    path = node["path"]
    require(
        node["id"] == parent
        and path.startswith("/task/")
        and path.endswith("/" + parent + "/")
    )
    items = {}
    cursors = set()
    cursor = None
    total = None
    while True:
        page = read(
            "list",
            "--path",
            path,
            "--include-completed",
            "--json",
            "--limit",
            "100",
            *(["--text", text] if text else []),
            *(["--cursor", cursor] if cursor else []),
        )
        if total is None:
            total = page["total"]
        require(total == page["total"])
        for item in page["items"]:
            require(item["path"].startswith(path) and item["id"] not in items)
            items[item["id"]] = item
        cursor = page["next_cursor"]
        if cursor is None:
            require(len(items) == total)
            return items
        require(cursor and cursor not in cursors)
        cursors.add(cursor)


def collect(batches):
    problems = defaultdict(dict)
    for batch in batches:
        require(re.fullmatch("[a-f0-9]{64}", batch["batch"]))
        for row in batch["report"]["findings"]:
            op, category = row["operation"], row["category"]
            require(
                op in history.OPERATIONS | {"harness", "tix"}
                and category in review.FIX
                and row["cause"] == "harness"
                and not row["competing"]
                and row["evidence"]
            )
            refs = problems[op, category]
            for e in row["evidence"]:
                key = e["task"], e["ref"], e["role"]
                level = review.LEVELS.index(row["confidence"])
                refs[key] = max(
                    refs.get(key, (level, batch["batch"])), (level, batch["batch"])
                )
    return problems


def process(
    batches,
    parent,
    read,
    load,
    *,
    apply=False,
    confidence="medium",
    minimum=2,
    policy=None,
):
    require(1 <= minimum <= 50)
    problems = collect([batches] if isinstance(batches, dict) else batches)
    items = catalog(read, parent)
    sources = {task for refs in problems.values() for task, _, _ in refs}
    require(len(sources) <= 50 and sources <= items.keys())
    data = []
    for task in sorted(sources):
        if items[task]["title"].startswith(MARK):
            continue
        s = load(task)
        require(
            s["task"] == task
            and set(s["gaps"])
            <= {
                "workflow:no_pin",
                "detached:missing_time",
                "detached:current_only",
                "revision:unavailable",
            }
        )
        data.append(s)
    groups, gaps = review.candidates(data)
    plans = []
    for (op, category), refs in sorted(problems.items()):
        refs = {
            k: v for k, v in refs.items() if not items[k[0]]["title"].startswith(MARK)
        }
        key = op + "/" + category
        rule = (policy or {}).get(key, {})
        require(
            isinstance(rule, dict)
            and set(rule)
            in (set(), {"distinct"}, {"reject"}, {"target"}, {"target", "fixed_at_us"})
        )
        if "distinct" in rule:
            require(rule["distinct"] is True)
        if "target" in rule:
            require(rule["target"] in items)
        if "reject" in rule:
            require(isinstance(rule["reject"], str) and rule["reject"].strip())
            plans.append(dict(problem=key, action="rejected", reason=rule["reject"]))
            continue
        group = op, category, ()
        rows = [r for r in groups.get(group, []) if (r[0], r[1]["ref"], r[2]) in refs]
        require(len(rows) == len(refs))
        level = min((value[0] for value in refs.values()), default=-1)
        if (
            level < review.LEVELS.index(confidence)
            or len({r[0] for r in rows}) < minimum
        ):
            plans.append(dict(problem=key, action="below-threshold"))
            continue
        plans.append(
            plan(read, items, parent, key, rule, group, rows, refs, gaps, minimum)
        )
    for p in plans:
        if "args" in p:
            args = p.pop("args")
            if apply:
                receipt = read(*args)
                require(receipt["mode"] == p["mode"] and receipt["id"] == p["id"])
                p["applied"] = True
    return plans


def attached(read, target, identity):
    cursor = 0
    while True:
        page = read("comments", target, *(["--after", str(cursor)] if cursor else []))
        for event in page["updates"]:
            comment = event.get("comment") or ""
            if (
                comment.startswith(MARK)
                and f"Observation set {identity}" in comment.splitlines()
            ):
                return True
        if page["next_cursor"] is None:
            return False
        require(page["next_cursor"] > cursor)
        cursor = page["next_cursor"]


def plan(read, items, parent, key, rule, group, rows, refs, gaps, minimum):
    op, category, _ = group
    base = f"{MARK} Improve tix {op} {category}"
    title = base
    target = rule.get("target")
    previous = None
    if target:
        require(target in items)
        if "fixed_at_us" in rule and items[target]["status"] not in (
            "completed",
            "resolved",
        ):
            return dict(problem=key, action="review", matches=[target])
        if items[target]["status"] in ("completed", "resolved"):
            if "fixed_at_us" not in rule:
                return dict(problem=key, action="review", matches=[target])
            cutoff = history.number(rule["fixed_at_us"])
            rows = [r for r in rows if history.number(r[1]["time_us"]) > cutoff]
            if not rows:
                return dict(problem=key, action="historical", matches=[target])
            if len({r[0] for r in rows}) < minimum or (
                category == "retry"
                and len({r[0] for r in rows if r[2] == "repeat"}) < minimum
            ):
                return dict(problem=key, action="review", matches=[target])
            previous = target
            target = None
            title += f" after {previous}"
    exact = [i for i, v in items.items() if v["title"] == title]
    if not target:
        possible = {
            i
            for i, v in items.items()
            if re.search(r"\b" + op + r"\b", v["title"], re.I)
            and re.search(TERMS[category], v["title"], re.I)
        }
        for match, item in catalog(read, parent, "tix " + op).items():
            require(match in items and items[match]["path"] == item["path"])
            node = read("show", match, "--json")
            require(node["path"] == item["path"])
            description = node["document"].get("description") or ""
            if re.search(r"\b" + op + r"\b", description, re.I) and re.search(
                TERMS[category], description, re.I
            ):
                possible.add(match)
        possible.discard(previous)
        if rule.get("distinct"):
            possible.clear()
        if len(exact) == 1 and not possible.difference(exact):
            target = exact[0]
        elif possible or exact:
            return dict(
                problem=key, action="review", matches=sorted(possible.union(exact))
            )
    if target and items[target]["status"] in ("completed", "resolved"):
        return dict(problem=key, action="review", matches=[target])
    row = review.summarize(group, rows, gaps)
    observations = sorted(e["ref"] for task, e, _ in rows)
    batches = sorted({refs[task, e["ref"], role][1] for task, e, role in rows})
    identity = history.digest([key, sorted((task, e["ref"]) for task, e, _ in rows)])
    if target:
        existing = read("show", target, "--json")
        require(existing["id"] == target and existing["path"] == items[target]["path"])
        if f"Observation set {identity}" in (
            existing["document"].get("description") or ""
        ) or attached(read, target, identity):
            return dict(problem=key, action="recorded", id=target)
    body = "\n".join(
        [
            f"Observation set {identity}",
            "Review batches " + ", ".join(batches),
            "Source observations " + ", ".join(observations),
            f"Impact: {category} friction across {row['tickets']} tickets.",
            "Baseline "
            + json.dumps(
                {
                    k: row[k]
                    for k in (
                        "tickets",
                        "attempts",
                        "avoidable_ms",
                        "excess_tokens",
                        "versions",
                        "missing",
                    )
                },
                sort_keys=True,
            ),
            f"Reproduce: open the private review batches, match {key} and replay the recorded workflow on the affected version in a disposable workspace.",
            "Proposed change: " + review.FIX[category],
            "Acceptance: "
            + CHECK[category]
            + " Add a regression test and compare against the baseline.",
        ]
    )
    require(len(body.encode()) + len(title) + 2 <= 16384)
    mode = "attach" if target else "create"
    capture = history.digest(
        [parent, key, previous, target, identity if target else None]
    )
    args = [
        "add",
        title,
        "--attach" if target else "--parent",
        target or parent,
        "--description",
        body,
        "--idempotency-key",
        "retro-" + capture,
    ]
    preview = read(*args, "--dry-run")
    require(preview["mode"] == mode and (not target or preview["id"] == target))
    duplicate = preview.get("duplicates") or {}
    if duplicate.get("blocked_by_policy") or (duplicate.get("matches") and not rule):
        return dict(problem=key, action="review", duplicates=duplicate)
    return dict(
        problem=key,
        action="regression" if previous and not target else mode,
        mode=mode,
        id=preview["id"],
        description=body,
        args=args,
        applied=False,
    )


def private(path):
    info = path.lstat()
    require(
        path.is_file()
        and not path.is_symlink()
        and info.st_uid == os.getuid()
        and not info.st_mode & 0o077
    )
    return json.loads(path.read_text())


def client(profile, signer):
    scope = dict(
        origin="https://tix.dev.epiphytic.org",
        project="tixology",
        public_key=signer,
    )
    require(
        re.fullmatch("[0-9a-f]{64}", signer)
        and re.fullmatch("[a-z0-9][a-z0-9_-]{0,31}", profile)
    )
    env = {
        k: os.environ[k]
        for k in ("HOME", "USER", "PATH", "LANG", "TMPDIR")
        if k in os.environ
    }
    command = [
        "tix",
        "--profile",
        profile,
        "--origin",
        scope["origin"],
        "--project",
        scope["project"],
    ]

    def check():
        selected = history.cli("context", command=command, env=env)["environment"]
        require(
            (selected["origin"], selected["project"], selected["principal"])
            == (scope["origin"], scope["project"], scope["public_key"])
        )

    def read(*parts):
        if parts[0] == "add":
            check()
        return history.cli(*parts, command=command, env=env)

    check()
    return scope, read


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--parent", required=True)
    parser.add_argument("--profile", required=True)
    parser.add_argument(
        "--signer", required=True, help="Pinned public key of the scoped writer"
    )
    parser.add_argument("--confidence", choices=review.LEVELS, default="medium")
    parser.add_argument(
        "--minimum", type=int, default=2, help="Distinct source tickets"
    )
    parser.add_argument(
        "--policy",
        type=Path,
        help="Private operator decisions keyed by operation/category",
    )
    parser.add_argument(
        "--apply", action="store_true", help="Commit after a successful preview"
    )
    parser.add_argument("batches", type=Path, nargs="+")
    args = parser.parse_args()
    scope, read = client(args.profile, args.signer)
    batches = []
    for path in args.batches:
        batch = private(path)
        require(path.name == "batch-" + batch["batch"] + ".json")
        batches.append(batch)
    result = process(
        batches,
        args.parent,
        read,
        lambda task: snapshot(scope, read, task),
        confidence=args.confidence,
        minimum=args.minimum,
        apply=args.apply,
        policy=private(args.policy) if args.policy else {},
    )
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
