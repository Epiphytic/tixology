"""Read scoped ticket history. Persist only cursor positions and allowlisted evidence."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
from contextlib import closing


class Gap(Exception):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def cli(*args, command=("tix",), env=None, timeout=30):
    try:
        response = subprocess.run([*command, *args], capture_output=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        raise Gap("read_failed") from None
    if response.returncode:
        if b"HTTP 410" in response.stderr:
            raise Gap("archived")
        if re.search(rb"HTTP (403|404)", response.stderr):
            raise Gap("unavailable")
        raise Gap("read_failed")
    return json.loads(response.stdout)


def number(value):
    if type(value) is not int or not 0 <= value <= 2**63-1:
        raise Gap("invalid_number")
    return value


def label(value, allowed):
    return value if isinstance(value, str) and value in allowed.split() else "other"


OPERATIONS = set("actions approvals claim comments complete credentials graph history list phase "
                 "read ready release review session show status workflow why".split())
SIGNALS = {
    "syntax": r"wrong (?:cli )?syntax|unexpected argument|unknown flag|rejects --",
    "help": r"incomplete (?:help|docs)|missing (?:help|documentation)|descriptions blank|undocumented",
    "steps": r"redundant steps|unnecessary steps|multiple steps|too many steps",
    "human": r"avoidable human intervention|repeated (?:keychain |approval )?prompts|unnecessary approval",
    "tokens": r"excess (?:token use|tokens)|wasted tokens",
    "complexity": r"task complexity|complex task|complex migration",
    "operator": r"operator (?:mistake|error)|my typo|one.off typo",
    "outage": r"provider outage|rate limit|service unavailable|quota exhausted",
}


def friction(text, *, command=False):
    """Project only fixed labels and bounded numeric measurements."""
    text = text[:16384].lower()
    if not command and re.match(r"\[tix-retrospective\] improve tix [^\n]+\n\nobservation set [a-f0-9]{64}\nreview batches [a-f0-9]{64}", text):
        return {}
    pattern = r"tix(?:ology)?\s+([a-z_-]+|\[redacted\])"
    fields = {}
    if command:
        match = re.match(r"\s*" + pattern, text)
        if match:
            fields["operation"] = match[1] if match[1] in OPERATIONS else "tix"
        return fields
    correction = re.match(r"correction to #([0-9]{1,15})\b", text)
    if correction:
        return dict(signals=["correction"], corrects=digest(["comments", int(correction[1])]))
    text = re.sub(r'\x60{3}.*?\x60{3}|"[^"]*"', " ", text, flags=re.S)
    sentences = [part for part in re.split(r"\.(?!\d)|[!?\n;]", text)
                 if not re.search(r"\b(no|not|without|never|correction)\b", part)]
    signals = [name for name, pattern in SIGNALS.items()
               if any(re.search(pattern, part) for part in sentences)]
    if signals:
        fields["signals"] = signals
        evidence = [part for part in sentences if any(re.search(SIGNALS[k], part) for k in signals)]
        operations = {op for part in evidence for op in re.findall(r"\b" + pattern, part)}
        fields["operation"] = next(iter(operations)) if len(operations) == 1 and operations <= OPERATIONS else "harness"
        version = re.search(r"\btix(?:ology)?\s+v?(\d{1,5}\.\d{1,5}\.\d{1,5})\b", text)
        if version:
            fields["version"] = version[1]
        tokens = re.search(r"(?<![\w,.])([0-9]{1,3}(?:,[0-9]{3}){1,2}|[0-9]{1,9}) (?:excess|wasted) tokens\b", "\n".join(evidence))
        if tokens and "tokens" in signals:
            fields["excess_tokens"] = int(tokens[1].replace(",", ""))
    return fields


def scan(db, scope, task, fetch=cli, pages=2):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,127}", task) or not 1 <= pages <= 20:
        raise ValueError("invalid selection")
    key = digest([scope["origin"], scope["project"], scope["public_key"], task])
    db.execute("CREATE TABLE IF NOT EXISTS evidence(scope TEXT, ref TEXT, body TEXT, PRIMARY KEY(scope,ref))")
    db.execute("CREATE TABLE IF NOT EXISTS progress(scope TEXT, source TEXT, cursor, PRIMARY KEY(scope,source))")
    db.execute("CREATE TABLE IF NOT EXISTS missing(scope TEXT, reason TEXT, PRIMARY KEY(scope,reason))")
    db.execute("CREATE TABLE IF NOT EXISTS extractor(scope TEXT PRIMARY KEY, version INTEGER)")
    gaps = set()

    def persistent_gap(reason):
        db.execute("INSERT OR IGNORE INTO missing VALUES (?,?)", (key, reason))
        gaps.add(reason)

    def status():
        value = fetch("status", task)
        if value["id"] != task:
            raise Gap("wrong_ticket")
        return value

    def emit(source, identity, kind, at, *, revision=None, attempt=None, outcome=None, **fields):
        ref = digest([source, identity])
        body = dict(source=source, ref=ref, kind=kind, time_us=number(at),
                    revision=revision, attempt=attempt, outcome=outcome)
        if source in ("actions", "comments"):
            body.update(extractor=2, **fields)
        encoded = json.dumps(body, sort_keys=True)
        previous = db.execute("SELECT body FROM evidence WHERE scope=? AND ref=?", (key, ref)).fetchone()
        if previous and json.loads(previous[0]).get("extractor") != body.get("extractor"):
            db.execute("UPDATE evidence SET body=? WHERE scope=? AND ref=?", (encoded, key, ref))
        elif previous and json.loads(previous[0]) != body:
            persistent_gap(source + ":conflicting_duplicate")
        else:
            db.execute("INSERT OR IGNORE INTO evidence VALUES (?,?,?)", (key, ref, encoded))

    def page(source):
        actions = source == "actions"
        row = db.execute("SELECT cursor FROM progress WHERE scope=? AND source=?", (key, source)).fetchone()
        cursor = row[0] if row else None
        seen = {cursor}
        for _ in range(pages):
            args = ["actions", "list", task, "--limit", "100"] if actions else ["comments", task]
            if cursor is not None:
                args.extend(["--after", str(cursor)])
            try:
                data = fetch(*args)
            except Gap as error:
                if actions and cursor and str(error) == "archived":
                    persistent_gap("actions:archived")
                    db.execute("DELETE FROM progress WHERE scope=? AND source=?", (key, source))
                    cursor = None
                    seen.clear()
                    continue
                raise
            for item in data["actions" if actions else "updates"]:
                if actions:
                    binding = item["binding"]
                    if binding["task"] != task or binding["project"] != scope["project"]:
                        raise Gap("wrong_ticket")
                    run = binding["run_id"]
                    kind = label(item["type"], "run_start run_end command_execution git_command git_ref_update file_batch coverage_gap")
                    if kind in ("coverage_gap", "other"):
                        persistent_gap("actions:" + kind)
                    payload = item["payload"]
                    code = payload.get("exit_code")
                    outcome = ("success" if code == 0 else "failed") if type(code) is int else label(
                        payload.get("outcome"), "success failure interrupted unknown failed completed cancelled abandoned recovered timeout")
                    fields = {}
                    at = number(item["observed_at"])*1000000
                    if kind == "command_execution":
                        fields = friction(payload.get("command", ""), command=True)
                        if payload.get("signal") is not None:
                            outcome = "failed"
                        if payload.get("completed_at_ms") is not None:
                            at = number(payload["completed_at_ms"])*1000
                        if payload.get("duration_ms") is not None:
                            fields["duration_ms"] = number(payload["duration_ms"])
                    emit(source, [run, item["event_id"]], kind, at, **fields,
                         attempt=digest(run), outcome=outcome)
                else:
                    if item["task_id"] != task:
                        raise Gap("wrong_ticket")
                    claim = item.get("claim_id") if item["kind"] == "turn_update" else None
                    emit(source, number(item["sequence"]), label(item["kind"], "turn_update comment"),
                         number(item["recorded_at"])*1000000, attempt=digest(claim) if claim else None,
                         **friction(item.get("comment") or ""), outcome=label(item.get("state"), "failed abandoned recovered blocked completed cancelled"))
            new = data["next_cursor"] if actions else data["cursor"]
            more = data["has_more"] if actions else data["next_cursor"] is not None
            if new is not None:
                if actions:
                    if not isinstance(new, str) or not re.fullmatch("[a-f0-9]{32}", new):
                        raise Gap("invalid_cursor")
                elif number(new) < (cursor or 0):
                    raise Gap("invalid_cursor")
                db.execute("INSERT OR REPLACE INTO progress VALUES (?,?,?)", (key, source, new))
            if not more:
                return
            if new is None or new in seen:
                raise Gap("stalled")
            seen.add(new)
            cursor = new
        gaps.add(source + ":more_pages")

    def workflow():
        data = fetch("workflow", "status", task)
        if data["id"] != task:
            raise Gap("wrong_ticket")
        if data.get("workflow") is None:
            gaps.add("workflow:no_pin")
            return
        for group in ("attempts", "attempt_receipts", "review_receipts", "receipts"):
            if group not in data:
                gaps.add(group + ":unavailable")
            for row in data.get(group, []):
                if row["task_id"] != task:
                    raise Gap("wrong_ticket")
                transition = row.get("transition", "").split("#")[-1]
                kind = "enrollment" if group == "attempts" else label(transition,
                    "submit-transition enroll-transition accept-phase-transition approve-ontology-transition "
                    "approve-technical-with-gate-transition approve-tix-transition request-approval-transition "
                    "approve-task-transition reject-task-transition "
                    "approve-technical-transition request-ontology-changes-transition request-technical-changes-transition")
                if kind == "other":
                    gaps.add(group + ":unknown_transition")
                emit(group, row.get("event_id") or row["enrollment_event"], kind,
                     row.get("recorded_at", row.get("opened_at")), revision=number(row["work_revision"]),
                     attempt=number(row["attempt"]) if "attempt" in row else None)

    def completion():
        current = fetch("why", task)
        if current["id"] != task:
            raise Gap("wrong_ticket")
        revision = number(current["work_revision"])
        record = fetch("request", "GET", f"/tasks/{task}/revision/{revision}")
        if record["task"]["id"] != task or record["revision"] != revision:
            raise Gap("wrong_revision")
        witness = record.get("completion")
        if witness:
            emit("revision", revision, "completed", number(witness["completed_at"])*1000000,
                 revision=revision, attempt=digest(witness["generation"]) if witness.get("generation") else None)
        elif before["status"] == "completed":
            gaps.add("revision:no_witness")

    try:
        with db:
            db.execute("BEGIN IMMEDIATE")
            before = status()
            if db.execute("SELECT version FROM extractor WHERE scope=?", (key,)).fetchone() != (2,):
                db.execute("DELETE FROM progress WHERE scope=?", (key,))
                db.execute("INSERT OR REPLACE INTO extractor VALUES (?,2)", (key,))
            gaps.update(r[0] for r in db.execute("SELECT reason FROM missing WHERE scope=?", (key,)))
            review = fetch("review", "inspect", task)
            if review["task_id"] != task:
                raise Gap("wrong_ticket")
            detached = None
            if review["state"] is not None:
                gaps.update(("detached:missing_time", "detached:current_only"))
                detached = dict(state=label(review["state"],
                                "awaiting_review reviewing held accepted requeued retired completed"),
                                revision=number(review["revision"]), attempt=digest(review["generation"]),
                                ref=digest(review["handoff_operation_id"]))
            for source, read in (("actions", lambda: page("actions")), ("comments", lambda: page("comments")),
                                 ("workflow", workflow), ("revision", completion)):
                try:
                    read()
                except Gap as error:
                    if source == "revision" and str(error) == "unavailable":
                        gaps.add("revision:unavailable")
                    elif str(error) == "stalled":
                        gaps.add(source + ":stalled")
                    else:
                        raise Gap(source + ":" + str(error)) from None
            if status() != before:
                raise Gap("status_changed")
            if fetch is cli and cli("credentials", "workspace") != scope:
                raise Gap("workspace_changed")
            events = [json.loads(row[0]) for row in db.execute(
                "SELECT body FROM evidence WHERE scope=? ORDER BY ref", (key,))]
            if any(e["source"] in ("actions", "comments") and e.get("extractor") != 2 for e in events):
                gaps.add("history:unenriched")
            if "revision:unavailable" in gaps:
                events = [e for e in events if e["source"] != "revision"]
    except Gap as error:
        return dict(task=task, gaps=[str(error)], events=[])
    return dict(task=task, status=label(before["status"],
                "open blocked claimed deferred awaiting-review reviewing held accepted completed resolved"),
                detached=detached, gaps=sorted(gaps), events=sorted(events, key=lambda e: (e["time_us"], e["ref"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--pages", type=int, choices=range(1, 21), default=2)
    parser.add_argument("tickets", nargs="+")
    args = parser.parse_args()
    if len(args.tickets) > 50:
        parser.error("select at most 50 tickets per batch")
    os.umask(0o077)
    args.state.mkdir(mode=0o700, exist_ok=True)
    info = args.state.lstat()
    if args.state.is_symlink() or info.st_uid != os.getuid() or info.st_mode & 0o077:
        parser.error("use a private state directory")
    with (args.state/"reader.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        scope = cli("credentials", "workspace")
        with closing(sqlite3.connect(args.state/"history.sqlite")) as db:
            for ticket in dict.fromkeys(args.tickets):
                result = scan(db, scope, ticket, pages=args.pages)
                print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    try:
        main()
    except (Gap, OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
        raise SystemExit("History read interrupted. Retry with the same workspace and state directory.") from None
