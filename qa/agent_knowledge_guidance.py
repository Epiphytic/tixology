"""Run the agent-turn knowledge skill's examples against a signed local project."""

import argparse
import json
import os
from pathlib import Path
import shlex
import subprocess
from tempfile import TemporaryDirectory
from time import perf_counter

from agent_knowledge_cli import relay
from run import ROOT, native, suite_worker


SKILL = ROOT / "integrations/agent-turn/skills/tix-knowledge/SKILL.md"
PROJECT = "ak13-guidance"
FILE = "src/output.rs"
REVISION = "a" * 40
EVIDENCE = f"https://github.com/example/project/blob/{REVISION}/{FILE}#L2-L4"
DECISION = "urn:tixology:repo:display-decision"
ATTEMPT = "urn:tixology:repo:display-attempt"
PRIOR = "Clearing the display queue did not restore output."


def examples(path):
    """Read one shell example per heading, without evaluating it as shell code."""
    commands = {}
    heading, block = "", None
    for line in path.read_text(encoding="utf-8").splitlines():
        if block is not None:
            if line != "```":
                block.append(line)
                continue
            words = shlex.split("\n".join(block).replace("\\\n", " "))
            assert words and words[0] == "tix" and heading not in commands, (heading, words)
            commands[heading] = words[1:]
            block = None
        elif line == "```sh":
            block = []
        elif line.startswith("#"):
            heading = line.lstrip("# ")
    assert block is None, "unclosed shell block"
    return commands


def exercise(cli, origin, state, proxy, commands):
    env = {"PATH": os.environ["PATH"], "HOME": str(state), "XDG_CONFIG_HOME": str(state / "config"),
           "XDG_STATE_HOME": str(state / "state"), "TIXOLOGY_ORIGIN": origin, "TIXOLOGY_PROJECT": PROJECT}

    def invoke(args, *, actor=2, data=None, code=0, extra_env=None, cwd=None):
        run = subprocess.run([cli, *args], cwd=cwd or state, capture_output=True, text=True,
                             env={**env, "TIXOLOGY_SECRET_KEY": f"{actor:064x}", **(extra_env or {})},
                             input=json.dumps(data) if data is not None else None, timeout=45)
        assert run.returncode == code, (args, run.returncode, run.stdout, run.stderr)
        if code:
            assert not run.stdout, run
            return run.stderr
        return run.stdout

    def send(method, route, data=None, **options):
        extra = ["--json", "-"] if data is not None else []
        return json.loads(invoke(["request", method, route, *extra], actor=1, data=data, **options))

    used = set()

    def example(heading, **options):
        used.add(heading)
        return invoke(commands[heading], **options)

    invoke(["bootstrap"], actor=1)
    for id, path, title in (
        ("display", "/task/output/display/", "Missing display"),
        ("hidden", "/task/restricted/hidden/", "Missing display private fixture"),
    ):
        send("POST", "/nodes", {"id": id, "path": path, "title": title})
    send("POST", "/tasks/display/comment", {"comment": PRIOR})
    send("POST", "/imports", {
        "destination": "/spec/output/", "source": "implementation", "format": "turtle", "content": f"""
@prefix tx: <urn:tixology:repo:> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
tx:display a tx:Capability ; tx:component "display" ; tx:file "{FILE}" ;
    rdfs:label "Restore display output" .
<{ATTEMPT}> a tx:Attempt ; tx:affects tx:display ; tx:workItem "display" ;
    tx:errorSignature "Display: E023" ; tx:evidence <{EVIDENCE}> ; rdfs:label "Clear the queue" .
<{DECISION}> a tx:Decision ; tx:affects tx:display ;
    tx:evidence <{EVIDENCE}> ; rdfs:label "Keep the queue on restart" .
""",
    })
    def grant(name, actor, branch, actions):
        pubkey = invoke(["pubkey"], actor=actor).strip()
        tree = branch.split("/")[1]
        send("POST", "/grants", {"id": name, "parent_id": f"root-{tree}", "branch": branch,
                                 "recipient": pubkey, "actions": actions})

    for permission in (
        ("suggestor", 2, "/task/output/", ["read", "suggest"]),
        ("reviewer", 3, "/task/output/", ["read", "approve"]),
        ("read-other", 4, "/task/restricted/", ["read"]),
        ("spec-reader", 2, "/spec/output/", ["read"]),
    ):
        grant(*permission)
    send("POST", "/memory/prior-display", {
        "body": PRIOR, "confidence": "observation", "evidence": ["test:prior-display"],
        "scope": {"tickets": ["display"], "files": [FILE], "components": ["display"]},
        "lifetime": {"kind": "ttl", "seconds": 3600},
    })

    def snapshot():
        return (
            invoke(["read", "display"], actor=1),
            invoke(["comments", "display"], actor=1),
            send("GET", "/memory/prior-display"),
        )

    before = snapshot()
    proxy.routes.clear()
    local_code = example("Search local code and specifications", cwd=ROOT)
    assert local_code.strip(), local_code
    assert not proxy.routes, proxy.routes
    queries = {
        "Search server ontologies and project history": ("Restore display output",),
        "Unfamiliar behavior": ("Restore display output", "test:prior-display"),
        "Recurring failure": (ATTEMPT, EVIDENCE),
        "Past attempts": (PRIOR, ATTEMPT),
        "Decisions": (DECISION, EVIDENCE),
        "File history": (ATTEMPT, EVIDENCE),
        "Text lookup": ("Missing display",),
        "Read one result": (DECISION, "Keep the queue on restart"),
    }
    started = perf_counter()
    for heading, expected in queries.items():
        output = example(heading)
        assert all(value in output for value in expected), (heading, output)
        assert "private fixture" not in output, (heading, output)
    print(f"guided_queries={len(queries)} elapsed_ms={(perf_counter() - started) * 1000:.2f}")
    readonly = {("POST", f"/projects/{PROJECT}/{route}") for route in ("search", "imports/rdf-neighborhood")}
    assert len(proxy.routes) == len(queries), proxy.routes
    assert all(request in readonly and code == 200 for request, code in proxy.routes), proxy.routes

    empty = "No readable results matched."
    assert empty in example("Unfamiliar behavior", actor=4)
    assert empty in example("File history", actor=4)
    assert "404" in example("Read one result", actor=4, code=1)
    missing_error = [*commands["Recurring failure"]]
    missing_error[missing_error.index("--error-signature") + 1] = "E023"
    assert empty in invoke(missing_error)
    assert "no current turn binding" in invoke(["knowledge", "--current-ticket"], code=2)
    assert snapshot() == before

    permissions = example("Check learning permissions")
    assert "--suggest --ticket display" in permissions and "--publish" not in permissions
    assert "tix learn approve ID" not in permissions
    assert "tix learn approve ID" in example("Check learning permissions", actor=3)

    published = commands["Publish with write permission"]
    assert "403" in example("Publish with write permission", code=1)
    assert "404" in invoke(["learn", "read", published[2]], actor=1, code=1)
    receipt = example("Save a memory suggestion")
    assert receipt.strip() == "display-check · suggested", receipt
    pending = json.loads(example("Verify the suggestion"))
    assert pending["scope"]["tickets"] == ["display"] and pending["scope"]["files"] == [FILE], pending
    assert pending["lifetime"] == {"kind": "ttl", "seconds": 86400}, pending
    assert pending["disposition"] == "suggested" and pending["evidence"] == ["test:display-check"], pending
    assert example("Save a memory suggestion") == receipt
    conflict = [*commands["Save a memory suggestion"]]
    conflict[3] = "The display is still blank."
    assert "409" in invoke(conflict, code=1)
    assert "404" in invoke(["learn", "read", pending["id"]], actor=1, code=1)
    grant("author-approve", 2, "/task/output/", ["approve"])
    assert "tix learn approve ID" in example("Check learning permissions")
    assert "403" in example("Approve as the independent reviewer", code=1)
    assert json.loads(example("Verify the suggestion")) == pending
    assert snapshot() == before
    assert "published" in example("Approve as the independent reviewer", actor=3)
    saved = send("GET", f"/memory/{pending['id']}")
    assert saved["body"] == pending["body"] and saved["evidence"] == pending["evidence"]
    assert saved["disposition"] == "published" and saved["review"]["actor"] == invoke(["pubkey"], actor=3).strip()
    assert saved["expires_at"] == pending["expires_at"]
    assert "published" in example("Publish with write permission", actor=1)
    committed = json.loads(example("Verify published memory"))
    assert committed["id"] == published[2] and committed["body"] == published[3]
    assert committed["lifetime"] == {"kind": "ticket", "ticket": "display"}
    assert snapshot() == before
    assert used == set(commands), (used, commands.keys())
    print("Signed Markdown examples, authorization, and unchanged records verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", choices=("native", "workerd"), required=True)
    parser.add_argument("--cli", type=Path)
    parser.add_argument("--native", type=Path)
    parser.add_argument("--worker-config", type=Path)
    args = parser.parse_args()
    commands = examples(SKILL)
    cli = args.cli
    if cli is None:
        build = subprocess.run(["cargo", "build", "--locked", "--manifest-path", ROOT / "crates/cli/Cargo.toml",
                                "--bin", "tixology", "--message-format=json"], check=True, stdout=subprocess.PIPE)
        [cli] = [Path(item["executable"]) for item in map(json.loads, build.stdout.splitlines())
                 if item.get("executable") and item["target"]["name"] == "tixology"]
    with TemporaryDirectory(prefix="ak13-guidance-") as directory, relay() as (proxy, origin):
        root = Path(directory)
        host = (native(root / "server", executable=args.native, advertised_origin=origin) if args.host == "native"
                else suite_worker()(root / "server", config=args.worker_config, advertised_origin=origin))
        with host as proxy.upstream:
            exercise(cli.resolve(), origin, root, proxy, commands)


if __name__ == "__main__":
    main()
