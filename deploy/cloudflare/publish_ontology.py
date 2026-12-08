#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.10"
# dependencies = ["rdflib==7.4.0"]
# ///
"""Publish the reviewed repository graphs and verify their signed Turtle exports."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from rdflib import Graph
from rdflib.compare import isomorphic


def git(repo, *args):
    return subprocess.check_output(["git", "-C", repo, *args], text=True).strip()


def require_current_main(repo, revision):
    advertised = git(repo, "ls-remote", "--exit-code", "origin", "refs/heads/main")
    if advertised.split() != [revision, "refs/heads/main"]:
        raise ValueError("origin/main changed; retry at its current revision")


def reconcile(raw, export, upload, immutable):
    expected = Graph().parse(data=raw, format="turtle")

    def matches(data):
        return data is not None and isomorphic(expected, Graph().parse(data=data, format="turtle"))

    before = export()
    if matches(before):
        return "verified"
    if before is not None and immutable:
        raise ValueError("immutable history source contains a different graph")
    upload()
    if not matches(export()):
        raise ValueError("signed export does not match the reviewed graph")
    return "published"


def publish(args):
    repo = args.repo.resolve()
    revision = args.revision
    if not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("use the full reviewed main commit")
    require_current_main(repo, revision)
    cli = [args.tix, "--origin", args.origin, "--project", args.project]
    if args.profile:
        cli.extend(["--profile", args.profile])
    for name in ("history", "vocabulary", "specification"):
        path = "docs/ontology/" + name + ".ttl"
        raw = subprocess.check_output(["git", "-C", repo, "show", f"{revision}:{path}"])
        immutable = name == "history"
        destination = "/history/repository/" if immutable else "/spec/repository/"
        source = name
        if immutable:
            last_change = git(repo, "log", "--first-parent", "-1", "--format=%H", revision, "--", path)
            source = f"history-{last_change[:12]}"
        selector = json.dumps(dict(mode="import", destination=destination, source=source)).encode()

        def export():
            read = subprocess.run([*cli, "export", "turtle", "-"], input=selector, capture_output=True)
            if read.returncode == 0:
                return read.stdout
            if b"HTTP 404" in read.stderr and b'"error":"graph not found"' in read.stderr:
                return None
            sys.stderr.buffer.write(read.stderr)
            read.check_returncode()

        def upload():
            require_current_main(repo, revision)
            policy = "conflict_on_change" if immutable else "trust_import"
            subprocess.run([*cli, "import", "turtle", destination, source, "-", "--policy", policy,
                            "--operation", revision],
                           input=raw, stdout=subprocess.DEVNULL, check=True)

        result = reconcile(raw, export, upload, immutable)
        print(json.dumps(dict(revision=revision, source=source, destination=destination, result=result,
                              git_file_sha256=hashlib.sha256(raw).hexdigest())), flush=True)
    require_current_main(repo, revision)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=Path.cwd())
    parser.add_argument("--revision", required=True)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--project", required=True)
    parser.add_argument("--profile")
    parser.add_argument("--tix", default="tix")
    try:
        publish(parser.parse_args())
    except (ValueError, OSError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Ontology publication failed: {error}\n")
