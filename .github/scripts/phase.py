"""Prepare and validate one release for a completed phase."""
import json
import os
from pathlib import Path

from release import bump, checkpoint, git, merged_pulls, published_tags


def notes(repo, base):
    history = git("rev-list", "--first-parent", "--reverse", base).splitlines()
    prior, version = checkpoint(history, published_tags(repo), base)
    if not prior or prior == base:
        raise ValueError("expected work after a published stable release")
    previous = "v" + ".".join(map(str, version))
    messages = git("log", "--format=%B%x00", f"{prior}..{base}").split("\0")[:-1]
    tag = "v" + ".".join(map(str, bump(version, (m.lstrip("\n") for m in messages))))
    url = f"https://github.com/{repo}"
    lines = [f"# {tag}", "", f"[Changes since {previous}]({url}/compare/{previous}...{base})", ""]
    for row in git("log", "--first-parent", "--reverse", "--format=%H %s",
                   f"{prior}..{base}").splitlines():
        sha, _, title = row.partition(" ")
        lines.append(f"- [{sha[:8]}]({url}/commit/{sha}) {title}")
    return tag, "\n".join(lines) + "\n"


def validate(repo, base, tip, pull):
    tag, body = notes(repo, base)
    head = pull["head"]
    if (head["repo"]["full_name"] != repo or head["ref"] != f"release/{tag}"
            or "phase-release" not in {label["name"] for label in pull["labels"]}):
        raise ValueError("expected a same-repository release branch with the phase-release label")
    path = f"releases/{tag}.md"
    files = git("diff", "--no-renames", "--name-only", "-z", base, tip).split("\0")[:-1]
    if path not in files or any(f != path and not (
            f.startswith("docs/ontology/") and f.endswith(".ttl")) for f in files):
        raise ValueError("only release notes and ontology records can change")
    if git("show", f"{tip}:{path}") != body.rstrip("\n") or Path(path).read_bytes() != body.encode():
        raise ValueError("release notes are stale or edited")
    return tag, pull["number"]


def select(repo, base, tip):
    pulls = [p for p in merged_pulls(repo, tip, require_tip=True) if p["merge_commit_sha"] == tip]
    if len(pulls) != 1 or git("rev-parse", f"{tip}^1") != base:
        raise ValueError("expected one squash or merge on the current base")
    return validate(repo, base, tip, pulls[0])


def main():
    repo = os.environ["GITHUB_REPOSITORY"]
    tip = os.environ["GITHUB_SHA"]
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    if os.environ["GITHUB_EVENT_NAME"] == "workflow_dispatch":
        tag, body = notes(repo, tip)
        path = Path(f"releases/{tag}.md")
        path.parent.mkdir(exist_ok=True)
        path.write_text(body)
        outputs = {"tag": tag}
    elif "pull_request" in event:
        pull = event["pull_request"]
        validate(repo, pull["base"]["sha"], pull["head"]["sha"], pull)
        return
    else:
        tag, number = select(repo, event["before"], tip)
        outputs = {"tag": tag, "pull": number}
    with open(os.environ["GITHUB_OUTPUT"], "a") as out:
        for name, value in outputs.items():
            print(f"{name}={value}", file=out)


if __name__ == "__main__":
    main()
