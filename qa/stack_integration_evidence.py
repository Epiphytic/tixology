"""Verify the historical stack evidence or repeat the local default admission checks."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import tomllib

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / "qa/fixtures/stack-integration-evidence"
REPO = "Epiphytic/tixology"
PR79 = "1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8"
TREE79 = "720e8b5c45d3bae6278998ffbfa75d80b3da085b"
TEST_NAME = "default_host_refuses_new_workflow_pins_and_keeps_ordinary_admission"
TEST_COMMAND = ["cargo", "test", "--locked", "--manifest-path", "qa/Cargo.toml",
                "--test", "workflow_preview_default", TEST_NAME, "--", "--exact"]
READBACK = "fe82b2f22590ef55abcbe15b3787ebab074254554b20326a68038bbca2fa92d0"
SOURCE = "stack-pr79-qualified-evidence-0612e111"
HOST_LOGS = {
    "native": "108e4dc16d3ddd9ad8cf739d4d037e7a996399c5f7df6fd7c75b9dd1a8dae373",
    "worker": "09bf1ffbb125f40fc923f29d4b13066f9628f61a301add2b9ee1f61fa6045ca9",
}
HOST_BINARIES = {"native": "tixology-native", "worker": "index_bg.wasm"}
COORDINATOR = "f3fc72db49c0c0e51dc46fd6428e4f3d1a73c57466206c1c6c55b9b335eb0f91"
DEV_REVIEWER = "a08b302c454fdaf50c789c607e4dba988a2212aaf6596e5fdfdfab755da90c04"
REVIEW_GENERATION = "25e5fdd3dbf2e2e9140668b13cae9fb542e1db5fa2039f983645fbd12cfe4bb1"
MAIN_RELEASE_RUNS = {
    "47878968636/1", "47882382349/1", "47867404617/1", "47867404617/2",
    "47871283000/1", "47873668930/1", "47875666696/1",
}
PHASE_RECEIPTS = {
    "native": "feba833c7876422fbfef24a6dc4fba764942dc4b98f84cfcc901c23876bb5f45",
    "worker": "bc2efc7817552edf4ebc6941397842c5f157b56b94231408254dd172758e9ade",
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read_json(path):
    return json.loads(path.read_bytes())


def git(*args, checkout=ROOT):
    return subprocess.check_output(["git", "-C", checkout, *args])


def github(route):
    return json.loads(subprocess.check_output(
        ["gh", "api", "--paginate", "--slurp", f"repos/{REPO}/{route}"]
    ))


def github_job_log(job_id):
    return subprocess.check_output(["gh", "api", f"repos/{REPO}/actions/jobs/{job_id}/logs"])


def github_build_version(jobs):
    linux = [job for job in jobs if job["conclusion"] == "success"
             and job["name"].startswith("build (x86_64-unknown-linux-gnu,")]
    require(len(linux) == 1, "expected one successful Linux x86_64 build for version evidence")
    tags = re.findall(rb"^\S+[ \t]+TAG: (v[0-9]+\.[0-9]+\.[0-9]+)\r?$",
                      github_job_log(linux[0]["id"]), re.MULTILINE)
    require(len(tags) == 1, "expected one version in the Linux x86_64 build log")
    return tags[0].decode("ascii")


def github_tag_refs(version):
    ref = f"refs/tags/{version}"
    return [entry["ref"] for page in github(f"git/matching-refs/tags/{version}")
            for entry in page if entry["ref"] == ref]


def github_receipts(pulls, runs):
    """Keep only GitHub fields needed for the evidence."""
    result = {"pulls": {}, "runs": {}, "historical_tag_refs": {}}
    for number in pulls:
        pull, = github(f"pulls/{number}")
        head = pull["head"]["sha"]
        result["pulls"][number] = {
            "head": head, "base": pull["base"]["ref"], "merge": pull["merge_commit_sha"],
            "merged_at": pull["merged_at"],
            "paths": sorted(file["filename"] for page in github(f"pulls/{number}/files")
                            for file in page),
            "check_count": github(f"commits/{head}/check-runs?filter=all")[0]["total_count"],
            "status_count": github(f"commits/{head}/status")[0]["total_count"],
        }
    for key in runs:
        run_id, attempt = key.split("/")
        route = f"actions/runs/{run_id}/attempts/{attempt}"
        run, = github(route)
        jobs = [job for page in github(f"{route}/jobs") for job in page["jobs"]]
        result["runs"][key] = {
            **{field: run[field] for field in
               ("head_sha", "head_branch", "event", "path", "conclusion", "run_attempt")},
            "jobs": sorted(({"name": job["name"], "conclusion": job["conclusion"]}
                            for job in jobs), key=lambda job: job["name"]),
        }
        if "version" in runs[key]:
            result["runs"][key]["version"] = github_build_version(jobs)
    for version in sorted({pin["version"] for pin in runs.values() if "version" in pin}):
        result["historical_tag_refs"][version] = github_tag_refs(version)
    return result


def release_checks_paths(workflow):
    import yaml

    # BaseLoader preserves the GitHub key "on" as text.
    config = yaml.load(workflow, Loader=yaml.BaseLoader)
    trigger = config["on"]["pull_request"]
    require(config["name"] == "Release checks" and trigger["branches"] == ["main"]
            and "paths-ignore" not in trigger, "unexpected Release checks trigger")
    return trigger["paths"]


def matching_paths(rules, paths):
    # This is the glob subset in the two pinned workflow blobs.
    patterns = []
    for rule in rules:
        require(re.fullmatch(r"[\w./*-]+", rule) and ("**" not in rule or
                (rule.endswith("/**") and "***" not in rule and rule.count("**") == 1)),
                f"unsupported Release checks path rule {rule!r}")
        pattern = re.escape(rule).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
        patterns.append(re.compile(pattern))
    return sorted(path for path in paths if any(rule.fullmatch(path) for rule in patterns))


def release_jobs(jobs, *, historical):
    expected = {"select": "success", "publish": "skipped"}
    if historical:
        expected.update({"build " + target: conclusion for target, conclusion in (
            ("x86_64-unknown-linux-gnu", "success"),
            ("aarch64-unknown-linux-gnu", "failure"),
            ("x86_64-apple-darwin", "failure"),
            ("aarch64-apple-darwin", "failure"),
        )})
    else:
        expected["build"] = "skipped"
    actual = {re.sub(r"^build \(([^,]+),.*\)$", r"build \1", job["name"]): job["conclusion"]
              for job in jobs}
    require(len(jobs) == len(expected) and actual == expected, f"unexpected release jobs: {actual}")
    return actual


def check_historical_versions(pins, receipts):
    versions = set()
    for key, pin in pins["runs"].items():
        if "version" in pin:
            version = pin["version"]
            require(receipts["runs"][key].get("version") == version,
                    f"historical run {key}: expected version {version}")
            versions.add(version)
    refs = receipts["historical_tag_refs"]
    require(set(refs) == versions, "historical tag lookup set differs from version pins")
    for version in sorted(versions):
        require(refs[version] == [], f"{version}: unexpected exact tag ref")


def check_github(pins, receipts):
    require(set(pins["runs"]) == MAIN_RELEASE_RUNS, "unexpected main release run set")
    check_historical_versions(pins, receipts)
    for number, pin in pins["pulls"].items():
        pull = receipts["pulls"][number]
        head, merge, base = (pin[field] for field in ("head", "merge", "first_parent"))
        require({field: pull[field] for field in ("head", "merge", "merged_at")} ==
                {field: pin[field] for field in ("head", "merge", "merged_at")}
                and pull["base"] == "main", f"PR {number} identity")
        require(git("show", "-s", "--format=%P", merge).decode().split() == [base, head],
                f"PR {number} merge parents")
        require(git("rev-parse", f"{head}^{{tree}}") == git("rev-parse", f"{merge}^{{tree}}"),
                f"PR {number} tree changed at merge")
        git("merge-base", "--is-ancestor", merge, pins["artifact_base"])
        paths = sorted(git("diff", "--name-only", "-z", base, merge).decode().rstrip("\0").split("\0"))
        require(paths == pull["paths"] and len(paths) == pin["path_count"], f"PR {number} path set")
        workflow_path = ".github/workflows/release-checks.yml"
        workflow = git("show", f"{base}:{workflow_path}")
        require(workflow == git("show", f"{head}:{workflow_path}"), f"PR {number} workflow changed")
        rules = release_checks_paths(workflow)
        require(len(rules) == 20 and not matching_paths(rules, paths), f"PR {number} Release checks path match")
        require(pull["check_count"] == pull["status_count"] == 0, f"PR {number} head checks/statuses")
        print(f"PR {number}: {head} -> {merge}; {len(paths)} paths, 0 Release checks matches, 0 check runs/statuses")

    for key, pin in pins["runs"].items():
        run = receipts["runs"][key]
        historical = pin["pr"] not in (78, 79)
        require(historical == ("version" in pin), f"unexpected version pin for main run {key}")
        require(run["head_sha"] == pin["sha"] and run["head_branch"] == "main"
                and run["event"] == "push" and run["path"] == ".github/workflows/release.yml"
                and run["run_attempt"] == int(key.split("/")[1])
                and run["conclusion"] == ("failure" if historical else "success"),
                f"unexpected main release run {key}")
        jobs = release_jobs(run["jobs"], historical=historical)
        version = f" {pin['version']} (tag absent)" if historical else ""
        print(f"Main #{pin['pr']} run {key} {pin['sha']}{version}: {run['conclusion']}; {jobs}")


def check_review(provenance):
    review = provenance["retained_review_readback"]
    hold = provenance["hold_readback"]
    require(review["readiness_sequence"] == 697 and review["artifact_head"] == PR79
            and review["disposition"]["decision"] == "changes_requested"
            and review["consumed_at"] is None, "retained service review does not match")
    require(review.get("generation") == REVIEW_GENERATION and review.get("revision") == 2,
            "retained service review does not match the original generation and revision")
    require(hold["state"] == "held" and hold["supported"] is True
            and hold["generation"] == review["generation"] and hold["revision"] == review["revision"],
            "hold does not match the retained service review")
    for sequence in (831, 838):
        rows = [row for row in provenance["comment_readbacks"] if row["sequence"] == sequence]
        require(len(rows) == 1 and rows[0].get("owner") == COORDINATOR
                and rows[0].get("kind") == "comment", f"comment {sequence}: wrong signer or kind")


def check_export(export, approval):
    require(digest(export) == READBACK, "signed DEV readback digest mismatch")
    edit, = approval["change"]["edits"]
    revision, = approval["resulting_revisions"]
    require(approval["id"] == "e8e051efdc89b3d28b8ba46f4a7e0546ccbcce4cea0db2587e62cc7614a49274"
            and approval["outcome"] == "approved"
            and revision == {"destination": "/spec/repository/", "source": SOURCE, "version": 1}
            and edit["destination"] == revision["destination"] and edit["source"] == SOURCE,
            "unexpected approved DEV source")
    require(approval.get("proposer") == COORDINATOR and approval.get("reviewer") == DEV_REVIEWER,
            "DEV approval is not independent or does not match the recorded signers")
    # Both retained serializations contain one complete ground triple per line.
    require(edit["content"].encode() == export and len(set(export.splitlines())) == 27,
            "readback differs from approved graph")
    return 27


def check_test_result(log):
    require(f"test {TEST_NAME} ... ok".encode() in log and
            b"test result: ok. 1 passed; 0 failed; 0 ignored" in log,
            "expected one passing test")


def check_host(host, receipt, log, *, canonical=False):
    require(receipt["sha"] == PR79 and receipt["tree"] == TREE79 and receipt["clean_tree"] is True,
            f"{host}: wrong or dirty checkout")
    require(receipt["host"] == host and receipt["argv"] == TEST_COMMAND and receipt["exit"] == 0
            and receipt["started_unix"] <= receipt["ended_unix"], f"{host}: test receipt")
    check_test_result(log)
    require(digest(log) == receipt["log_sha256"], f"{host}: log digest")
    if canonical:
        require(receipt["log_sha256"] == HOST_LOGS[host], f"{host}: canonical log digest")
    binaries = receipt["binary_sha256"]
    require(isinstance(binaries, dict) and set(binaries) == {HOST_BINARIES[host]}
            and re.fullmatch(r"[0-9a-f]{64}", binaries[HOST_BINARIES[host]]),
            f"{host}: artifact digest")


def check_transcripts(reviews, archive):
    for number in ("78", "79"):
        review = reviews[number]
        source = Path(review["source"])
        require(source.name == str(source), f"PR {number}: expected an archive filename")
        with (archive / source).open("rb") as transcript:
            actual = hashlib.file_digest(transcript, "sha256").hexdigest()
        require(actual == review["sha256"], f"PR {number}: archived transcript digest mismatch")
    return 2


def verify(github_live, dev_readback, transcripts):
    pins = read_json(EVIDENCE / "pins.json")
    receipts = read_json(EVIDENCE / "github.json")
    if github_live:
        current = github_receipts(pins["pulls"], pins["runs"])
        check_github(pins, current)
        require(current == receipts, "GitHub readback differs from retained receipts")
    else:
        check_github(pins, receipts)
    check_review(read_json(EVIDENCE / "tix-provenance.json"))
    if transcripts:
        count = check_transcripts(read_json(EVIDENCE / "local-code-reviews.json"), transcripts)
        print(f"PR 78 and 79: {count} archived transcript SHA-256 digests match")
    export = (dev_readback or EVIDENCE / "dev-readback.ttl").read_bytes()
    count = check_export(export, read_json(EVIDENCE / "dev-approval.json"))
    print(f"DEV {SOURCE} v1: {count} approved triples; SHA-256 {READBACK}")
    for host in HOST_LOGS:
        receipt = read_json(EVIDENCE / f"default-{host}.json")
        check_host(host, receipt, (EVIDENCE / f"default-{host}.log").read_bytes(), canonical=True)
        phase = (EVIDENCE / f"phase-{host}.json").read_bytes()
        require(digest(phase) == PHASE_RECEIPTS[host], f"{host}: signed phase-wake receipt digest")
        fixture = git("show", f"{PR79}:qa/workflow_builder_direct_wake_preview.py")
        run = json.loads(phase)
        require(run["reviewed_head"] == PR79 and run["exit"] == 0
                and run["fixture_sha256"] == digest(fixture), f"{host}: phase-wake provenance")
        print(f"{host}: default admission 1 passed; signed opt-in phase-wake receipt verified")


def local_environment(ambient, scratch):
    env = {name: ambient[name] for name in ("PATH", "HOME", "LANG", "CARGO_HOME", "RUSTUP_HOME")
           if name in ambient}
    env.update(CARGO_TARGET_DIR=str(scratch / "target"), XDG_CONFIG_HOME=str(scratch / "config"),
               XDG_STATE_HOME=str(scratch / "state"), XDG_CACHE_HOME=str(scratch / "cache"),
               npm_config_cache=str(scratch / "npm"))
    return env


def worker_build_command(config):
    command = tomllib.loads(config)["build"]["command"].split()
    require(command == ["worker-build", "--release", "--locked"], "unexpected default Workerd build")
    return command


def host_receipt(host, start, end, binary, log):
    return {"host": host, "sha": PR79, "tree": TREE79,
            "argv": TEST_COMMAND, "exit": 0, "started_unix": start,
            "ended_unix": end, "log_sha256": digest(log),
            "binary_sha256": {HOST_BINARIES[host]: digest(binary.read_bytes())},
            "clean_tree": True}


def write_host_receipt(output, receipt, log):
    host = receipt["host"]
    check_host(host, receipt, log)
    with (output / f"default-{host}.log").open("xb") as file:
        file.write(log)
    with (output / f"default-{host}.json").open("x", encoding="utf-8") as file:
        file.write(json.dumps(receipt, indent=2) + "\n")


def verify_host_receipts(output):
    for host in HOST_BINARIES:
        check_host(host, read_json(output / f"default-{host}.json"),
                   (output / f"default-{host}.log").read_bytes())
        print(f"{host}: fresh default admission receipt and log verified")


def repeat_default_hosts(checkout, output):
    checkout = checkout.resolve()
    require(git("rev-parse", "HEAD", "HEAD^{tree}", checkout=checkout).decode().split()
            == [PR79, TREE79], "use a detached checkout of the exact PR 79 head")
    require(not git("status", "--porcelain", checkout=checkout), "checkout is dirty")
    if output:
        output = output.resolve()
        output.mkdir()
    sys.path.insert(0, str(checkout / "qa"))
    from run import native, worker

    os.chdir(checkout)
    # Pass toolchain settings and discard inherited service credentials.
    with tempfile.TemporaryDirectory(prefix="stack-default-") as directory:
        scratch = Path(directory)
        env = local_environment(os.environ, scratch)
        os.environ.clear()
        os.environ.update(env)
        results = []
        for host, binary in ((native, scratch / "target/debug/tixology-native"),
                             (worker, checkout / "crates/worker/build/index_bg.wasm")):
            require(not binary.exists(), f"remove stale local build output {binary} or use a fresh checkout")
            state = scratch / host.__name__
            state.mkdir()
            start = time.time()
            if host is worker:
                # A clean release build can exceed the harness's local startup timeout.
                worker_root = checkout / "crates/worker"
                command = worker_build_command((worker_root / "wrangler.toml").read_text())
                subprocess.run(command, cwd=worker_root, check=True)
            with host(str(state), workflow_role_preview=False) as url:
                require(url.startswith("http://127.0.0.1:"), "expected a local test host")
                log = subprocess.check_output(TEST_COMMAND, stderr=subprocess.STDOUT,
                                              env={**os.environ, "TIXOLOGY_TEST_URL": url})
                check_test_result(log)
                end = time.time()
            require(not git("status", "--porcelain", checkout=checkout), "test changed the checkout")
            results.append((host_receipt(host.__name__, start, end, binary, log), log))
        require(not git("status", "--porcelain", checkout=checkout), "test changed the checkout")
        for receipt, log in results:
            if output:
                write_host_receipt(output, receipt, log)
            else:
                print(log.decode())
            print(json.dumps(receipt), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--github", action="store_true", help="compare with GitHub using read-only API requests")
    mode.add_argument("--default-hosts", type=Path, metavar="CHECKOUT", help="repeat both local tests")
    mode.add_argument("--verify-host-receipts", type=Path, metavar="DIR", help="verify both fresh receipt/log pairs")
    parser.add_argument("--host-receipts", type=Path, metavar="DIR", help="save fresh host receipts and logs in a new directory")
    parser.add_argument("--dev-readback", type=Path, help="verify a separately obtained signed DEV export")
    parser.add_argument("--transcripts", type=Path, metavar="DIR", help="check the SHA-256 of both private archived transcripts")
    args = parser.parse_args()
    if args.host_receipts and not args.default_hosts:
        parser.error("--host-receipts requires --default-hosts")
    if (args.default_hosts or args.verify_host_receipts) and (args.dev_readback or args.transcripts):
        parser.error("--dev-readback and --transcripts apply to packet verification")
    try:
        if args.default_hosts:
            repeat_default_hosts(args.default_hosts, args.host_receipts)
        elif args.verify_host_receipts:
            verify_host_receipts(args.verify_host_receipts)
        else:
            verify(args.github, args.dev_readback, args.transcripts)
    except subprocess.CalledProcessError as error:
        if error.output:
            print(error.output.decode(errors="replace"), file=sys.stderr)
        parser.exit(1, f"{error}\n")
    except (ValueError, OSError, KeyError, RuntimeError) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
