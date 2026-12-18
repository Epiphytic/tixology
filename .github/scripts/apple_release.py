"""Pull the current official Tix release. Never accept Actions jobs or execute downloads."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile

REPO = "Epiphytic/tixology"
URL = "https://github.com/" + REPO
WORKFLOW = ".github/workflows/release.yml"
CERT = URL + "/" + WORKFLOW + "@refs/heads/main"
MAC = {"tix-aarch64-apple-darwin": "arm64", "tix-x86_64-apple-darwin": "x86_64"}
ORIGINALS = {*MAC, "tix-aarch64-unknown-linux-gnu", "tix-x86_64-unknown-linux-gnu", "tix-agent-turn.zip"}
ARCHIVE = "tix-macos-developer-id.zip"
PUBLISHER = 62965078
MARKER = "<!-- tixology-apple-attachment-v1 -->"
GH = "/opt/homebrew/bin/gh"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def run(*args, output=subprocess.PIPE):
    return subprocess.run(args, check=True, stdin=subprocess.DEVNULL, stdout=output,
                          cwd="/", timeout=180, env={"HOME": str(Path.home()), "PATH": "/usr/bin:/bin",
                          "GH_HOST": "github.com", "GH_PROMPT_DISABLED": "1",
                          "GH_NO_UPDATE_NOTIFIER": "1"}).stdout


def api(path):
    return json.loads(run(GH, "api", "--hostname", "github.com", "repos/" + REPO + "/" + path))


def latest():
    release = api("releases/latest")
    tag, sha = release["tag_name"], release["target_commitish"]
    require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag) and re.fullmatch("[a-f0-9]{40}", sha)
            and release["name"] == tag and release["draft"] is False and release["prerelease"] is False
            and release["author"]["id"] == 41898282 and release["author"].get("login") == "github-actions[bot]",
            "Expected the official stable release")
    target = api("git/ref/tags/" + tag)["object"]
    require(target["type"] == "commit" and target["sha"] == sha, "Unexpected tag target")
    comparison = api(f"compare/{sha}...main?per_page=1")
    require(comparison["status"] in ("ahead", "identical") and comparison["base_commit"]["sha"] == sha,
            "Release commit is outside main")
    links = re.findall(r"\[Verification results\]\(" + re.escape(URL) + r"/actions/runs/([1-9][0-9]*)\)", release["body"])
    require(len(links) == 1, "Expected one publication run")
    number = int(links[0])
    workflow = api(f"actions/runs/{number}")
    require(workflow["id"] == number and workflow["head_branch"] == "main" and workflow["event"] == "push"
            and workflow["head_sha"] == sha and workflow["path"] == WORKFLOW
            and workflow["status"] == "completed" and workflow["conclusion"] == "success"
            and all(workflow[k]["id"] == 1481722192 and workflow[k]["full_name"] == REPO
                    for k in ("repository", "head_repository")), "Unexpected publication workflow")
    jobs = api(f"actions/runs/{number}/jobs?filter=latest&per_page=100")["jobs"]
    require(any(j["name"] == "publish" and j["conclusion"] == "success"
                and any(s["name"] == "Publish attested release assets" and s["conclusion"] == "success"
                        for s in j["steps"]) for j in jobs), "Publication missing")
    assets = {a["name"]: a for a in release["assets"]}
    require(len(assets) == len(release["assets"]) and set(assets) - {ARCHIVE} == ORIGINALS
            and all(a["state"] == "uploaded" and type(a["id"]) is int and a["id"] > 0
                    and 0 < a["size"] <= 256 * 1024**2 and re.fullmatch("sha256:[0-9a-f]{64}", a["digest"])
                    for a in assets.values()), "Unexpected release inventory")
    if ARCHIVE in assets:
        require(assets[ARCHIVE]["uploader"]["id"] == PUBLISHER, "Unexpected Apple archive publisher")
    return dict(tag=tag, sha=sha, run=number, attempt=workflow["run_attempt"], release=release["id"],
                attach=MARKER in release["body"].splitlines(), assets={
                    name: {k: a[k] for k in ("name", "id", "digest", "size")} for name, a in assets.items()})


def download(asset, path):
    with path.open("xb") as out:
        run(GH, "api", "--hostname", "github.com", "-H", "Accept: application/octet-stream",
            f"repos/{REPO}/releases/assets/{asset['id']}", output=out)


def digest(path):
    with path.open("rb") as stream:
        return "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()


def trusted(result, asset, number, attempt):
    cert = result["signature"]["certificate"]
    link = re.fullmatch(re.escape(URL) + f"/actions/runs/{number}/attempts/([1-9][0-9]*)",
                        cert.get("runInvocationURI", ""))
    return bool(link and int(link[1]) <= attempt and cert.get("runnerEnvironment") == "self-hosted"
                and cert.get("sourceRepositoryIdentifier") == "1481722192"
                and cert.get("sourceRepositoryOwnerIdentifier") == "228616596"
                and cert.get("buildTrigger") == "push" and cert.get("buildConfigURI") == CERT
                and result["statement"]["subject"] == [
                    {"name": asset["name"], "digest": {"sha256": asset["digest"][7:]}}])


def attest(path, asset, release):
    results = json.loads(run(GH, "attestation", "verify", path, "--hostname", "github.com",
                             "--repo", REPO, "--cert-identity", CERT, "--cert-oidc-issuer",
                             "https://token.actions.githubusercontent.com", "--source-ref", "refs/heads/main",
                             "--source-digest", release["sha"], "--signer-digest", release["sha"], "--format", "json"))
    require(any(trusted(r["verificationResult"], asset, release["run"], release["attempt"]) for r in results),
            "Attestation did not identify this release build")


def check_arch(path):
    require(run("/usr/bin/lipo", "-archs", path).decode().strip() == MAC[path.name], "Wrong Mach-O architecture")


def sign(path, identity):
    run("/usr/bin/codesign", "--force", "--sign", identity, "--timestamp", "--options", "runtime",
        "--identifier", "org.epiphytic.tix", path)
    requirement = ('anchor apple generic and identifier "org.epiphytic.tix"'
                   ' and certificate 1[field.1.2.840.113635.100.6.2.6] exists'
                   ' and certificate leaf[field.1.2.840.113635.100.6.1.13] exists'
                   ' and certificate leaf = H"' + identity + '"')
    run("/usr/bin/codesign", "--verify", "--strict", "-R=" + requirement, path)


def process(root, identity):
    require(re.fullmatch("[0-9A-F]{40}", identity), "Expected a Developer ID Application fingerprint")
    release = latest()
    remote = release["assets"].pop(ARCHIVE, None)
    archive = root / ARCHIVE
    receipt = root / "receipt.json"
    saved = json.loads(receipt.read_bytes()) if receipt.exists() else None
    if saved and saved["release"] == release and saved["identity"] == identity and archive.exists():
        checksum = saved["digest"]
        require(digest(archive) == checksum, "Local Apple archive changed")
    else:
        require(not remote, "Existing Apple archive requires operator verification")
        checksum = prepare(root, release, identity, archive, receipt)
    if remote:
        require(remote["digest"] == checksum, "Remote Apple archive differs")
    elif release["attach"]:
        require(json.loads(run(GH, "api", "--hostname", "github.com", "user"))["id"] == PUBLISHER,
                "Unexpected publisher")
        require(latest() == release and digest(archive) == checksum, "Release changed before upload")
        run(GH, "api", f"https://uploads.github.com/repos/{REPO}/releases/{release['release']}/assets",
            "--method", "POST", "-H", "Content-Type: application/zip", "--input", archive, "-f", "name=" + ARCHIVE)
        updated = latest()
        attachment = updated["assets"].pop(ARCHIVE)
        require(updated == release and attachment["digest"] == checksum, "Apple attachment readback failed")
    return release["tag"] + " " + checksum


def prepare(root, release, identity, archive, receipt):
    with tempfile.TemporaryDirectory(dir=root) as work:
        for name in MAC:
            path = Path(work, name)
            asset = release["assets"][name]
            download(asset, path)
            require(digest(path) == asset["digest"] and path.stat().st_size == asset["size"], "Asset differs")
            attest(path, asset, release)
            check_arch(path)
        manifest = dict(tag=release["tag"], commit=release["sha"], run=release["run"], binaries={})
        for name in MAC:
            path = Path(work, name)
            require(latest() == release, "Release changed before signing")
            original = release["assets"][name]["digest"]
            require(digest(path) == original, "Asset changed after verification")
            path.chmod(0o755)
            sign(path, identity)
            manifest["binaries"][name] = {"original": original, "signed": digest(path)}
        staged = Path(work, ARCHIVE)
        with zipfile.ZipFile(staged, "x", zipfile.ZIP_DEFLATED) as z:
            for name in MAC:
                z.write(Path(work, name), name)
            z.writestr("manifest.json", json.dumps(manifest, sort_keys=True))
        checksum = digest(staged)
        require(latest() == release, "Release changed before publication")
        staged.replace(archive)
        record = Path(work, "receipt.json")
        record.write_text(json.dumps(dict(identity=identity, release=release, digest=checksum)))
        record.replace(receipt)
        return checksum



def guard(platform, argv, env):
    require(platform == "darwin" and len(argv) == 1 and "GITHUB_ACTIONS" not in env,
            "Run only as a local macOS service")


if __name__ == "__main__":
    os.umask(0o077)
    guard(sys.platform, sys.argv, os.environ)
    directory = Path(__file__).resolve().parent
    require(directory.stat().st_uid == os.getuid() and directory.stat().st_mode & 0o077 == 0,
            "Use a private installation directory")
    with (directory / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        print(process(directory, (directory / "fingerprint").read_text().strip()))
