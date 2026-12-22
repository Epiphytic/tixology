"""Prepare or verify a CI profile without executing project code."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import tempfile
import unicodedata


def require(condition):
    if not condition:
        raise ValueError("invalid or unapproved CI profile")


def parse(text):
    def unique(pairs):
        require(len(dict(pairs)) == len(pairs))
        return dict(pairs)
    return json.loads(text, object_pairs_hook=unique)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def digest(data):
    return sha256(data).hexdigest()


def matches(pattern, text):
    return isinstance(text, str) and re.fullmatch(pattern, text)


def relative(root, name):
    require(matches(r"[a-zA-Z0-9_./-]{1,256}", name))
    for part in name.split("/"):
        require(part not in ("", ".", ".."))
        root = root / part
        require(not root.is_symlink())
    return root


def render(root, spec):
    require(type(spec) is dict and set(spec) == {
        "version", "image", "platform", "tools", "inputs", "fixtures", "checks", "fetch_refs"})
    require(type(spec["version"]) is int and spec["version"] == 1)
    require(matches(r"(?:[a-z0-9.-]+:[1-9][0-9]{0,4}/)?[a-z0-9]+(?:[._/-][a-z0-9]+)*@sha256:[0-9a-f]{64}", spec["image"]))
    require(spec["platform"] in ("linux/amd64", "linux/arm64"))
    tools = spec["tools"]
    require(isinstance(tools, dict) and tools)
    for tool, version in tools.items():
        require(tool.lower() not in {"bash", "sh", "zsh", "fish", "dash", "ash", "ksh", "env",
                                     "busybox", "pwsh", "powershell", "cmd", "sudo", "xargs"})
        require(matches(r"[a-zA-Z0-9_.-]+", tool) and matches(r"[0-9]+(?:\.[0-9]+){1,3}", version))
    policy = dict(network="none", cpus=2, memory_mib=4096, pids=256, clock="source-date-epoch",
                  env=dict(LANG="C", LC_ALL="C", TZ="UTC", SOURCE_DATE_EPOCH="0", PYTHONHASHSEED="0"),
                  seed=0, fetch_refs=spec["fetch_refs"], test_refs=[])
    for key in ("inputs", "fixtures", "fetch_refs"):
        values = spec[key]
        require(isinstance(values, list) and all(isinstance(x, str) for x in values)
                and len(values) == len(set(values)))
    require(all(matches(r"[a-z][a-z0-9.-]{0,63}", ref) for ref in policy["fetch_refs"]))
    require(spec["inputs"])
    plan = dict(spec)
    del plan["fetch_refs"]
    for key in ("inputs", "fixtures"):
        plan[key] = {}
        for name in spec[key]:
            path = relative(root, name)
            require(path.is_file() and not any(
                part.lower().startswith((".env", ".ssh", ".aws", ".gnupg", ".netrc", ".npmrc"))
                or part.lower() in {"credentials", "credentials.json", "auth.json", "id_rsa", "id_ed25519"}
                or part.lower().endswith((".key", ".pem", ".p12")) for part in name.split("/")))
            with path.open("rb") as stream:
                h = sha256()
                for block in iter(lambda: stream.read(65536), b""):
                    h.update(block)
                plan[key][name] = dict(sha256=h.hexdigest(), executable=bool(path.stat().st_mode & 0o111))
    checks = spec["checks"]
    require(isinstance(checks, list) and 1 <= len(checks) <= 32)
    ids = set()
    for check in checks:
        require(type(check) is dict and set(check) == {"check_id", "version", "argv", "cwd", "timeout"})
        for key in ("check_id", "version"):
            require(matches(r"[A-Za-z0-9._/-]{1,128}", check[key]))
        require(check["check_id"] not in ids)
        ids.add(check["check_id"])
        args = check["argv"]
        require(isinstance(args, list) and 1 <= len(args) <= 32
                and all(matches(r"[^\x00-\x1f]{1,256}", x) for x in args) and args[0] in tools)
        for arg in args:
            require(all(not unicodedata.category(c).startswith("C") for c in arg))
            require(not re.search(r"(?i)(?<![a-z0-9])(?:gh[pousr]_|github_pat_|\bsk-|AKIA)[a-z0-9_-]{16,}"
                                  r"|://[^/\s]*@|(?:^|[-?&])(?:access|refresh|auth|id)token=|^--?(?:access|refresh|auth|id)token$|Bearer\s+|(?:^|[-_])(?:password|passwd|token|secret|api[_-]?key)="
                                  r"|^--?(?:[\w-]*[-_])?(?:password|passwd|token|secret|api[_-]?key)$", arg))
        require(type(check["timeout"]) is int and 1 <= check["timeout"] <= 3600)
        require(check["cwd"] == "." or relative(root, check["cwd"]).is_dir())
    lock = dict(plan=plan, policy=policy, plan_sha256=digest(encode(plan)),
                policy_sha256=digest(encode(policy)))
    container = dict(image=plan["image"], remoteUser="ci", containerUser="ci",
                     workspaceMount="type=volume,target=/workspace", workspaceFolder="/workspace", updateRemoteUserUID=False,
                     runArgs=["--platform="+plan["platform"], "--network=none", "--cap-drop=ALL",
                              "--security-opt=no-new-privileges", "--cpus=2", "--memory=4096m",
                              "--pids-limit=256"], containerEnv=policy["env"])
    files = {"ci.lock.json": encode(lock), "devcontainer.json": encode(container),
             "source.json": encode(spec)}
    return files, digest(encode({name: digest(data) for name, data in files.items()}))


def publish(out, files):
    if out.exists() or out.is_symlink():
        raise FileExistsError(out)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        stage = Path(tmp) / "profile"
        stage.mkdir()
        for name, data in files.items():
            (stage / name).write_bytes(data)
        stage.rename(out)


def verify(out, files, actual, approved):
    require(actual == approved and not out.is_symlink() and out.is_dir())
    require({p.name for p in out.iterdir()} == set(files))
    for name, data in files.items():
        path = relative(out, name)
        require(path.is_file() and path.read_bytes() == data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("out", type=Path)
    parser.add_argument("--approved", help="verify against an independently authorized profile digest")
    args = parser.parse_args()
    try:
        require(not args.source.is_symlink() and args.source.is_file())
        files, actual = render(Path.cwd(), parse(args.source.read_text(encoding="utf8")))
        if args.approved is None:
            publish(args.out, files)
        else:
            verify(args.out, files, actual, args.approved)
        print(actual)
    except (ValueError, OSError, RecursionError):
        parser.error("invalid input, existing output or unapproved profile")


if __name__ == "__main__":
    main()
