# /// script
# requires-python = ">=3.11"
# dependencies = ["cryptography==46.0.7"]
# ///
"""Offline release approval. Only the reconstructed envelope may leave staging."""
import argparse
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ASSETS = ("tix-agent-turn.zip", "tix-aarch64-apple-darwin", "tix-x86_64-apple-darwin",
          "tix-aarch64-unknown-linux-gnu", "tix-x86_64-unknown-linux-gnu")
REPO_RE = re.compile(r"[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9_.-]*")
LIMIT = 256 * 1024**2


def require(ok):
    if not ok:
        raise ValueError()


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def restricted(info):
    require(info.st_uid == os.getuid() and not info.st_mode & 0o077)


def trusted_parents(path):
    for index, parent in enumerate(path.absolute().parents):
        info = parent.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid in (0, os.getuid()))
        if info.st_mode & 0o022:
            require(index > 0 and info.st_uid == 0 and info.st_mode & stat.S_ISVTX)


def trust_key(path):
    trusted_parents(path)
    info = path.lstat()
    require(info.st_uid in (0, os.getuid()) and not info.st_mode & 0o022)
    return read(path, 32)


def read(path, limit, *, private=False, hash_only=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and 0 < info.st_size <= limit)
        if private:
            restricted(info)
        value = hashlib.file_digest(stream, "sha256").hexdigest() if hash_only else stream.read(limit + 1)
        after = os.fstat(fd)
        require((after.st_size, after.st_ctime_ns) == (info.st_size, info.st_ctime_ns))
        return value


def statement(tag, commit, assets, repository="Epiphytic/tixology"):
    require(re.fullmatch(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", tag))
    require(re.fullmatch("[0-9a-f]{40}", commit))
    require(isinstance(repository, str) and REPO_RE.fullmatch(repository))
    require(not assets.is_symlink() and set(assets.iterdir()) == {assets / n for n in ASSETS})
    return dict(type="tix-release-approval-v1", repository=repository,
                tag=tag, commit=commit,
                sha256={n: read(assets / n, LIMIT, hash_only=True) for n in ASSETS})


def verify(data, expected, pin):
    # Rebuild every public byte except the signature. Even duplicate JSON keys,
    # certificate chains and encoded extension fields change this comparison.
    signature = json.loads(data)["signature"]
    require(isinstance(signature, str) and re.fullmatch("[0-9a-f]{128}", signature))
    require(data == encode(dict(statement=expected, signature=signature)))
    Ed25519PublicKey.from_public_bytes(pin).verify(bytes.fromhex(signature), encode(expected))


def write_new(path, data):
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def sync(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def record(archive, tag, data):
    # Reserve one immutable mapping per release. Never replace a conflicting retry.
    path = archive / (tag + ".audit")
    fd = os.open(archive, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        if not path.is_symlink() and not path.exists():
            with tempfile.TemporaryDirectory(dir=archive) as tmp:
                staged = Path(tmp) / "audit"
                write_new(staged, data)
                staged.rename(path)
        require(read(path, 4096, private=True) == data)
        os.fsync(fd)
    finally:
        os.close(fd)


def inspect(folder, expected, pin):
    require(not folder.is_symlink())
    path = folder / "statement.json"
    require(list(folder.iterdir()) == [path])
    data = read(path, 4096)
    verify(data, expected, pin)
    return data


def export(args, expected, pin):
    archive = args.archive
    require(archive.is_dir() and not archive.is_symlink())
    restricted(archive.stat())
    trusted_parents(archive)
    trusted_parents(args.key)
    trusted_parents(args.out)
    issuer = trust_key(args.issuer)
    require(len(pin) == 32 and pin != issuer)
    approval = read(archive / "approval.sig", 64, private=True)
    attested = dict(type="tix-private-export-v1", role="organization-release",
                    original_sha256=read(archive / "original", LIMIT, private=True, hash_only=True),
                    release_key_sha256=digest(pin), statement=expected)
    Ed25519PublicKey.from_public_bytes(issuer).verify(approval, encode(attested))

    key = Ed25519PrivateKey.from_private_bytes(read(args.key, 32, private=True))
    require(key.public_key().public_bytes_raw() == pin)
    data = encode(dict(statement=expected, signature=key.sign(encode(expected)).hex()))
    verify(data, expected, pin)
    record(archive, args.tag, encode(dict(authorization=attested, approval_sha256=digest(approval),
                                         issuer_sha256=digest(issuer), public_sha256=digest(data))))
    out = args.out
    if not out.exists() or not any(out.iterdir()):
        with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
            stage = Path(tmp) / "public"
            stage.mkdir()
            write_new(stage / "statement.json", data)
            require(inspect(stage, expected, pin) == data)
            sync(stage)
            stage.rename(out)
    require(inspect(out, expected, pin) == data)
    sync(out.parent)


class PrivateParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse normally echoes rejected arguments into CI logs.
        raise ValueError()


def main():
    os.umask(0o077)
    parser = PrivateParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("mode", choices=("export", "verify"))
    parser.add_argument("tag")
    parser.add_argument("commit")
    for name in ("assets", "pin", "out"):
        parser.add_argument(name, type=Path)
    for name in ("archive", "issuer", "key"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--repository", default="Epiphytic/tixology")
    args = parser.parse_args()
    expected = statement(args.tag, args.commit, args.assets, repository=args.repository)
    pin = trust_key(args.pin)
    require(not args.out.is_symlink())
    if args.mode == "verify":
        inspect(args.out, expected, pin)
    else:
        for path in (args.archive, args.assets):
            require(not args.out.resolve().is_relative_to(path.resolve()))
            require(not path.resolve().is_relative_to(args.out.resolve()))
        export(args, expected, pin)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Release statement withheld.")
