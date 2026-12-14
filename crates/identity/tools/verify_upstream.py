#!/usr/bin/env python3
"""Check a local GitHub attestation with gh and report its exact evidence binding."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from urllib.parse import urlsplit

ARTIFACT_LIMIT = 1024 * 1024 * 1024
BUNDLE_LIMIT = 4 * 1024 * 1024
ROOT_LIMIT = 1024 * 1024
OUTPUT_LIMIT = 16 * 1024 * 1024
TIMEOUT = 60
STATEMENT_V1 = "https://in-toto.io/Statement/v1"


def lower_hex(value, lengths, label):
    if len(value) not in lengths or not re.fullmatch(r"[0-9a-f]+", value):
        raise ValueError(f"invalid {label}")


def exact_https(value, label):
    if not value or len(value) > 2048 or any(ord(c) < 33 or ord(c) == 127 for c in value):
        raise ValueError(f"invalid {label}")
    url = urlsplit(value)
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise ValueError(f"invalid {label}")


def snapshot(source, destination, limit, label):
    """Hash the same byte stream that is passed to the verifier."""
    digest = sha256()
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(source, flags), "rb") as reader:
        info = os.fstat(reader.fileno())
        if not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit:
            raise ValueError(f"invalid {label} file or size")
        total = 0
        with destination.open("xb") as writer:
            while chunk := reader.read(1024 * 1024):
                total += len(chunk)
                if total > limit:
                    raise ValueError(f"{label} size limit exceeded")
                digest.update(chunk)
                writer.write(chunk)
        after = os.fstat(reader.fileno())
        if (total, after.st_size, after.st_mtime_ns, after.st_ctime_ns) != (
            info.st_size, info.st_size, info.st_mtime_ns, info.st_ctime_ns
        ):
            raise ValueError(f"{label} changed while reading")
    return digest.hexdigest()


def require_subject(results, subject_name, digest, predicate):
    if not isinstance(results, list):
        raise ValueError("invalid upstream verification response")
    for result in results:
        if not isinstance(result, dict):
            raise ValueError("invalid upstream verification response")
        verification = result.get("verificationResult")
        if not isinstance(verification, dict) or not isinstance(verification.get("statement"), dict):
            raise ValueError("invalid upstream verification response")
        statement = verification["statement"]
        if statement.get("_type") != STATEMENT_V1 or statement.get("predicateType") != predicate:
            continue
        subjects = statement.get("subject")
        if not isinstance(subjects, list):
            raise ValueError("invalid upstream subject list")
        named = [subject for subject in subjects if isinstance(subject, dict) and subject.get("name") == subject_name]
        if len(named) == 1 and isinstance(named[0].get("digest"), dict) and named[0]["digest"].get("sha256") == digest:
            return
    raise ValueError("no verified upstream statement matches the exact subject name, SHA-256 and predicate")


def verify(args):
    lower_hex(args.sha256, (64,), "artifact SHA-256")
    lower_hex(args.trusted_root_sha256, (64,), "trusted root SHA-256")
    lower_hex(args.source_digest, (40, 64), "source digest")
    for label in ("cert_identity", "issuer", "predicate_type"):
        exact_https(getattr(args, label), label.replace("_", " "))
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.repo) or len(args.repo) > 200:
        raise ValueError("invalid GitHub repository")
    if not args.source_ref.startswith("refs/") or len(args.source_ref) > 512 or any(ord(c) < 33 or ord(c) == 127 for c in args.source_ref):
        raise ValueError("invalid source ref")
    if not 0 < len(args.subject_name.encode()) <= 1024 or any(ord(c) < 32 or ord(c) == 127 for c in args.subject_name):
        raise ValueError("invalid subject name")

    gh = shutil.which("gh")
    if gh is None:
        raise ValueError("GitHub CLI (gh) is required")
    with TemporaryDirectory(prefix="tix-upstream-") as directory:
        work = Path(directory)
        artifact_path, bundle_path, root_path = (work / name for name in ("artifact", "bundle.jsonl", "trusted_root.jsonl"))
        artifact_digest = snapshot(args.artifact, artifact_path, ARTIFACT_LIMIT, "artifact")
        if artifact_digest != args.sha256:
            raise ValueError("artifact SHA-256 mismatch")
        root_digest = snapshot(args.trusted_root, root_path, ROOT_LIMIT, "trusted root")
        if root_digest != args.trusted_root_sha256:
            raise ValueError("trusted root SHA-256 mismatch")
        bundle_digest = snapshot(args.bundle, bundle_path, BUNDLE_LIMIT, "bundle")
        command = [
            str(Path(gh).resolve()), "attestation", "verify", str(artifact_path),
            "--bundle", str(bundle_path), "--custom-trusted-root", str(root_path),
            "--repo", args.repo, "--cert-identity", args.cert_identity,
            "--cert-oidc-issuer", args.issuer, "--predicate-type", args.predicate_type,
            "--source-ref", args.source_ref, "--source-digest", args.source_digest,
            "--digest-alg", "sha256", "--format", "json",
        ]
        clean = {
            "HOME": directory,
            "XDG_CONFIG_HOME": directory,
            "GH_CONFIG_DIR": directory,
            "GH_PROMPT_DISABLED": "1",
            "GH_NO_UPDATE_NOTIFIER": "1",
            "GH_HOST": "github.com",
        }
        with TemporaryFile(dir=directory) as output:
            result = subprocess.run(command, cwd=directory, env=clean, stdin=subprocess.DEVNULL,
                                    stdout=output, stderr=subprocess.DEVNULL, timeout=TIMEOUT, check=False)
            if result.returncode != 0:
                raise ValueError("upstream verification failed")
            output.seek(0)
            data = output.read(OUTPUT_LIMIT + 1)
        if len(data) > OUTPUT_LIMIT:
            raise ValueError("upstream verification response exceeds size limit")
        require_subject(json.loads(data), args.subject_name, artifact_digest, args.predicate_type)
    return {
        "verified": True,
        "bundle_sha256": bundle_digest,
        "trusted_root_sha256": root_digest,
        "artifact_sha256": artifact_digest,
        "subject_name": args.subject_name,
        "repository": args.repo,
        "cert_identity": args.cert_identity,
        "issuer": args.issuer,
        "predicate_type": args.predicate_type,
        "source_ref": args.source_ref,
        "source_digest": args.source_digest,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("artifact", "bundle", "trusted-root", "sha256", "trusted-root-sha256",
                     "subject-name", "repo", "cert-identity", "issuer", "predicate-type",
                     "source-ref", "source-digest"):
        parser.add_argument("--" + argument, required=True)
    try:
        print(json.dumps(verify(parser.parse_args()), separators=(",", ":"), sort_keys=True))
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"upstream evidence: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
