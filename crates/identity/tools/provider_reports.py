"""Read independently signed review and attested analysis results without running providers."""

from argparse import Namespace
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from provider_model import MAX_JSON, Observation, digest, fields, hex_id, number, read_json, token
from verify_upstream import exact_https, snapshot, verify as verify_upstream

ATTESTATION_FIELDS = ("repo", "cert_identity", "issuer", "predicate_type", "source_ref", "source_digest")
RESULT_FORMAT = "tix-provider-result/v1"


def check_file(entry):
    fields(entry, ("path", "sha256"))
    token(entry["path"], "evidence path")
    hex_id(entry["sha256"], (64,), "evidence SHA-256")


def check_reference(kind, ref):
    if kind == "review":
        fields(ref, ("report", "envelope", "authority", "action", "pr_number", "excluded_signers"))
        for name in ("report", "envelope", "authority"):
            check_file(ref[name])
        token(ref["action"], "review action")
        number(ref["pr_number"], "pull request number")
        if not isinstance(ref["excluded_signers"], list) or not ref["excluded_signers"]:
            raise ValueError("review requires an explicit nonempty participant exclusion list")
        for signer in ref["excluded_signers"]:
            hex_id(signer, (64,), "excluded signer")
        return
    if kind not in ("sonarqube", "trivy"):
        raise ValueError("unsupported provider kind")
    fields(ref, ("result", "report", "bundle", "trusted_root", "attestation", "result_id", "provider_version", "producer"))
    for name in ("result", "report", "bundle", "trusted_root"):
        check_file(ref[name])
    fields(ref["attestation"], ATTESTATION_FIELDS)
    for name in ATTESTATION_FIELDS:
        token(ref["attestation"][name], name)
    exact_https(ref["attestation"]["cert_identity"], "producer identity")
    for name in ("result_id", "provider_version", "producer"):
        token(ref[name], name)


def load_original(root, name, ref, originals, limit=MAX_JSON):
    path = root / name
    try:
        actual = snapshot(ref["path"], path, limit, name)
    except FileNotFoundError:
        raise
    except OSError as error:
        raise ValueError(f"invalid {name} file") from error
    if actual != ref["sha256"]:
        raise ValueError(f"{name} SHA-256 does not match the approved reference")
    originals.append((name, path.read_bytes()))
    return path


def review(context, binding, operation, now, verifier, root, originals):
    ref = binding["reference"]
    report = load_original(root, "review-report", ref["report"], originals)
    envelope = load_original(root, "review-envelope", ref["envelope"], originals, 16 * 1024)
    authority = load_original(root, "review-authority", ref["authority"], originals, 16 * 1024)
    policy = read_json(authority.read_bytes())
    scope = policy["scope"]
    if any(scope["context"][name] != context[name] for name in (
        "project", "ticket", "revision", "artifact_event", "repository", "base", "head",
        "workflow_digest", "policy_digest", "environment",
    )) or policy["subject"]["digest"]["sha256"] != context["artifact_sha256"]:
        return Observation("invalid", "review applies to a different subject or policy context")
    if scope["context"]["operation_id"] != operation:
        return Observation("invalid", "review applies to a different operation")
    if (scope["grant"] != binding["grant"] or scope["context"]["action"] != ref["action"]
        or scope["upstream_receipt_digest"] != ref["report"]["sha256"]
        or policy["signer"] in ref["excluded_signers"]):
        return Observation("invalid", "review grant, report binding or independence does not match")
    program = verifier or shutil.which("tixology-sign")
    if program is None:
        return Observation("failed", "Tix decision verifier unavailable")
    try:
        command = subprocess.run([str(Path(program).resolve()), "verify-decision", str(authority), str(envelope), str(now)],
                                 env={}, cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=10, check=False)
    except subprocess.TimeoutExpired:
        return Observation("failed", "Tix decision verifier timed out")
    except FileNotFoundError:
        return Observation("failed", "Tix decision verifier unavailable")
    if command.returncode != 0:
        if command.returncode == 2:
            return Observation("stale", "review decision expired or is not current")
        return Observation("invalid", "Tix decision verification failed")
    signed = read_json(command.stdout)
    native = read_json(report.read_bytes())
    fields(native, ("decision", "score_hundredths", "blocking_findings", "rationale", "links"))
    if signed["signer"] != policy["signer"] or signed["decision"] != native["decision"] or native["decision"] not in ("approve", "reject"):
        return Observation("invalid", "signed review does not match the original decision")
    if type(native["score_hundredths"]) is not int or not 0 <= native["score_hundredths"] <= 1000:
        return Observation("invalid", "review score is not on the approved 0-1000 scale")
    if not isinstance(native["blocking_findings"], list) or not isinstance(native["links"], list) or not native["links"]:
        return Observation("invalid", "invalid review findings or PR links")
    token(native["rationale"], "review rationale")
    for finding in native["blocking_findings"]:
        token(finding, "blocking finding")
    for link in native["links"]:
        token(link, "PR link")
        url = urlsplit(link)
        expected_path = f"/{context['repository']}/pull/{ref['pr_number']}"
        if url.scheme != "https" or url.netloc != "github.com" or url.path != expected_path or url.query:
            return Observation("invalid", "review report references another repository or an invalid PR")
    passed = native["decision"] == "approve" and not native["blocking_findings"]
    return Observation("positive" if passed else "negative", "verified independent decision",
                       number(signed["issued_at"], "review issue time"),
                       number(signed["expires_at"], "review expiry"),
                       {"kind": "independent_review", "signer": signed["signer"], "score_hundredths": native["score_hundredths"],
                        "operation_id": scope["context"]["operation_id"], "action": scope["context"]["action"],
                        "blocking_findings": len(native["blocking_findings"]), "links": native["links"]}, True)


def attested(context, binding, root, originals):
    ref = binding["reference"]
    result = load_original(root, "provider-result", ref["result"], originals)
    report = load_original(root, "native-report", ref["report"], originals)
    bundle = load_original(root, "original-bundle", ref["bundle"], originals)
    trust = load_original(root, "trusted-root", ref["trusted_root"], originals, 1024 * 1024)
    upstream = ref["attestation"]
    if upstream["repo"] != context["repository"] or upstream["source_digest"] != context["head"]:
        return Observation("invalid", "attestation constraints are for a different repository or revision")
    verify_upstream(Namespace(artifact=result, bundle=bundle, trusted_root=trust, sha256=ref["result"]["sha256"],
                              trusted_root_sha256=ref["trusted_root"]["sha256"],
                              subject_name=Path(ref["result"]["path"]).name, **upstream))
    statement = read_json(result.read_bytes())
    fields(statement, ("format", "kind", "result_id", "producer", "provider_version", "repository", "head",
                       "artifact_sha256", "configuration_sha256", "inputs_sha256", "report_sha256",
                       "report_reference", "observed_at"), ("decision",))
    if statement["format"] != RESULT_FORMAT or statement["kind"] != binding["kind"]:
        return Observation("invalid", "upstream result has the wrong evidence type")
    if any(statement[name] != context[name] for name in (
        "repository", "head", "artifact_sha256", "configuration_sha256", "inputs_sha256"
    )) or any(statement[name] != ref[name] for name in ("result_id", "producer", "provider_version")):
        return Observation("invalid", "upstream result is for a different subject, configuration or producer")
    if statement["report_sha256"] != ref["report"]["sha256"]:
        return Observation("invalid", "upstream signature does not bind the supplied report")
    token(statement["report_reference"], "restricted report reference")
    native = read_json(report.read_bytes())
    if binding["kind"] == "sonarqube":
        status = native["projectStatus"]["status"]
        if status == "NONE":
            return Observation("missing", "analysis has no recorded quality gate")
        if status not in ("OK", "ERROR", "WARN"):
            return Observation("invalid", "unknown SonarQube quality gate status")
        passed = status == "OK"
    else:
        if native["SchemaVersion"] != 2 or native["ArtifactType"] != "container_image":
            return Observation("invalid", "unsupported Trivy report format")
        artifact_digests = native["Metadata"]["RepoDigests"]
        if not isinstance(artifact_digests, list) or not any(
            isinstance(value, str) and value.endswith("@sha256:" + context["artifact_sha256"])
            for value in artifact_digests
        ):
            return Observation("invalid", "Trivy report has a different image digest")
        status = statement.get("decision")
        if status not in ("pass", "fail"):
            return Observation("invalid", "no supported signed Trivy policy decision")
        passed = status == "pass"
    return Observation("positive" if passed else "negative", "verified producer result",
                       number(statement["observed_at"], "producer observation time"),
                       summary={"kind": binding["kind"], "provenance": "attested_pipeline_observation",
                                "result_id": ref["result_id"], "status": status})


def verify_report(context, binding, operation, now, verifier, originals):
    with TemporaryDirectory(prefix="tix-provider-report-") as directory:
        root = Path(directory)
        if binding["kind"] == "review":
            return review(context, binding, operation, now, verifier, root, originals)
        return attested(context, binding, root, originals)
