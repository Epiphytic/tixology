"""Project an I2 synthetic aggregate into a reviewed finding. No network I/O."""

import argparse
from collections import Counter
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import re
import sys

from composable_approval import InvalidDecision, canonical, digest, verified_vote
from formatting_trial import DIGEST, GROUPS, PLAN
from telemetry_baseline import COST_FIELDS, MAX_INTEGER, OUTCOMES, USAGE_FIELDS

EXPORT_REVIEWER = "2f8bde4d1a07209355b4a7250a5c5128e88b84bddc619ab7cba8d569b240efe4"
SUBJECT = "simulation-formatting-finding.json"
MAX_INPUT = 64 * 1024
MIN_CELL = 5
ARMS = ("baseline", "candidate")
MEASURES = ("review_cycles", "format_rework", "early_checks")
LIMITATIONS = ["No production cohort or cost observations", "No estimate of real savings"]
METHOD = {"comparison": "paired inputs", "formatting": "real rustfmt",
          "tests": "real rustc test binaries", "cost": "fixed fixture charges"}
HASH = re.compile(r"[0-9a-f]{64}")
VERSION = r"(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})"
TOOL_VERSION = r"(?:-(?:stable|beta|nightly))? \([0-9a-f]{7,40} [0-9]{4}-[0-9]{2}-[0-9]{2}\)"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def object_fields(value, fields):
    require(isinstance(value, dict) and value.keys() == set(fields), "unexpected or missing finding input fields")
    return value


def integer(value, minimum=0):
    require(type(value) is int and minimum <= value <= MAX_INTEGER, "invalid bounded finding count")
    return value


def read_object(raw):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "duplicate finding input key")
        return result

    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_INPUT, "finding input size is invalid")
    try:
        return json.loads(raw.decode(), object_pairs_hook=unique)
    except (UnicodeError, RecursionError, json.JSONDecodeError) as error:
        raise ValueError("finding input must be a bounded UTF-8 JSON object") from error


def valid_digest(value):
    return isinstance(value, str) and HASH.fullmatch(value) is not None


@dataclass(frozen=True)
class Destination:
    origin: str
    namespace: str

    def __post_init__(self):
        require(isinstance(self.origin, str)
                and re.fullmatch(r"https://[a-z](?:[a-z0-9-]{0,60}[a-z0-9])?\.invalid", self.origin) is not None
                and isinstance(self.namespace, str)
                and re.fullmatch(r"findings/[a-z][a-z0-9-]{0,31}", self.namespace) is not None,
                "finding destination must be an exact disposable logical origin and namespace")


@dataclass(frozen=True)
class PublisherScope:
    publisher: str
    grant_id: str

    def __post_init__(self):
        require(valid_digest(self.publisher) and isinstance(self.grant_id, str)
                and re.fullmatch(r"[a-z0-9_-]{1,64}", self.grant_id) is not None,
                "invalid finding publisher or grant")


@dataclass(frozen=True)
class Correction:
    origin: str
    publisher: str
    namespace: str
    name: str
    version: str
    manifest_digest: str

    def __post_init__(self):
        Destination(self.origin, self.namespace)
        require(valid_digest(self.publisher) and valid_digest(self.manifest_digest)
                and isinstance(self.name, str) and re.fullmatch(r"[a-z0-9_-]{1,64}", self.name)
                and isinstance(self.version, str) and re.fullmatch(r"[a-z0-9_.-]{1,64}", self.version)
                and self.version not in (".", ".."), "invalid finding correction reference")


def validate_policy(raw, destination, expiry):
    policy = object_fields(read_object(raw), (
        "format", "opt_in", "min_cell", "license", "trial_plan_sha256", "valid_from", "valid_until", "destinations",
    ))
    require(policy["format"] == "finding-export-fixture-policy-v1" and policy["opt_in"] is True
            and policy["trial_plan_sha256"] == DIGEST and policy["license"] == "CC0-1.0",
            "finding export needs an enabled, pinned synthetic fixture policy")
    integer(policy["min_cell"], MIN_CELL)
    require(isinstance(policy["destinations"], list) and 0 < len(policy["destinations"]) <= 8,
            "invalid finding destination policy")
    allowed = [Destination(**object_fields(row, ("origin", "namespace"))) for row in policy["destinations"]]
    require(len(allowed) == len(set(allowed)) and destination in allowed, "finding destination is not allowed")
    require(integer(policy["valid_from"]) < integer(expiry) <= integer(policy["valid_until"]),
            "finding expiry is outside the export policy")
    return policy


def cell(value):
    object_fields(value, ("denominator", "observed", "unknown", "observed_total"))
    observed = integer(value["observed"])
    require(integer(value["denominator"]) == observed + integer(value["unknown"]), "inconsistent finding denominator")
    if observed:
        integer(value["observed_total"])
    else:
        require(value["observed_total"] is None, "unobserved finding total must be null")
    return value


def public_cell(value, minimum):
    cell(value)
    require(value["observed"] >= minimum and value["unknown"] == 0,
            "finding cell does not meet the publication privacy or evidence minimum")
    return value


def metric_matrix(value, groups, fields):
    for metrics in object_fields(value, groups).values():
        for entry in object_fields(metrics, fields).values():
            cell(entry)


def counters(value, names):
    for count in object_fields(value, names).values():
        integer(count)
    return value


def validate_group(group, sample_count, minimum, arm, name):
    object_fields(group, ("planned_samples", "completed_samples", "outcomes", "coverage", "cost_basis",
                          "usage_basis", "modeled_cost", "modeled_usage", "partial", *MEASURES))
    require(integer(group["planned_samples"]) == sample_count == integer(group["completed_samples"])
            and sample_count >= minimum and group["cost_basis"] == group["usage_basis"] == "modeled",
            "finding needs the complete preregistered cohort and modeled measurements")
    coverage = counters(group["coverage"], ("assignments", "reports", "missing_reports", "explicitly_unclaimed"))
    require(coverage == {"assignments": sample_count * 2, "reports": sample_count * 2,
                         "missing_reports": 0, "explicitly_unclaimed": 0},
            "finding cohort coverage is incomplete")
    outcomes = group["outcomes"]
    flags = ("abandoned", "unknown_outcome", "outside_window", "unknown_start",
             "host_observed", "cleanup_failed", "cleanup_unknown", "outcomes_observed_after_window")
    object_fields(outcomes, ("total", "outcomes", *flags))
    counters(outcomes["outcomes"], OUTCOMES)
    require(all(integer(outcomes[name]) == 0 for name in flags)
            and integer(outcomes["total"]) == outcomes["outcomes"]["exited"]
            and all(value == 0 for name, value in outcomes["outcomes"].items() if name != "exited"),
            "finding outcomes are incomplete or claim a real host observation")
    require(all(value == 0 for value in counters(group["partial"], MEASURES).values()),
            "finding cannot include a partial cohort")

    for metric in MEASURES:
        selected = public_cell(group[metric], minimum)
        require(selected["denominator"] == sample_count, "finding cell differs from its declared cohort")
    reviews = group["review_cycles"]["observed_total"]
    require(reviews >= sample_count and group["format_rework"]["observed_total"] <= sample_count
            and group["early_checks"]["observed_total"] == (sample_count if arm == "candidate" else 0),
            "finding check and review counts differ from its method")
    optimizer_rows = 2 if arm == "candidate" and name == "all" else 0
    usage = group["modeled_usage"]
    cost = group["modeled_cost"]
    metric_matrix(cost, ("all_attempts", "review", "optimizer"), COST_FIELDS)
    metric_matrix(usage, ("all", "review", "optimizer"), USAGE_FIELDS)
    for usage_key, cost_key, expected in (
        ("all", "all_attempts", outcomes["total"]), ("review", "review", reviews),
        ("optimizer", "optimizer", optimizer_rows),
    ):
        require(all(value["denominator"] == expected and value["unknown"] == 0
                    for value in usage[usage_key].values()),
                "finding usage is missing or differs from its modeled cohort")
        require(all(value["denominator"] == expected for value in cost[cost_key].values())
                and cost[cost_key]["micro_usd"]["observed"] == 0,
                "finding cost differs from its modeled cohort")
    compute = public_cell(cost["all_attempts"]["compute_ms"], minimum)
    return {"samples": sample_count, "review_cycles": group["review_cycles"],
            "format_rework": group["format_rework"], "early_checks": group["early_checks"],
            "modeled_compute_ms": compute}


def verify_gates(gates, samples, minimum):
    object_fields(gates, ("unchanged", "required", *ARMS))
    require(gates["unchanged"] is True and gates["required"] == PLAN["prior_lock"]["required_gates"]
            == PLAN["candidate_lock"]["required_gates"], "finding mandatory gates differ")
    projected = {}
    for arm in ARMS:
        projected[arm] = {}
        for gate, record in object_fields(gates[arm], ("rustfmt", "tests")).items():
            object_fields(record, ("denominator", "observed", "unknown", "observed_total", "passes", "failures"))
            measured = public_cell({key: value for key, value in record.items() if key not in ("passes", "failures")}, minimum)
            require(integer(record["passes"]) == measured["denominator"] == measured["observed_total"] == samples
                    and integer(record["failures"]) == 0, "finding did not pass every mandatory gate")
            projected[arm][gate] = measured
    return projected


def safe_environment(value):
    object_fields(value, ("target", "rustc", "rustfmt"))
    require(value["target"] == "disposable-local-rust-fixture", "finding environment is not the preregistered fixture")
    projected = {"target": value["target"]}
    for tool in ("rustc", "rustfmt"):
        version = value[tool]
        match = re.fullmatch(tool + " " + VERSION + TOOL_VERSION, version) if isinstance(version, str) else None
        require(match is not None, "finding tool version is outside the allowlisted format")
        projected[tool] = ".".join(match.groups())
    return projected


def project_report(raw, policy):
    report = object_fields(read_object(raw), (
        "format", "plan_sha256", "h2_aggregate_sha256", "observation_window", "scenario", "environment",
        "methodology", "limitations", "uncertainty", "groups", "outcome", "stop_reason",
        "comparison", "mandatory_gates", "budget", "locks", "live_execution_authorized",
    ))
    encoded = canonical(report)
    require(raw in (encoded, encoded + b"\n"), "finding needs the canonical I2 report bytes")
    window = counters(report["observation_window"], ("start_ms", "end_ms"))
    require(report["format"] == "formatting-trial-aggregate-v1"
            and report["plan_sha256"] == policy["trial_plan_sha256"]
            and valid_digest(report["h2_aggregate_sha256"])
            and window == PLAN["window"]
            and report["scenario"] in ("normal", "overhead")
            and report["outcome"] in ("eligible_for_review", "no_improvement")
            and report["stop_reason"] is None and report["live_execution_authorized"] is False,
            "finding requires a complete preregistered trial with no stops")
    require(report["methodology"] == METHOD and report["limitations"] == LIMITATIONS
            and object_fields(report["uncertainty"], ("sampling_interval", "missing_required_usage"))
            == {"sampling_interval": None, "missing_required_usage": False}
            and report["uncertainty"]["missing_required_usage"] is False,
            "finding methodology, uncertainty or evidence coverage differs")

    prior, candidate = (digest(canonical(PLAN[arm + "_lock"])) for arm in ("prior", "candidate"))
    require(report["locks"] == {"prior": prior, "candidate": candidate, "active": prior,
                               "rollback": "restored_prior"}, "finding trial locks differ from the plan")
    sample_counts = Counter(item["class"] for item in PLAN["cohort"])
    sample_counts["all"] = len(PLAN["cohort"])
    minimum = policy["min_cell"]
    groups = {}
    for arm, rows in object_fields(report["groups"], ARMS).items():
        groups[arm] = {name: validate_group(row, sample_counts[name], minimum, arm, name)
                       for name, row in object_fields(rows, GROUPS).items()}
        for metric in (*MEASURES, "modeled_compute_ms"):
            combined = groups[arm]["all"][metric]
            require(all(combined[key] == sum(groups[arm][name][metric][key] for name in GROUPS[1:])
                        for key in ("denominator", "observed", "unknown", "observed_total")),
                    "finding subgroup totals differ from the complete cohort")

    gates = verify_gates(report["mandatory_gates"], sample_counts["all"], minimum)
    baseline_compute = groups["baseline"]["all"]["modeled_compute_ms"]["observed_total"]
    candidate_compute = groups["candidate"]["all"]["modeled_compute_ms"]["observed_total"]
    optimizer = report["groups"]["candidate"]["all"]["modeled_cost"]["optimizer"]["compute_ms"]
    optimizer_expected = sum(PLAN["event_log"][event]["compute_ms"] for event in ("optimizer", "optimizer_review"))
    require(optimizer == {"denominator": 2, "observed": 2, "unknown": 0, "observed_total": optimizer_expected},
            "finding optimizer coverage differs from the preregistered charges")
    budget = object_fields(report["budget"], ("cost_basis", "cap_compute_ms", "modeled_compute_ms"))
    cap = PLAN["scenarios"][report["scenario"]].get("max_candidate_compute_ms",
                                                   PLAN["rules"]["max_candidate_compute_ms"])
    require(budget["cost_basis"] == "modeled" and integer(budget["cap_compute_ms"]) == cap
            and integer(budget["modeled_compute_ms"]) == candidate_compute + optimizer_expected <= cap,
            "finding modeled cost differs from its budget")
    reviews_saved = (groups["baseline"]["all"]["review_cycles"]["observed_total"]
                     - groups["candidate"]["all"]["review_cycles"]["observed_total"])
    model_delta = baseline_compute - candidate_compute - optimizer_expected
    result = object_fields(report["comparison"], ("modeled_compute_ms_saved", "review_cycles_saved"))
    require(integer(result["modeled_compute_ms_saved"], -MAX_INTEGER) == model_delta
            and integer(result["review_cycles_saved"], -MAX_INTEGER) == reviews_saved,
            "finding comparison differs from its aggregate")
    eligible = model_delta > 0 and reviews_saved >= PLAN["rules"]["min_review_cycles_saved"]
    require(report["outcome"] == ("eligible_for_review" if eligible else "no_improvement"),
            "finding outcome differs from its comparison")

    # Publishing both component totals and their adjusted difference would reveal
    # the two-row optimizer total by subtraction.
    public_groups = {arm: {name: {key: value for key, value in group.items() if key != "modeled_compute_ms"}
                           for name, group in rows.items()}
                     for arm, rows in groups.items()}
    return {
        "format": "synthetic-optimization-finding-v1", "kind": "optimization_finding",
        "problem": "Late formatting failures consume additional review cycles.",
        "hypothesis": PLAN["hypothesis"],
        "intervention": "Run the existing Rust formatting check before review. Keep both final gates.",
        "methodology": METHOD,
        "environment": safe_environment(report["environment"]),
        "sample": {"paired_inputs": sample_counts["all"], "observation_window_ms": PLAN["window"]},
        "groups": public_groups,
        "mandatory_gates": {"unchanged": True, "results": gates},
        "outcome": report["outcome"], "results": result,
        "limitations": LIMITATIONS, "uncertainty": {"sampling_interval": None, "basis": "synthetic fixture only"},
        "license": {"spdx": policy["license"], "scope": "synthetic fixture only"},
        "live_execution_authorized": False,
    }


@dataclass(frozen=True)
class Finding:
    artifact: bytes
    trial_sha256: str
    policy_sha256: str
    destination: Destination
    valid_from: int
    expires_at: int
    publisher_scope: PublisherScope | None = None

    def intent(self):
        intent = {"destination": asdict(self.destination), "expires_at": self.expires_at,
                  "artifact_sha256": digest(self.artifact)}
        if self.publisher_scope is not None:
            intent["publisher_scope"] = asdict(self.publisher_scope)
        return intent

    def authority(self):
        intent = self.intent()
        operation = digest(canonical(intent))
        return {
            "subject": {"name": SUBJECT, "digest": {"sha256": intent["artifact_sha256"]}},
            "scope": {
                "context": {
                    "project": "composable-finding-trial", "repository": "fixture/formatting-trial",
                    "environment": "qa-finding-loopback", "ticket": "fixture-finding-export", "revision": 1,
                    "action": "rehearse-export-finding", "operation_id": operation,
                    "workflow_digest": DIGEST, "policy_digest": self.policy_sha256,
                    "artifact_event": self.trial_sha256, "base": self.trial_sha256[:40],
                    "head": intent["artifact_sha256"][:40],
                },
                "grant": "finding-independent-export-fixture",
                "upstream_receipt_digest": self.trial_sha256,
            },
            "signer": EXPORT_REVIEWER, "provider_version": "qa-finding-v1",
            "valid_from": self.valid_from, "valid_until": self.expires_at,
        }


def prepare_finding(report_bytes, policy_bytes, destination, expires_at, *, correction=None, publisher_scope=None):
    require(isinstance(destination, Destination), "finding requires a validated destination")
    require(publisher_scope is None or isinstance(publisher_scope, PublisherScope),
            "finding requires an exact publisher scope")
    policy = validate_policy(policy_bytes, destination, expires_at)
    projection = project_report(report_bytes, policy)
    if correction is not None:
        require(isinstance(correction, Correction), "finding correction needs an exact original reference")
        require(asdict(Destination(correction.origin, correction.namespace)) in policy["destinations"],
                "finding correction origin and namespace are outside the export policy")
        projection["correction_of"] = asdict(correction)
    artifact = canonical(projection)
    return Finding(artifact, digest(report_bytes), digest(canonical(policy)), destination,
                   policy["valid_from"], expires_at, publisher_scope)


def verify_export(signer, *, report_bytes, policy_bytes, artifact, envelope, destination, expires_at, now,
                  correction=None, publisher_scope=None):
    """Reproject the retained report and verify the exact transfer consent offline."""
    prepared = prepare_finding(report_bytes, policy_bytes, destination, expires_at,
                               correction=correction, publisher_scope=publisher_scope)
    if not isinstance(artifact, bytes) or artifact != prepared.artifact:
        raise InvalidDecision("finding bytes differ from the exact approved projection")
    if not isinstance(envelope, bytes) or not envelope:
        raise InvalidDecision("finding export decision requires signed envelope bytes")
    authority = prepared.authority()
    vote = verified_vote(signer, authority, envelope, integer(now))
    if vote["decision"] != "approve":
        raise InvalidDecision("independent export approval is required")
    return {
        **prepared.intent(), "operation_id": authority["scope"]["context"]["operation_id"],
        "trial_sha256": prepared.trial_sha256, "policy_sha256": prepared.policy_sha256,
        "envelope_sha256": digest(envelope), "live_execution_authorized": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--namespace", required=True)
    parser.add_argument("--expires-at", required=True, type=int)
    args = parser.parse_args()
    try:
        with args.report.open("rb") as report, args.policy.open("rb") as policy:
            finding = prepare_finding(report.read(MAX_INPUT + 1), policy.read(MAX_INPUT + 1),
                                      Destination(args.origin, args.namespace), args.expires_at)
    except (ValueError, OSError):
        parser.exit(1, "Finding input or export policy could not be verified.\n")
    sys.stdout.buffer.write(finding.artifact)


if __name__ == "__main__":
    main()
