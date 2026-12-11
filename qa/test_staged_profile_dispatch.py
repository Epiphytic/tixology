"""Source boundary for the closed staged lifecycle identities."""

import re
import unittest

from run import ROOT
from test_lifecycle_staged_admission import (
    CLAIM_DIGEST, CLAIM_SOURCE_HASH, PACKAGES, WORKING_DIGEST, WORKING_SOURCE_HASH,
)


REGISTRY = "crates/domain/src/workflow_registry.rs"
CLI_COMPATIBILITY = "crates/cli/src/workflow_hold.rs"
STAGED_HASHES = frozenset(
    (*PACKAGES["predetermined-tree"], *PACKAGES["suggestion-pool"],
     CLAIM_DIGEST, CLAIM_SOURCE_HASH, WORKING_DIGEST, WORKING_SOURCE_HASH)
)
DECENTRALIZED_IDENTIFIERS = {
    "LIFECYCLE_PHASE_DIGEST", "LIFECYCLE_CLAIM_DIGEST", "LIFECYCLE_WORKING_DIGEST",
    "staged_lifecycle_digest", "exact_lifecycle_source", "lifecycle_step",
}

# Each existing staged boundary must use the profile or receive a digest from
# another listed boundary. Local variable names do not form the inventory.
CONSUMERS = {
    "provision.rs": {"provision", "scoped_receipt"},
    "provision/working_rework.rs": {"require_working_rework_package"},
    "workflow_events.rs": {
        "apply_workflow_event", "evaluate_lifecycle_event", "public_receipt", "workflow_receipts",
    },
    "workflow_hold_preview.rs": {"designate_hold_authority"},
    "workflow_integration_preview.rs": {
        "authorize_integration", "claim_integration",
        "integration_authority_table", "integration_node", "read_integration_context",
        "record_integration",
    },
    "workflow_integration_preview/changed_head.rs": {"invalidate_workflow_integration_head"},
    "workflow_integration_preview/closeout.rs": {
        "close_preview_workflow", "workflow_closeout_completion",
    },
    "workflow_lifecycle_admission.rs": {"qualified_staged_profile"},
    "workflow_packages.rs": {
        "admit_workflow_package", "checked_stored_package", "pin_new_workflow", "read_workflow",
    },
    "workflow_pin_migrations.rs": {"workflow_intake_receipt"},
    "workflow_review_role_preview.rs": {"approve_preview_review", "claim_preview_review_lease"},
    "workflow_rework_preview.rs": {"resolve"},
    "workflow_role_preview.rs": {"claim_preview_lease", "read_preview_artifact", "submit_preview_artifact"},
    "workflow_role_preview/build_dispatch.rs": {"dispatch_preview_artifact", "start_preview_build"},
    "workflow_role_preview/staged_claim.rs": {
        "claim_staged_builder", "staged_builder_claim_readback", "start_staged_builder",
    },
    "workflow_role_preview/staged_working.rs": {"staged_working_pin", "working_binding"},
    "workflow_role_preview/staged_working/builder_hold.rs": {"read_working_builder_checkpoint"},
    "workflow_role_preview/staged_working/closeout.rs": {"working_closeout_enabled"},
    "workflow_role_preview/staged_working/integration.rs": {
        "read_working_integration_context", "working_integration_enabled", "working_integration_pin",
    },
    "workflow_role_preview/staged_working/readback.rs": {"add_working_step_readback"},
    "workflow_role_preview/staged_working/rework.rs": {"enroll_workflow_attempt"},
}

WORKING_INTAKE_CONSUMERS = {
    "builder_hold.rs": "working_builder_hold_lineage",
    "integration.rs": "working_integration_context",
    "resume.rs": "working_resume_lineage",
}

HASH_LITERAL = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|r(?P<hashes>\#+)"[\s\S]*?"(?P=hashes)|'
    r'"(?:\\.|[^"\\])*"|\b\w+\b|[^\s]',
    re.DOTALL,
)


def product_tokens(source):
    tokens = [(m.group(), m.start()) for m in TOKEN.finditer(source)
              if not m.group().startswith(("//", "/*"))]
    index = 0
    while index < len(tokens):
        if [token for token, _ in tokens[index:index + 7]] != ["#", "[", "cfg", "(", "test", ")", "]"]:
            yield tokens[index]
            index += 1
            continue
        # Skip one test-only Rust item, including a terminal inline module or fn.
        index += 7
        depth = 0
        while index < len(tokens):
            token, _ = tokens[index]
            index += 1
            if token in ("[", "(", "{"):
                depth += 1
            elif token in ("]", ")", "}"):
                depth -= 1
                if token == "}" and depth == 0:
                    break
            elif token in (";", ",") and depth == 0:
                break


def function_tokens(path):
    source = path.read_text()
    tokens = list(product_tokens(source))
    starts = [i for i, (token, _) in enumerate(tokens) if token == "fn"]
    return {tokens[start + 1][0]: {token for token, _ in tokens[start + 2:end]}
            for start, end in zip(starts, starts[1:] + [len(tokens)])}


class StagedProfileSourceBoundary(unittest.TestCase):
    def test_staged_identity_literals_remain_inside_the_registry(self):
        violations = []
        compatibility_occurrences = []
        for crate in ("domain", "cli", "native", "worker"):
            for path in sorted((ROOT / f"crates/{crate}/src").rglob("*.rs")):
                relative = path.relative_to(ROOT).as_posix()
                if relative == REGISTRY or path.stem.endswith("_tests"):
                    continue
                source = path.read_text()
                tokens = list(product_tokens(source))
                for index, (token, offset) in enumerate(tokens):
                    if (not STAGED_HASHES.intersection(HASH_LITERAL.findall(token))
                            and token not in DECENTRALIZED_IDENTIFIERS):
                        continue
                    line = source.count("\n", 0, offset) + 1
                    declaration = [word for word, _ in tokens[index - 6:index]]
                    if (relative == CLI_COMPATIBILITY and token == f'"{WORKING_DIGEST}"'
                            and declaration == ["const", "WORKING_DIGEST", ":", "&", "str", "="]):
                        compatibility_occurrences.append(line)
                    else:
                        violations.append(f"{relative}:{line}: {token}")
        self.assertEqual(violations, [], "\n".join(violations))
        self.assertEqual(len(compatibility_occurrences), 1)

    def test_working_intake_authority_uses_the_bound_profile_transition(self):
        base = ROOT / "crates/domain/src/workflow_role_preview/staged_working"
        violations = []
        for file, name in WORKING_INTAKE_CONSUMERS.items():
            tokens = function_tokens(base / file).get(name, set())
            if ("working_intake_transition" not in tokens or "PHASE_INTAKE" in tokens
                    or any("accept-phase-transition" in token for token in tokens)):
                violations.append(f"{file}:{name}")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_staged_ingress_and_readback_consume_the_closed_profile(self):
        dispatch = {
            "StagedProfile", "qualified_staged_profile", "staged_working_pin", "working_integration_pin",
            "working_closeout_enabled", "working_integration_enabled", "exact_staged_source",
            "working_integration_context",
        }
        violations = []
        for file, names in CONSUMERS.items():
            functions = function_tokens(ROOT / "crates/domain/src" / file)
            for name in sorted(names):
                if not functions.get(name, set()) & dispatch:
                    violations.append(f"{file}:{name}")
        self.assertEqual(violations, [], "\n".join(violations))


if __name__ == "__main__":
    unittest.main()
