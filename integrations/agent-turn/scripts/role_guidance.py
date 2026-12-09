"""Read-only next-information commands for an already scoped workflow agent."""

import json
import re
import shlex

ID = re.compile(r"[A-Za-z0-9_-]{1,128}")
REVIEW_TURN = re.compile(r"review-ready:[a-f0-9]{64}")
SOURCE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}")
SPEC_PATH = re.compile(r"/spec/(?:[a-z0-9_-]+/)*")

PURPOSES = {
    "reviewer": "Verify the signed assignment and exact artifact before testing or giving a verdict.",
    "approver": "Compare the pending proposal, its recorded before-state, and its current target.",
    "coordinator": "Verify the signed owner, effective revision, and handoff before coordinating work.",
    "integrator": "Match the signed review handoff to the exact candidate and its verification evidence.",
    "ontology": "Compare the recorded ontology edit with its exact signed source and version.",
}


def next_information(role, *, task=None, proposal=None, ontology=None, review_turn=None):
    """Render commands using only anchors already verified by the role's launcher."""
    if role not in PURPOSES:
        raise ValueError("unknown workflow role")
    if task is not None and (not isinstance(task, str) or not ID.fullmatch(task)):
        raise ValueError("invalid task ID")
    if proposal is not None and (role not in ("approver", "ontology")
                                 or not isinstance(proposal, str) or not ID.fullmatch(proposal)):
        raise ValueError("invalid proposal scope")
    if ontology is not None and role != "ontology":
        raise ValueError("invalid ontology scope")
    if review_turn is not None and (role not in ("reviewer", "integrator") or task is None
                                    or not isinstance(review_turn, str)
                                    or not REVIEW_TURN.fullmatch(review_turn)):
        raise ValueError("invalid review turn scope")

    def argument(value):
        return f"-- {value}" if value.startswith("-") else value

    commands = []
    if role in ("approver", "ontology"):
        if proposal:
            commands.append(f"tix approvals show {argument(proposal)}")
        elif role == "approver":
            commands.extend(("tix approvals list", "tix approvals list --after CURSOR"))
    if task:
        target = argument(task)
        commands.extend((f"tix status {target}", f"tix read {target}"))
        if role in ("reviewer", "coordinator", "integrator"):
            commands.append(f"tix request GET /tasks/{task}/workflow")
            commands.append(f"tix comments {target}")
            commands.append(f"tix comments --after CURSOR {target}" if target != task
                            else f"tix comments {target} --after CURSOR")
        if review_turn is not None:
            commands.append(f"tix request GET /tasks/{task}/review-readiness/{review_turn}")
        elif role in ("reviewer", "integrator"):
            commands.append(f"tix request GET /tasks/{task}/detached-review")
    if ontology is not None:
        destination, source = ontology
        if not (isinstance(destination, str) and SPEC_PATH.fullmatch(destination)
                and isinstance(source, str) and SOURCE.fullmatch(source)):
            raise ValueError("invalid ontology binding")
        query = json.dumps({"mode": "import", "destination": destination, "source": source},
                           separators=(",", ":"))
        commands.append(f"printf '%s\\n' {shlex.quote(query)} | tix export turtle -")
    if not commands:
        raise ValueError("workflow role has no verified scope")
    guidance = "\n".join(f"- `{command}`" for command in commands)
    if role == "reviewer" and task and review_turn is None:
        guidance += (
            "\nFor a detached changes_requested decision, check builder_feedback_supported in the "
            "detached review read. If true, give the next builder the requested changes in "
            "builder_feedback. Put private review details in evidence. If the capability is absent, "
            "omit builder_feedback and report that builder feedback delivery is unavailable. "
            "Use the handoff_operation_id and review_generation from your current review acquisition. "
            f"Submit the authorized decision JSON on standard input to "
            f"`tix request POST /tasks/{task}/detached-review/decision --json -`."
        )
    return (f"\n{PURPOSES[role]} Start with the signed evidence already available. "
            "If the scoped session exposes Tix, fetch missing evidence with these read-only commands. "
            "Use the returned cursor for CURSOR. If evidence remains inaccessible, report the gap.\n"
            f"{guidance}\n")


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=PURPOSES)
    parser.add_argument("--task")
    parser.add_argument("--proposal")
    parser.add_argument("--ontology", nargs=2, metavar=("DESTINATION", "SOURCE"))
    parser.add_argument("--review-turn")
    args = parser.parse_args()
    try:
        print(next_information(**vars(args)).strip())
    except ValueError as error:
        parser.error(str(error))
