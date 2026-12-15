"""Offline reference for the graph solvability contract."""

from dataclasses import dataclass
from enum import Enum


class Outcome(Enum):
    FEASIBLE = "feasible"
    CONDITIONAL = "conditional"
    UNKNOWN = "unknown"
    INFEASIBLE = "infeasible"


@dataclass(frozen=True)
class Action:
    fact: str
    requires: frozenset[str]
    opaque: bool = False


def reachable_facts(actions, assumptions, *, allow_opaque=False):
    """Enumerate states by trying every enabled action from every reached state."""
    actions = tuple(action for action in actions if allow_opaque or not action.opaque)
    pending = [assumptions]
    visited = {assumptions}
    facts = set(assumptions)
    while pending:
        state = pending.pop()
        for action in actions:
            if action.fact in state or not action.requires <= state:
                continue
            next_state = state | {action.fact}
            if next_state in visited:
                continue
            pending.append(next_state)
            visited.add(next_state)
            facts.add(action.fact)
    return facts


def classify(goals, actions, *, initial=(), external=(), unknown=()):
    """Use the weakest set of assumptions under which each goal is reachable."""
    actions = tuple(actions)
    initial = frozenset(initial)
    with_external = initial | set(external)
    scenarios = (
        (initial, Outcome.FEASIBLE),
        (with_external, Outcome.CONDITIONAL),
        (with_external | set(unknown), Outcome.UNKNOWN),
    )
    results = dict.fromkeys(goals, Outcome.INFEASIBLE)
    for assumptions, outcome in scenarios:
        facts = reachable_facts(actions, assumptions, allow_opaque=outcome is Outcome.UNKNOWN)
        for goal, current in results.items():
            if current is Outcome.INFEASIBLE and goal in facts:
                results[goal] = outcome
    return results


def task_dependency_actions(tasks, edges):
    """Project ordinary task completion from native edge kinds in QA fixtures."""
    prerequisites = {task: set() for task in tasks}
    for owner, target, kind in edges:
        if kind == "depends_on":
            prerequisites[owner].add(target)
    return tuple(
        Action(task, frozenset(requires)) for task, requires in prerequisites.items()
    )
