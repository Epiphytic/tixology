"""Regenerate the Rust conformance test digests from the offline Python oracle."""

from hashlib import sha256
from itertools import product

from graph_solvability_oracle import Action, Outcome, classify

OUTCOMES = (Outcome.FEASIBLE, Outcome.CONDITIONAL, Outcome.UNKNOWN, Outcome.INFEASIBLE)


def subset(facts, mask):
    return frozenset(fact for bit, fact in enumerate(facts) if mask & (1 << bit))


def dependency_cases():
    facts = ("a", "b", "c")
    for mask in range(512):
        rules = [Action(fact, subset(facts, mask >> (3 * i))) for i, fact in enumerate(facts)]
        for encoded in range(64):
            classes = tuple((encoded >> (2 * i)) & 3 for i in range(3))
            assumptions = [
                {fact for i, fact in enumerate(facts) if classes[i] == tier}
                for tier in range(3)
            ]
            yield facts, classify(
                facts, rules, initial=assumptions[0], external=assumptions[1],
                unknown=assumptions[2],
            )


def alternative_cases():
    facts = ("a", "b")
    rules = [Action(fact, subset(facts, mask)) for fact in facts for mask in range(4)]
    for mask in range(256):
        selected = [rule for i, rule in enumerate(rules) if mask & (1 << i)]
        for external, unknown in product(range(4), repeat=2):
            yield facts, classify(
                facts, selected, external=subset(facts, external), unknown=subset(facts, unknown),
            )


def digest(cases):
    result = sha256()
    for facts, outcomes in cases:
        result.update(bytes(OUTCOMES.index(outcomes[fact]) for fact in facts))
    return result.hexdigest()


if __name__ == "__main__":
    print("dependencies", digest(dependency_cases()))
    print("alternatives", digest(alternative_cases()))
