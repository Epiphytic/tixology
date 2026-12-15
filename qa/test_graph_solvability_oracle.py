"""Exhaustive and focused cases for the offline solvability contract."""

from itertools import permutations, product
from pathlib import Path
import unittest

from graph_solvability_oracle import Action, Outcome, classify, task_dependency_actions


def action(fact, *requires):
    return Action(fact, frozenset(requires))


class GraphSolvabilityTests(unittest.TestCase):
    def test_opaque_path_cannot_establish_an_external_wait(self):
        hidden = Action("close", frozenset({"external"}), opaque=True)
        self.assertEqual(classify(["close"], [hidden], external={"external"}),
                         {"close": Outcome.UNKNOWN})
        self.assertEqual(classify(["close"], [hidden]), {"close": Outcome.INFEASIBLE})

    def test_shared_lean_vectors(self):
        def facts(field):
            return frozenset() if field == "-" else frozenset(field.split(","))

        checked = 0
        fixture = Path(__file__).parent / "fixtures/graph-safety.tsv"
        for line_number, row in enumerate(fixture.read_text().splitlines(), 1):
            if not row or row.startswith("#"):
                continue
            goal, initial, external, unknown, rules, expected = row.split("\t")
            actions = []
            if rules != "-":
                for rule in rules.split(";"):
                    fact, requires = rule.split(":")
                    actions.append(Action(fact.removeprefix("!"), facts(requires), fact.startswith("!")))
            actual = classify(
                [goal], actions, initial=facts(initial), external=facts(external), unknown=facts(unknown),
            )
            self.assertEqual(actual[goal], Outcome(expected), f"vector line {line_number}")
            checked += 1
        self.assertGreater(checked, 0)

    def test_runnable_island_with_a_mixed_deadlock(self):
        actions = (
            action("island:complete"),
            action("consumer:complete", "producer:verified"),
            action("producer:verified", "producer-child:complete", "merge:verified"),
            action("producer-child:complete", "consumer:complete"),
        )
        goals = ("island:complete", "consumer:complete", "producer:verified")
        self.assertEqual(
            classify(goals, actions, external={"merge:verified"}),
            dict(zip(goals, (Outcome.FEASIBLE, Outcome.INFEASIBLE, Outcome.INFEASIBLE))),
        )

    def test_waits_keep_their_evidence_class(self):
        actions = (
            action("review", "build", "independent-reviewer"),
            action("integrate", "review", "verified-merge"),
            action("close", "integrate", "unread-package"),
            action("blocked", "close", "cancelled-unsatisfied"),
            action("already-completed", "cancelled-unsatisfied"),
        )
        expected = {
            "review": Outcome.CONDITIONAL,
            "integrate": Outcome.CONDITIONAL,
            "close": Outcome.UNKNOWN,
            "blocked": Outcome.INFEASIBLE,
            "already-completed": Outcome.FEASIBLE,
        }
        self.assertEqual(
            classify(
                expected,
                actions,
                initial={"build", "already-completed"},
                external={"independent-reviewer", "verified-merge"},
                unknown={"unread-package"},
            ),
            expected,
        )

    def test_review_integration_and_deferral_waits_with_a_hypothetical_mixed_cycle(self):
        goals = ("phase/producer/verified", "task/deferred/completed")
        rules = (
            action("task/consumer-task/completed"),
            action("task/producer-task/completed", "task/consumer-task/completed"),
            action("phase/producer/verified", "task/producer-task/completed",
                   "review/phase/producer", "integration/phase/producer"),
            action("task/deferred/completed", "date/task/deferred"),
        )
        waits = {"review/phase/producer", "integration/phase/producer", "date/task/deferred"}
        self.assertEqual(
            classify(goals, rules, external=waits),
            dict.fromkeys(goals, Outcome.CONDITIONAL),
        )
        proposed = (action("task/consumer-task/completed", "phase/producer/verified"), *rules[1:])
        self.assertEqual(
            classify(goals, proposed, external=waits),
            {goals[0]: Outcome.INFEASIBLE, goals[1]: Outcome.CONDITIONAL},
        )

    def test_alternative_proof_escapes_a_cycle(self):
        actions = (
            action("close", "review"),
            action("review", "close"),
            action("review", "reviewed-head", "reviewer"),
            action("review", "unknown-route"),
        )
        inputs = dict(
            actions=actions, external={"reviewer"}, unknown={"unknown-route"}
        )
        self.assertEqual(classify(["close"], **inputs)["close"], Outcome.UNKNOWN)
        self.assertEqual(
            classify(["close"], **inputs, initial={"reviewed-head"})["close"],
            Outcome.CONDITIONAL,
        )
        self.assertEqual(
            classify(["close"], **inputs, initial={"reviewed-head", "reviewer"})["close"],
            Outcome.FEASIBLE,
        )

    def test_soft_links_do_not_block_completion(self):
        tasks = ("a", "b")
        edges = (
            ("a", "b", "depends_on"),
            ("b", "a", "references"),
            ("b", "absent", "records"),
        )
        self.assertEqual(
            classify(tasks, task_dependency_actions(tasks, edges)),
            dict.fromkeys(tasks, Outcome.FEASIBLE),
        )
        self.assertEqual(
            classify(tasks, task_dependency_actions(tasks, (*edges, ("b", "a", "depends_on")))),
            dict.fromkeys(tasks, Outcome.INFEASIBLE),
        )

    def test_exhaustive_three_task_dependency_graphs(self):
        tasks = ("a", "b", "c")
        edges = tuple((task, gate) for task in tasks for gate in tasks)
        for graph_bits in range(1 << len(edges)):
            graph = {edge for i, edge in enumerate(edges) if graph_bits & (1 << i)}
            actions = tuple(
                action(task, *(gate for owner, gate in graph if task == owner))
                for task in tasks
            )
            for classes in product("LEXN", repeat=len(tasks)):
                initial = {task for task, kind in zip(tasks, classes) if kind == "L"}
                external = {task for task, kind in zip(tasks, classes) if kind == "E"}
                unknown = {task for task, kind in zip(tasks, classes) if kind == "X"}

                def first_proof(task, seen):
                    if task in initial:
                        return 0
                    assumption = 1 if task in external else 2 if task in unknown else 3
                    if task in seen:
                        return assumption
                    path = seen | {task}
                    hard = max(
                        (first_proof(gate, path) for owner, gate in graph if task == owner),
                        default=0,
                    )
                    return min(assumption, hard)

                outcomes = (Outcome.FEASIBLE, Outcome.CONDITIONAL, Outcome.UNKNOWN, Outcome.INFEASIBLE)
                expected = {task: outcomes[first_proof(task, set())] for task in tasks}
                actual = classify(tasks, actions, initial=initial, external=external, unknown=unknown)
                self.assertEqual(actual, expected, (graph, classes))


    def test_exhaustive_two_task_alternatives(self):
        tasks = ("a", "b")
        prerequisites = (frozenset(), frozenset("a"), frozenset("b"), frozenset("ab"))
        candidates = tuple(Action(task, gates) for task in tasks for gates in prerequisites)
        for selected in product((False, True), repeat=len(candidates)):
            actions = tuple(rule for rule, include in zip(candidates, selected) if include)
            for external in prerequisites:
                for unknown in prerequisites:
                    expected = dict.fromkeys(tasks, Outcome.INFEASIBLE)
                    for seed, outcome in (
                        (external | unknown, Outcome.UNKNOWN),
                        (external, Outcome.CONDITIONAL),
                        (frozenset(), Outcome.FEASIBLE),
                    ):
                        for order in permutations(tasks):
                            facts = set(seed)
                            for goal in order:
                                if any(rule.fact == goal and rule.requires <= facts for rule in actions):
                                    facts.add(goal)
                            for goal in facts:
                                expected[goal] = outcome
                    actual = classify(tasks, actions, external=external, unknown=unknown)
                    self.assertEqual(actual, expected, (actions, external, unknown))


if __name__ == "__main__":
    unittest.main()
