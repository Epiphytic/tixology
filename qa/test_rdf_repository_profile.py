"""Offline closure, transport identity and publication budget checks."""
from hashlib import sha256
import struct
import unittest

import rdf_repository_profile as profile


ROOT = "docs/ontology/history.ttl"
A = "docs/ontology/history/a-b.ttl"
B = "docs/ontology/history/a.b.ttl"
DUP = b"<urn:s> <urn:p> 01 .\n"


def files(first, second, imports=(A, B)):
    return {ROOT: "".join(f"<urn:root> <http://www.w3.org/2002/07/owl#imports> "
                          f"<https://github.com/Epiphytic/tixology/blob/main/{path}> .\n"
                          for path in imports).encode(), A: first, B: second}


def rows(n):
    return b"".join(f"<urn:r:{i}> <urn:p> <urn:o> .\n".encode() for i in range(n))


class RepositoryProfile(unittest.TestCase):
    def test_lexical_form_and_manifest_digest(self):
        item = profile.family(files(DUP, DUP).__getitem__, "history")["files"][A]
        line = b'<urn:s> <urn:p> "01"^^<http://www.w3.org/2001/XMLSchema#integer> .\n'
        wire = b"TIXRDF11" + struct.pack(">IIII", 0, 1, len(line), 1) + sha256(line).digest()
        self.assertEqual(item["raw_sha256"], sha256(DUP).hexdigest())
        self.assertEqual(item["wire_sha256"], sha256(line).hexdigest())
        self.assertEqual(item["manifest_sha256"], sha256(wire).hexdigest())

    def test_order_duplicate_and_blank_scope(self):
        module = DUP + b"_:node <urn:p> <urn:o> .\n"
        data = files(module, module)
        normal = profile.family(data.__getitem__, "history")
        reverse = profile.family(dict(reversed(list(data.items()))).__getitem__, "history")
        self.assertEqual(profile.canonical(normal), profile.canonical(reverse))
        shuffled = profile.family(files(module, module, (B, A)).__getitem__, "history")
        self.assertEqual(normal["closure"], shuffled["closure"])
        self.assertEqual(normal["closure"]["statements"], 5)
        self.assertEqual(normal["duplicates"], 1)
        self.assertEqual(normal["selected"], [normal["closure"]["id"]])
        self.assertEqual([v["id"] for v in normal["files"].values()],
                         ["file:" + path for path in sorted(data)])

    def test_specification_can_outgrow_immutable_history_partitions(self):
        data = {k.replace("history", "specification"): v.replace(b"history", b"specification")
                for k, v in files(rows(20477), DUP).items()}
        report = profile.family(data.__getitem__, "specification")
        self.assertEqual(report["closure"]["statements"], 20480)
        self.assertEqual(report["closure"]["exceeded"], [])
        data[A.replace("history", "specification")] = rows(20478)
        over = profile.family(data.__getitem__, "specification")
        self.assertEqual(over["closure"]["exceeded"], ["statements"])

    def test_fallback_keeps_over_budget_file(self):
        data = files(rows(8193), DUP)
        report = profile.family(data.__getitem__, "history")
        self.assertEqual(report["oversized_files"], [A])
        self.assertEqual(report["selected"], [report["files"][p]["id"] for p in sorted(data)])
        self.assertEqual(report["files"][A]["exceeded"], ["statements"])
        self.assertEqual(report["files"][A]["part_statements"], [256]*32+[1])

    def test_oversized_statement_does_not_make_a_bogus_manifest(self):
        data = files(b'<urn:a> <urn:p> "' + b"x"*49152 + b'" .\n', DUP)
        report = profile.family(data.__getitem__, "history")
        self.assertEqual(report["oversized_files"], [A])
        self.assertIsNone(report["files"][A]["manifest_sha256"])
        self.assertIn("part_bytes", report["closure"]["exceeded"])

    def test_oversized_blank_set_retains_transport_metrics(self):
        nodes = b"".join(f"_:a{i} <urn:p> <urn:o> .\n".encode() for i in range(257))
        report = profile.family(files(nodes, DUP).__getitem__, "history")
        item = report["files"][A]
        self.assertEqual(item["exceeded"], ["blank_nodes"])
        self.assertEqual(item["part_statements"], [256, 1])
        expected = nodes.replace(b"_:a", b"_:b")
        self.assertEqual(item["wire_sha256"], sha256(expected).hexdigest())

    def test_current_revision(self):
        result = profile.repository_workloads("HEAD")
        self.assertRegex(result["revision"], "^[0-9a-f]{40}$")
        self.assertEqual(set(result["families"]), {"history", "specification", "vocabulary"})
        history = result["families"]["history"]
        self.assertGreater(len(history["files"]), 1)
        self.assertIn("statements", history["closure"]["exceeded"])
        for family in result["families"].values():
            unique = sum(file["statements"] for file in family["files"].values()) - family["duplicates"]
            self.assertEqual(unique, family["closure"]["statements"])


if __name__ == "__main__":
    unittest.main()
