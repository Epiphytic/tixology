import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from hashlib import sha256

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from test_repository_ontology_sync import FAMILY, MODULE, git, save, fixture
from test_repository_ontology_transport import SourceFixture, DESTINATION, SOURCE
from repository_ontology_transport import SignedSource
from publish_ontology import canonical_graph_bytes
from test_repository_ontology_sync import graph

try:
    import sync_repository_ontology as sync
except ModuleNotFoundError as error:
    if error.name != "sync_repository_ontology":
        raise
    sync = None


class SyncRepositoryOntology(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(sync, "normal repository sync operations are not implemented")
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.state = self.repo / ".git" / "agreement.json"
        self.files = fixture()
        self.revision = self.commit(self.files)
        self.binding = sync.Binding("https://tix.example", "test", "1" * 64, FAMILY, DESTINATION, SOURCE)

    def commit(self, files):
        git(self.repo, "init", "-q")
        save(self.repo, files)
        git(self.repo, "add", ".")
        git(self.repo, "-c", "user.name=Fixture", "-c", "user.email=fixture@example.com",
            "commit", "-qm", "fixture")
        return git(self.repo, "rev-parse", "HEAD").decode().strip()

    def session(self, files, version=7):
        peer = SourceFixture([canonical_graph_bytes(graph(files))])
        peer.version = version
        return (sync.SyncSession(self.repo, self.state, self.binding,
                                 SignedSource(peer.request, DESTINATION, SOURCE)), peer)

    def test_establish_agreement_then_check_without_reading_parts(self):
        session, peer = self.session(self.files)
        session.adopt(self.revision)
        saved = json.loads(self.state.read_text())
        self.assertEqual(saved["git_revision"], self.revision)
        self.assertEqual(saved["remote_version"], 7)
        self.assertTrue(any(call[1].endswith("/part") for call in peer.calls))
        peer.calls.clear()
        check = session.check()
        self.assertFalse(check["repository_changed"])
        self.assertFalse(check["service_changed"])
        self.assertEqual(len(peer.calls), 1)
        self.assertFalse(peer.calls[0][1].endswith("/part"))

    def test_mismatching_adoption_does_not_write_state(self):
        other = {**self.files, MODULE: self.files[MODULE].replace(b'"01"', b'"09"')}
        session, _ = self.session(other)
        with self.assertRaisesRegex(ValueError, "agreed graph"):
            session.adopt(self.revision)
        self.assertFalse(self.state.exists())

    def test_pull_generates_patch_from_common_base_and_does_not_move_agreement(self):
        initial, _ = self.session(self.files)
        initial.adopt(self.revision)
        before = self.state.read_bytes()
        other = {**self.files, MODULE: self.files[MODULE].replace(b'"01"', b'"09"')}
        session, peer = self.session(other, version=8)
        result = session.pull()
        self.assertFalse(result.conflicts)
        self.assertTrue(result.patch)
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual((self.repo / MODULE).read_bytes(), self.files[MODULE])
        self.assertEqual(peer.calls[-1][2]["version"], 8)
        git(self.repo, "apply", "--check", "-", data=result.patch)

    def test_pull_with_only_local_change_has_no_patch_and_uses_no_payload(self):
        session, peer = self.session(self.files)
        session.adopt(self.revision)
        save(self.repo, {**self.files, MODULE: self.files[MODULE] + b"# local\n"})
        peer.calls.clear()
        self.assertTrue(session.check()["repository_changed"])
        self.assertFalse(session.pull().patch)
        self.assertFalse(any(call[1].endswith("/part") for call in peer.calls))

    def test_push_uses_current_version_and_reconciles_a_lost_response(self):
        class LostResponsePublisher:
            def __init__(self, peer):
                self.peer = peer
                self.calls = []

            def verify_revision(self, revision):
                pass

            def prepare(self, raw):
                wire = b"TIXRDFCP1" + b"\x00\x00\x00\x01" + sha256(raw).digest()
                return sha256(wire).hexdigest()

            def upload(self, raw, expected_version, operation):
                self.calls.append((expected_version, operation))
                if self.peer.version != expected_version:
                    raise AssertionError("unexpected version")
                self.peer.version += 1
                self.peer.parts = [raw]
                self.peer.digests = [sha256(raw).hexdigest()]
                raise OSError("lost response after commit")

        session, peer = self.session(self.files)
        session.adopt(self.revision)
        revision = self.commit({**self.files, MODULE: self.files[MODULE].replace(b'"01"', b'"09"')})
        publisher = LostResponsePublisher(peer)
        with self.assertRaisesRegex(OSError, "lost response"):
            session.push(revision, publisher)
        self.assertEqual(session.agreement()["remote_version"], 7)
        self.assertEqual(session.push(revision, publisher)["remote_version"], 8)
        self.assertEqual(len(publisher.calls), 1)
        self.assertEqual(publisher.calls[0][0], 7)

    def test_push_refuses_peer_change_without_uploading(self):
        initial, _ = self.session(self.files)
        initial.adopt(self.revision)
        local = self.commit({**self.files, MODULE: self.files[MODULE].replace(b'"01"', b'"09"')})
        peer, _ = self.session({**self.files, MODULE: self.files[MODULE].replace(b'"01"', b'"08"')}, 8)

        class RefusedPublisher:
            def verify_revision(self, revision):
                pass

            def prepare(self, raw):
                return "a" * 64

            def upload(self, *args):
                raise AssertionError("a changed peer would be overwritten")

        with self.assertRaisesRegex(ValueError, "Tix changed"):
            peer.push(local, RefusedPublisher())

    def test_push_cannot_undo_a_pulled_commit_not_yet_on_main(self):
        adopted = {**self.files, MODULE: self.files[MODULE].replace(b'"01"', b'"09"')}
        local = self.commit(adopted)
        session, peer = self.session(adopted, 8)
        session.adopt(local)
        before = self.state.read_bytes()
        peer.calls.clear()

        class MainPublisher:
            def verify_revision(self, revision):
                pass

            def prepare(self, raw):
                return "a" * 64

            def upload(self, *args):
                raise AssertionError("push would undo the peer's reviewed edit")

        with self.assertRaisesRegex(ValueError, "does not contain the agreed"):
            session.push(self.revision, MainPublisher())
        self.assertEqual(self.state.read_bytes(), before)
        self.assertFalse(peer.calls)


if __name__ == "__main__":
    unittest.main()
