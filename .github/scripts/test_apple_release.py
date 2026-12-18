"""Exercise the signing gate without an Apple identity or GitHub token."""
import hashlib
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import apple_release as ar


class Signing(unittest.TestCase):
    def setUp(self):
        self.sha = 'c' * 40
        self.repo = {'id': 1481722192, 'full_name': 'Epiphytic/tixology'}
        self.run = dict(id=10, repository=self.repo, head_repository=self.repo,
                        event='push', head_branch='main', head_sha=self.sha, run_attempt=2,
                        path='.github/workflows/release.yml', status='completed', conclusion='success')
        self.assets = [dict(name=n, id=i, digest='sha256:' + hashlib.sha256(n.encode()).hexdigest(),
                            size=len(n), state='uploaded') for i, n in enumerate(sorted(ar.ORIGINALS), 1)]
        self.release = dict(id=7, tag_name='v2.0.0', name='v2.0.0', target_commitish=self.sha,
                            draft=False, prerelease=False, author=dict(login='github-actions[bot]', id=41898282),
                            assets=self.assets, body='[Verification results](https://github.com/Epiphytic/tixology/actions/runs/10)')
        self.target = dict(type='commit', sha=self.sha)
        self.compare = {'status': 'ahead', 'base_commit': {'sha': self.sha}}
        self.responses = {f'compare/{self.sha}...main?per_page=1': self.compare,'releases/latest': self.release, 'actions/runs/10': self.run,
                          'git/ref/tags/v2.0.0': {'object': self.target},
                          'actions/runs/10/jobs?filter=latest&per_page=100':
                              {'jobs': [dict(name='publish', conclusion='success',
                                             steps=[dict(name='Publish attested release assets', conclusion='success')])]}}
        self.patch('api', side_effect=self.responses.__getitem__)
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.sign = self.patch('sign')
        self.patch('download', side_effect=lambda a, p: p.write_bytes(p.name.encode()))
        self.verify = self.patch('attest')
        self.patch('check_arch')

    def patch(self, name, **kwargs):
        mock = patch.object(ar, name, **kwargs)
        self.addCleanup(mock.stop)
        return mock.start()

    def test_gate(self):
        ar.process(self.root, 'A' * 40)
        self.assertEqual(self.verify.call_count, 2)
        self.assertEqual(self.sign.call_count, 2)

    def test_reject_untrusted_release(self):
        for data, key, value in [
            (self.run, 'head_repository', dict(self.repo, id=1)), (self.run, 'event', 'pull_request'),
            (self.run, 'repository', dict(self.repo, full_name='fork/tixology')),
            (self.compare, 'status', 'diverged'), (self.run, 'head_branch', 'feature'), (self.run, 'path', '.github/workflows/other.yml'),
            (self.run, 'conclusion', 'failure'), (self.run, 'head_sha', 'd' * 40),
            (self.release, 'draft', True), (self.release, 'prerelease', True),
            (self.release, 'author', {'id': 1}), (self.target, 'sha', 'd' * 40),
            (self.assets[0], 'digest', 'sha256:' + 'd' * 64),
        ]:
            with self.subTest(key=key), patch.dict(data, {key: value}), self.assertRaises(ValueError):
                ar.process(self.root, 'A' * 40)
            self.sign.assert_not_called()

    def test_both_must_verify_before_signing(self):
        self.verify.side_effect = [None, ValueError('bad attestation')]
        with self.assertRaises(ValueError):
            ar.process(self.root, 'A' * 40)
        self.sign.assert_not_called()

    def test_release_change(self):
        self.verify.side_effect = lambda *args: self.release.update(id=8)
        with self.assertRaises(ValueError):
            ar.process(self.root, 'A' * 40)
        self.sign.assert_not_called()

    def test_certificate(self):
        asset = self.assets[0]
        cert = dict(runnerEnvironment='self-hosted', sourceRepositoryIdentifier='1481722192',
                    sourceRepositoryOwnerIdentifier='228616596', buildTrigger='push',
                    runInvocationURI='https://github.com/Epiphytic/tixology/actions/runs/10/attempts/1',
                    buildConfigURI='https://github.com/Epiphytic/tixology/.github/workflows/release.yml@refs/heads/main')
        subject = [{'name': asset['name'], 'digest': {'sha256': asset['digest'][7:]}}]
        result = dict(signature={'certificate': cert}, statement={'subject': subject})
        self.assertTrue(ar.trusted(result, asset, 10, 2))
        for k in cert:
            with patch.dict(cert, {k: 'wrong'}):
                self.assertFalse(ar.trusted(result, asset, 10, 2))
        self.assertFalse(ar.trusted(result, self.assets[1], 10, 2))

    def test_attached_copy_and_retry_after_lost_reply(self):
        self.release["body"] += "\n" + ar.MARKER
        def upload(*args, **kwargs):
            if args[-1] == "user":
                return b'{"id":62965078}'
            path = Path(args[args.index("--input") + 1])
            self.assertIn("https://uploads.github.com/repos/Epiphytic/tixology/releases/7/assets", args)
            self.assets.append(dict(name=ar.ARCHIVE, state="uploaded", uploader={"id": ar.PUBLISHER},
                                    id=77, digest=ar.digest(path), size=path.stat().st_size))
            raise TimeoutError()
        gh = self.patch("run", side_effect=upload)
        with self.assertRaises(TimeoutError):
            ar.process(self.root, 'A' * 40)
        ar.process(self.root, 'A' * 40)
        self.assertEqual(self.sign.call_count, 2)
        self.assertEqual(gh.call_count, 2)
        self.assertEqual(ar.digest(self.root / ar.ARCHIVE), self.assets[-1]["digest"])

    def test_no_signing_if_remote_copy_cannot_be_matched(self):
        self.release["body"] += "\n" + ar.MARKER
        self.assets.append(dict(name=ar.ARCHIVE, state="uploaded", uploader={"id": ar.PUBLISHER},
                                id=77, digest="sha256:" + "d"*64, size=100))
        with self.assertRaises(ValueError):
            ar.process(self.root, 'A' * 40)
        self.sign.assert_not_called()
