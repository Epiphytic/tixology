import hashlib
import os
import pathlib
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
try:
    import credentials as c
except ModuleNotFoundError:
    c = None


class CredentialTests(unittest.TestCase):
    def setUp(self):
        self.assertIsNotNone(c, 'onboarding CLI required')
        self.account = 'a' * 32
        self.zone = 'b' * 32
        self.worker = 'c' * 32
        self.groups = {'Workers Admin': '1' * 32, 'Workers Routes Write': '2' * 32,
                       'Workers R2 Storage Bucket Item Write': '3' * 32,
                       'Individual Workers Editor': '4' * 32}

    def test_dev_policy_only_allows_one_worker(self):
        policy = c.policies('github-dev', self.account, self.groups, worker_tag=self.worker)
        self.assertEqual(policy, [{'effect': 'allow', 'permission_groups': [{'id': '4' * 32}],
                                 'resources': {'com.cloudflare.api.account.' + self.account: {
                                     'com.cloudflare.edge.worker.script.' + self.worker: '*'}}}])
        with self.assertRaises(ValueError):
            c.policies('github-dev', self.account, self.groups, worker_tag='*')

    def test_terraform_limited_to_account_and_configured_zones(self):
        policies = c.policies('terraform', self.account, self.groups, zones=[self.zone])
        self.assertEqual([p['resources'] for p in policies], [
            {'com.cloudflare.api.account.' + self.account: '*'},
            {'com.cloudflare.api.account.zone.' + self.zone: '*'}])

    def test_state_only_allows_one_bucket_and_s3_secret_is_derived(self):
        policy, = c.policies('r2', self.account, self.groups, bucket='test-state')
        self.assertEqual(policy['resources'], {
            'com.cloudflare.edge.r2.bucket.' + self.account + '_default_test-state': '*'})
        self.assertEqual(c.r2_credentials({'id': self.zone, 'value': 'sample-key'}), {
            'R2_ACCESS_KEY_ID': self.zone,
            'R2_SECRET_ACCESS_KEY': hashlib.sha256(b'sample-key').hexdigest()})

    def test_private_atomic_env_preserves_comments_and_quotes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / '.env'
            path.write_bytes(b'# hello\r\nUNRELATED="a=b"\r\nCLOUDFLARE_API_TOKEN=\r\n')
            c.save_env(path, path.read_bytes(), {'CLOUDFLARE_API_TOKEN': 'abc'})
            self.assertEqual(path.read_bytes(), b'# hello\r\nUNRELATED="a=b"\r\nCLOUDFLARE_API_TOKEN=abc\n')
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_delivery_failure_revokes_child(self):
        api = Mock(side_effect=[{'id': self.zone, 'value': 'secret'}, {'id': self.zone}])
        def fail(_):
            raise RuntimeError('delivery failed')
        with self.assertRaisesRegex(RuntimeError, 'delivery failed'):
            c.issue(api, '/tokens', 'name', [], fail)
        self.assertEqual(api.call_args.args, ('DELETE', '/tokens/' + self.zone))

    def test_refuses_public_bucket(self):
        api = Mock(side_effect=[{'name':'test-state'}, {'enabled': True}])
        with self.assertRaisesRegex(ValueError, 'public'):
            c.ensure_private_bucket(api, self.account, 'test-state')

    def test_r2_probe_compares_bytes_and_removes_probe(self):
        commands = []
        def curl(argv, **kwargs):
            commands.append(argv)
            return Mock(stdout=b'corrupt payload')
        with patch.object(c.subprocess, 'run', side_effect=curl):
            with self.assertRaisesRegex(ValueError, 'round trip'):
                c.verify_r2(self.account, 'test-state', {'R2_ACCESS_KEY_ID': self.zone,
                            'R2_SECRET_ACCESS_KEY': '1' * 64})
        self.assertEqual([cmd[cmd.index('--request') + 1] for cmd in commands], ['PUT','GET','DELETE'])
        self.assertNotIn('1' * 64, repr(commands))
        self.assertEqual(len({cmd[-1] for cmd in commands}), 1)

    def test_issuer_and_secret_never_reach_github_subprocess_environment_or_argv(self):
        secrets = {c.ISSUER: 'parent-value', c.SECRET: 'terraform-value',
                   'CLOUDFLARE_R2_BOOTSTRAP_TOKEN': 'bucket-admin-value'}
        with patch.dict(os.environ, secrets), patch.object(c.subprocess,'run') as run:
            c.gh('secret', 'set', c.SECRET, '--env', 'dev', data='child-value')
        args = run.call_args
        self.assertEqual(args.kwargs['input'], 'child-value')
        for value in [*secrets.values(), 'child-value']:
            self.assertNotIn(value, args.args[0])
            self.assertNotIn(value, args.kwargs['env'].values())

    def test_github_issues_after_origin_matches_existing_dev_worker(self):
        repo = 'example/repo'
        config = {'DEV_HOSTNAME':'dev.example.org','DEV_WORKER_NAME':'dev-svc',
                  c.SECRET:'terraform-value'}
        provision = Mock(side_effect=[
            [{'id': 'dev-svc', 'tag': self.worker}],
            [{'hostname':'dev.example.org', 'service':'prod-svc'}]])
        def gh(*args, **kwargs):
            if args[0] == 'repo':
                return repo
            if args[0] == 'secret':
                return '[]'
            if args[1].endswith('deployment-branch-policies'):
                return '{"total_count":1,"branch_policies":[{"type":"branch","name":"main"}]}'
            return '{"deployment_branch_policy":{"custom_branch_policies":true,"protected_branches":false}}'
        api = Mock()
        with patch.object(c, 'gh', side_effect=gh), patch.object(c,'cloudflare', return_value=provision):
            with self.assertRaisesRegex(ValueError, 'domain'):
                c.configure_dev(config, self.account, api, '/tokens', self.groups, repo)
        api.assert_not_called()

    def test_local_delivery_validates_issuer_response_id_before_persisting(self):
        api = Mock(return_value={'status':'active','id':self.worker})
        with patch.object(c, 'cloudflare', return_value=api):
            with self.assertRaisesRegex(ValueError, 'verification'):
                c.verify_identity(self.account, {'value':'child', 'id':self.zone})
        self.assertEqual(api.call_args.args, ('GET', f'/accounts/{self.account}/tokens/verify'))

    def test_dev_delivery_rejects_broadened_live_policy(self):
        grants = c.policies('github-dev', self.account, self.groups, worker_tag=self.worker)
        broad = dict(grants[0], resources={'com.cloudflare.api.account.'+self.account:'*'})
        with self.assertRaisesRegex(ValueError, 'scope'):
            c.verify_dev_scope({'policies':[broad]}, grants)
        retrieved = dict(grants[0], id=self.zone, permission_groups=[
            {'id':'4'*32, 'name':'Individual Workers Editor'}])
        c.verify_dev_scope({'policies':[retrieved]}, grants)

    def test_tag_environment_policy_is_insufficient(self):
        with self.assertRaises(ValueError):
            c.require_main_only({'deployment_branch_policy': {'custom_branch_policies':True,
                                  'protected_branches':False}},
                                {'total_count':1, 'branch_policies':[{'name':'main','type':'tag'}]})

if __name__ == '__main__':
    unittest.main()
