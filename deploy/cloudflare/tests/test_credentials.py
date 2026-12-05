import hashlib
import io
import os
from contextlib import redirect_stderr
import subprocess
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
        self.groups = {'Workers Scripts Write': '1' * 32, 'Workers Routes Write': '2' * 32,
                       'Workers R2 Storage Bucket Item Write': '3' * 32}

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
            c.issue(api, self.account, 'name', [], fail)
        self.assertEqual(api.call_args.args, ('accounts', 'tokens', 'delete', self.zone, '--force'))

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

    def test_r2_probe_retries_temporary_new_token_authorization(self):
        values = {}
        def curl(argv, **kwargs):
            method = argv[argv.index('--request') + 1]
            if not values:
                values['pending'] = True
                raise subprocess.CalledProcessError(22, argv, output=b'401')
            if method == 'PUT':
                values['body'] = pathlib.Path(argv[argv.index('--upload-file')+1]).read_bytes()
            return Mock(stdout=(values['body'] if method == 'GET' else b'') + b'200')
        with patch.object(c.subprocess,'run',side_effect=curl) as run, patch('time.sleep'):
            c.verify_r2(self.account, 'test-state', {'R2_ACCESS_KEY_ID': self.zone,
                        'R2_SECRET_ACCESS_KEY':'1'*64})
        self.assertEqual(run.call_count,4)

    def test_child_identity_overrides_exported_global_keys_and_aliases(self):
        aliases = dict.fromkeys(['CF_API_KEY','CF_EMAIL','CF_API_TOKEN','CF_ACCOUNT_ID',
                                 'CLOUDFLARE_EMAIL','CLOUDFLARE_API_KEY'], 'unexpected')
        with patch.dict(os.environ, aliases), patch.object(c.subprocess,'run',return_value=Mock(stdout='{}')) as run:
            c.cf('accounts','tokens','verify',account=self.account,token='narrow-child')
        env=run.call_args.kwargs['env']
        self.assertEqual(env['CLOUDFLARE_API_TOKEN'], 'narrow-child')
        self.assertFalse(set(aliases).intersection(env))

    def test_empty_delete_result_checks_absence_before_confirming(self):
        argv = ['accounts','tokens','get',self.zone]
        missing = subprocess.CalledProcessError(1, argv, stderr=(
            f'404 Not Found · HTTP /accounts/{self.account}/tokens/{self.zone}'))
        def run(argv, **kwargs):
            if 'create' in argv:
                return Mock(stdout='{"id":"' + self.zone + '","value":"new-secret"}')
            if 'delete' in argv:
                self.assertIn('--force',argv)
                return Mock(stdout='')
            raise missing
        log = io.StringIO()
        with patch.object(c.subprocess,'run', side_effect=run) as runner, redirect_stderr(log):
            with self.assertRaisesRegex(RuntimeError,'delivery'):
                c.issue(c.cf,self.account,'sample',[],Mock(side_effect=RuntimeError('delivery')))
        self.assertEqual(runner.call_args.args[0], ['cf',*argv])
        self.assertEqual(log.getvalue(),'')

    def test_failed_probe_and_cleanup_report_primary_error(self):
        def curl(argv, **kwargs):
            method = argv[argv.index('--request')+1]
            if method=='GET':
                raise subprocess.CalledProcessError(22,argv,output=b'500')
            if method=='DELETE':
                raise subprocess.CalledProcessError(22,argv,output=b'503')
            return Mock(stdout=b'200')
        with patch.object(c.subprocess,'run',side_effect=curl), redirect_stderr(io.StringIO()) as log:
            with self.assertRaisesRegex(RuntimeError,'GET.*500'):
                c.verify_r2(self.account,'test-state',
                            {'R2_ACCESS_KEY_ID':self.zone,'R2_SECRET_ACCESS_KEY':'1'*64})
        self.assertIn('cleanup',log.getvalue())
        self.assertNotIn('1'*64,log.getvalue())

    def test_local_delivery_validates_issuer_response_id_before_persisting(self):
        api = Mock(return_value={'status':'active','id':'c' * 32})
        with patch.object(c, 'cf', api):
            with self.assertRaisesRegex(ValueError, 'verification'):
                c.verify_identity(self.account, {'value':'child', 'id':self.zone})
        self.assertEqual(api.call_args.args, ('accounts', 'tokens', 'verify'))
        self.assertEqual(api.call_args.kwargs['token'],'child')

if __name__ == '__main__':
    unittest.main()
