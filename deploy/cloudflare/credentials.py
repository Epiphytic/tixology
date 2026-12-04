#!/usr/bin/env python3
"""Issue account-owned deployment credentials from an operator checkout."""
import argparse
import discovery
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import secrets
import subprocess
import sys
import tempfile
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPRedirectHandler, Request


ROOT = Path(__file__).resolve().parents[2]
SECRET = 'CLOUDFLARE_API_TOKEN'
ISSUER = 'CLOUDFLARE_TOKEN_ISSUER'


def hex_id(value):
    if not re.fullmatch('[0-9a-f]{32}', value or ''):
        raise ValueError('Expected a lowercase 32-digit Cloudflare resource ID')
    return value


def bucket_name(value):
    if not re.fullmatch('[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', value or ''):
        raise ValueError('Set R2_STATE_BUCKET to a valid dedicated bucket name')
    return value


def policies(mode, account, groups, *, zones=(), worker_tag='', bucket=''):
    account_key = 'com.cloudflare.api.account.' + hex_id(account)

    def allow(group, resources):
        return {'effect': 'allow', 'resources': resources,
                'permission_groups': [{'id': hex_id(groups[group])}]}

    if mode == 'terraform':
        if not zones:
            raise ValueError('Set the deployment zone IDs in .env')
        return [allow('Workers Admin', {account_key: '*'}),
                allow('Workers Routes Write', {'com.cloudflare.api.account.zone.' + hex_id(z): '*'
                                              for z in zones})]
    if mode == 'r2':
        resource = f'com.cloudflare.edge.r2.bucket.{account}_default_{bucket_name(bucket)}'
        return [allow('Workers R2 Storage Bucket Item Write', {resource: '*'})]
    if mode == 'github-dev':
        resource = 'com.cloudflare.edge.worker.script.' + hex_id(worker_tag)
        return [allow('Individual Workers Editor', {account_key: {resource: '*'}})]
    raise ValueError('Unknown credential purpose')


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def cloudflare(token, *, read_only=False):
    opener = build_opener(NoRedirect)
    def call(method, path, payload=None, *, with_page=False):
        if read_only and (method != 'GET' or payload is not None):
            raise ValueError('Discovery uses a read-only Cloudflare client')
        request = Request('https://api.cloudflare.com/client/v4' + path,
                          method=method, data=json.dumps(payload).encode() if payload else None,
                          headers={'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        with opener.open(request, timeout=30) as response:
            body = json.load(response)
        if body.get('success') is not True:
            raise RuntimeError('Cloudflare rejected ' + method + ' ' + path)
        return body if with_page else body['result']
    return call


def issue(api, path, name, grants, deliver):
    result = api('POST', path, {'name': name, 'policies': grants})
    token_id = hex_id(result['id'])
    try:
        if not re.fullmatch(r'[a-zA-Z0-9_\-]+', result['value']):
            raise ValueError('Invalid token value returned by Cloudflare')
        deliver(result)
    except BaseException:
        try:
            api('DELETE', path + '/' + token_id)
        except Exception:
            print(f'Could not confirm revocation. Inspect token ID {token_id}.', file=sys.stderr)
        raise


def verify_identity(account, token):
    identity = cloudflare(token['value'])('GET', f'/accounts/{account}/tokens/verify')
    if identity.get('status') != 'active' or identity.get('id') != token['id']:
        raise ValueError('Issued token failed identity verification')


def r2_credentials(token):
    return {'R2_ACCESS_KEY_ID': hex_id(token['id']),
            'R2_SECRET_ACCESS_KEY': hashlib.sha256(token['value'].encode()).hexdigest()}


def ensure_private_bucket(api, account, name):
    buckets = '/accounts/' + hex_id(account) + '/r2/buckets'
    path = buckets + '/' + bucket_name(name)
    try:
        result = api('GET', path)
    except HTTPError as exc:
        if exc.code != 404:
            raise
        result = api('POST', buckets, {'name': name})
    if result['name'] != name or result.get('jurisdiction', 'default') not in ('default', None):
        raise ValueError('Expected the configured default-jurisdiction bucket')
    if api('GET', path + '/domains/managed')['enabled'] is not False:
        raise ValueError('State bucket is public through r2.dev')
    if api('GET', path + '/domains/custom')['domains']:
        raise ValueError('State bucket has custom domains')


def verify_r2(account, bucket, keys):
    """Exercise object write, exact binary read and deletion under a unique probe key."""
    key_id = hex_id(keys['R2_ACCESS_KEY_ID'])
    secret = keys['R2_SECRET_ACCESS_KEY']
    if not re.fullmatch('[a-f0-9]{64}', secret):
        raise ValueError('Invalid R2 secret access key')
    base = f'https://{hex_id(account)}.r2.cloudflarestorage.com/{bucket_name(bucket)}'
    url = base + '/.tixology-onboarding/' + secrets.token_hex(16)
    # curl reads its credential over stdin. The nonce and probe file contain no secrets.
    auth = f'user = "{key_id}:{secret}"\n'.encode()
    common = ['curl', '--disable', '--silent', '--show-error', '--fail', '--max-time', '30',
              '--aws-sigv4', 'aws:amz:auto:s3', '--config', '-']
    def send(method, *extra):
        return subprocess.run([*common, '--request', method, *extra, url], input=auth,
                              env=scrub_env(), check=True, stdout=subprocess.PIPE).stdout
    expected = secrets.token_bytes(64)
    with tempfile.NamedTemporaryFile() as body:
        body.write(expected)
        body.flush()
        try:
            send('PUT', '--header', 'x-amz-content-sha256: ' + hashlib.sha256(expected).hexdigest(),
                 '--upload-file', body.name)
            if send('GET') != expected:
                raise ValueError('R2 probe failed its binary round trip')
        finally:
            send('DELETE')


def settings(raw):
    result = {}
    for line in raw.decode().splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, sep, value = line.partition('=')
        if not sep or key in result or not re.fullmatch('[A-Z_][A-Z_0-9]*', key) or '\0' in value:
            raise ValueError('Expected unique literal assignments in .env')
        if value.startswith(('"', "'")):
            if len(value) < 2 or value[0] != value[-1]:
                raise ValueError('Unclosed quote in .env')
            value = value[1:-1]
        result[key] = value
    return result


def save_env(path, raw, changes):
    lines = raw.splitlines(keepends=True)
    changes = changes.copy()
    for i, line in enumerate(lines):
        name = line.partition(b'=')[0].decode()
        if name in changes:
            lines[i] = f'{name}={changes.pop(name)}\n'.encode()
    if lines and not lines[-1].endswith(b'\n'):
        lines[-1] += b'\n'
    lines.extend(f'{key}={value}\n'.encode() for key, value in changes.items())
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.env.stage-', delete=False) as out:
        staged = Path(out.name)
        try:
            out.writelines(lines)
            out.flush()
            os.fsync(out.fileno())
            os.replace(staged, path)
        finally:
            staged.unlink(missing_ok=True)


def require_main_only(env, branches):
    policy = env['deployment_branch_policy']
    rules = [(p.get('type'), p.get('name')) for p in branches['branch_policies']]
    if (policy != {'protected_branches': False, 'custom_branch_policies': True}
            or branches['total_count'] != 1 or rules != [('branch', 'main')]):
        raise ValueError('Restrict the GitHub dev environment to the main branch')


def scrub_env():
    return {k: v for k, v in os.environ.items()
            if k not in {ISSUER, SECRET, 'CLOUDFLARE_R2_BOOTSTRAP_TOKEN', 'GH_DEBUG',
                         'GH_REPO', 'GH_HOST', 'R2_SECRET_ACCESS_KEY', 'AWS_SECRET_ACCESS_KEY'}}


def gh(*args, data=None):
    env = scrub_env()
    return subprocess.run(['gh', *args], cwd=ROOT, env=env, check=True, input=data,
                          text=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL).stdout


def verify_dev_scope(metadata, requested):
    actual = [{'effect': p['effect'], 'resources': p['resources'],
               'permission_groups': [{'id': group['id']} for group in p['permission_groups']]}
              for p in metadata['policies']]
    if actual != requested:
        raise ValueError('Cloudflare returned a different dev token scope')


def configure_dev(config, account, api, path, groups, repo):
    if not re.fullmatch(r'[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+', repo or ''):
        raise ValueError('Pass --repo OWNER/REPOSITORY for the intended release repository')
    if gh('repo', 'view', '--json', 'nameWithOwner', '--jq', '.nameWithOwner').strip().lower() != repo.lower():
        raise ValueError('--repo differs from the checkout repository')
    prefix = f'repos/{repo}/environments/dev'
    require_main_only(json.loads(gh('api', prefix)),
                      json.loads(gh('api', prefix + '/deployment-branch-policies')))
    worker = config.get('DEV_WORKER_NAME', '')
    host = config.get('DEV_HOSTNAME', '')
    if not re.fullmatch('[a-z0-9-]{1,63}', worker) or not re.fullmatch('[a-z0-9.-]+', host):
        raise ValueError('Set DEV_WORKER_NAME and DEV_HOSTNAME')
    if worker == config.get('PROD_WORKER_NAME') or host == config.get('PROD_HOSTNAME'):
        raise ValueError('Dev and prod require distinct Workers and hostnames')
    secrets = json.loads(gh('secret', 'list', '--repo', repo, '--env', 'dev', '--json', 'name'))
    if any(s['name'] == SECRET for s in secrets):
        print('The dev environment already contains the deployment secret. No credential issued.')
        return
    provision = cloudflare(config[SECRET])
    scripts = provision('GET', f'/accounts/{account}/workers/scripts')
    tags = [s['tag'] for s in scripts if s.get('id') == worker]
    if len(tags) != 1:
        raise ValueError('Bootstrap the configured dev Worker with Terraform first')
    domains = provision('GET', f'/accounts/{account}/workers/domains?' + urlencode({'hostname': host}))
    if not any(d['hostname'] == host and d['service'] == worker for d in domains):
        raise ValueError('The dev custom domain does not serve the configured Worker')
    grants = policies('github-dev', account, groups, worker_tag=tags[0])
    for key, value in [('DEV_HOSTNAME', host), ('DEV_WORKER_NAME', worker), ('CLOUDFLARE_ACCOUNT_ID', account)]:
        gh('variable', 'set', key, '--env', 'dev', '--repo', repo, '--body', value)

    def deliver(token):
        verify_dev_scope(api('GET', path + '/' + token['id']), grants)
        verify_identity(account, token)
        gh('secret', 'set', SECRET, '--env', 'dev', '--repo', repo, data=token['value'])

    issue(api, path, f'{repo} dev release', grants, deliver)


def onboard(args):
    path = ROOT / '.env'
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Use a regular .env file')
    subprocess.run(['git', 'check-ignore', '-q', '.env'], cwd=ROOT, env=scrub_env(), check=True)
    raw = path.read_bytes() if path.exists() else (ROOT / '.env.example').read_bytes()
    config = settings(raw)
    if args.command == 'discover':
        api = cloudflare(discovery.oauth_token(scrub_env()), read_only=True)
        changes = discovery.discover(args, config, api, hex_id, bucket_name)
        if changes or not path.exists():
            save_env(path, raw, changes)
        print('Verified the Cloudflare account, dev and prod zones, and local state bucket name.')
        return
    account = hex_id(config.get('CLOUDFLARE_ACCOUNT_ID'))
    if args.command == 'terraform' and config.get(SECRET):
        print('A local provisioning token is already configured.')
        return
    if args.command == 'r2' and (config.get('R2_ACCESS_KEY_ID') or config.get('R2_SECRET_ACCESS_KEY')):
        if not config.get('R2_ACCESS_KEY_ID') or not config.get('R2_SECRET_ACCESS_KEY'):
            raise ValueError('Incomplete local R2 credentials')
        print('Local R2 credentials are already configured.')
        return
    issuer = os.getenv(ISSUER)
    if not issuer and not sys.stdin.isatty():
        raise ValueError(f'Set {ISSUER} through your secret manager or run interactively')
    api = cloudflare(issuer or getpass.getpass('Cloudflare token issuer credential: '))
    tokens = f'/accounts/{account}/tokens'
    roles = {'terraform': ['Workers Admin', 'Workers Routes Write'],
             'r2': ['Workers R2 Storage Bucket Item Write'],
             'github-dev': ['Individual Workers Editor']}[args.command]
    groups = {}
    for role in roles:
        available = api('GET', tokens + '/permission_groups?' + urlencode({'name':role}))
        matches = [g for g in available if g['name'] == role and g.get('is_selectable') is not False]
        if len(matches) != 1:
            raise ValueError('Issuer cannot select the required permission ' + role)
        groups[role] = matches[0]['id']
    if args.command == 'github-dev':
        configure_dev(config, account, api, tokens, groups, args.repo)
    elif args.command == 'terraform':
        zones = {value for key, value in config.items() if key.endswith('_ZONE_ID') and value}
        grants = policies('terraform', account, groups, zones=zones)
        def deliver_terraform(token):
            verify_identity(account, token)
            save_env(path, raw, {SECRET: token['value']})
        issue(api, tokens, 'Tixology local Terraform', grants, deliver_terraform)
    else:
        bucket = bucket_name(config.get('R2_STATE_BUCKET'))
        bootstrap = os.getenv('CLOUDFLARE_R2_BOOTSTRAP_TOKEN')
        ensure_private_bucket(cloudflare(bootstrap) if bootstrap else api, account, bucket)
        grants = policies('r2', account, groups, bucket=bucket)
        def deliver_state(token):
            keys = r2_credentials(token)
            verify_r2(account, bucket, keys)
            save_env(path, raw, keys)
        issue(api, tokens, 'Tixology state ' + bucket, grants, deliver_state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    discover = commands.add_parser('discover', help='discover account and zone IDs using Wrangler OAuth')
    discover.add_argument('--account-id', help='choose an accessible Cloudflare account')
    discover.add_argument('--dev-hostname', help='development DNS hostname')
    discover.add_argument('--prod-hostname', help='production DNS hostname')
    discover.add_argument('--state-bucket', help='name of the private R2 state bucket')
    commands.add_parser('terraform', help='mint a local provisioning token')
    commands.add_parser('r2', help='bootstrap a private state bucket and its local access keys')
    commands.add_parser('github-dev', help='install a dev-only release token').add_argument('--repo', required=True)
    args = parser.parse_args()
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(ROOT / '.env.lock', flags, 0o600), 'r+') as lock:
        if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
            raise ValueError('Expected a regular .env.lock')
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        onboard(args)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, RuntimeError, KeyError, OSError, URLError, subprocess.SubprocessError) as exc:
        sys.exit(f'Credential onboarding failed: {exc}')
