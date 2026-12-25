#!/usr/bin/env python3
"""Issue account-owned deployment credentials from an operator checkout."""
import argparse
import discovery
import fcntl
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
import time


ROOT = Path(__file__).resolve().parents[2]
SECRET = 'CLOUDFLARE_API_TOKEN'


def hex_id(value):
    if not re.fullmatch('[0-9a-f]{32}', value or ''):
        raise ValueError('Expected a lowercase 32-digit Cloudflare resource ID')
    return value


def bucket_name(value):
    if not re.fullmatch('[a-z0-9][a-z0-9-]{1,61}[a-z0-9]', value or ''):
        raise ValueError('Set R2_STATE_BUCKET to a valid dedicated bucket name')
    return value


def policies(mode, account, groups, *, zones=(), bucket=''):
    account_key = 'com.cloudflare.api.account.' + hex_id(account)

    def allow(group, resources):
        return {'effect': 'allow', 'resources': resources,
                'permission_groups': [{'id': hex_id(groups[group])}]}

    if mode == 'terraform':
        if not zones:
            raise ValueError('Set the deployment zone IDs in .env')
        return [allow('Workers Scripts Write', {account_key: '*'}),
                allow('Workers Routes Write', {'com.cloudflare.api.account.zone.' + hex_id(z): '*'
                                              for z in zones})]
    if mode == 'r2':
        resource = f'com.cloudflare.edge.r2.bucket.{account}_default_{bucket_name(bucket)}'
        return [allow('Workers R2 Storage Bucket Item Write', {resource: '*'})]
    raise ValueError('Unknown credential purpose')


def cf(*command, account=None, token=None, missing_bucket=False):
    env = scrub_env()
    credential = token or os.getenv(SECRET)
    if credential:
        env[SECRET] = credential
    if account:
        env['CLOUDFLARE_ACCOUNT_ID'] = hex_id(account)
    # Avoid loading deployment secrets or endpoint overrides from project .env.
    with tempfile.TemporaryDirectory() as directory:
        try:
            result = subprocess.run(['cf', *command], env=env, cwd=directory, check=True,
                                    text=True, capture_output=True, stdin=subprocess.DEVNULL)
        except FileNotFoundError:
            raise RuntimeError('Install the Cloudflare cf CLI, then run cf auth login') from None
        except subprocess.CalledProcessError as exc:
            detail = exc.stderr or ''
            if missing_bucket and '[10006]' in detail and '404 Not Found' in detail:
                return None
            if (command[:3] == ('accounts', 'tokens', 'get') and
                    f'404 Not Found · HTTP /accounts/{account}/tokens/{command[3]}' in detail):
                return None
            # A token creation response can contain the credential. Never echo raw diagnostics.
            raise RuntimeError(f'cf {command[0]} request failed. Check cf auth whoami, '
                               'cf auth scopes, and permissions for the selected account.') from None
    if not result.stdout.strip() and command[:3] == ('accounts', 'tokens', 'delete') and '--force' in command:
        return None
    try:
        value = json.loads(result.stdout)
        if value is None:
            raise RuntimeError('Expected a resource in the Cloudflare CLI response')
        return value
    except json.JSONDecodeError:
        raise RuntimeError(f'Expected JSON output from cf {command[0]}') from None


def issue(api, account, name, grants, deliver):
    result = api('accounts', 'tokens', 'create', '--name', name, '--policies', json.dumps(grants),
                 account=account)
    token_id = hex_id(result['id'])
    try:
        if not re.fullmatch(r'[a-zA-Z0-9_\-]+', result['value']):
            raise ValueError('Invalid token value returned by Cloudflare')
        deliver(result)
    except BaseException:
        try:
            revoked = api('accounts', 'tokens', 'delete', token_id, '--force', account=account)
            if revoked is None:
                if api('accounts', 'tokens', 'get', token_id, account=account) is not None:
                    raise RuntimeError('Token still exists after deletion')
            elif revoked.get('id') != token_id:
                raise RuntimeError('Cloudflare did not confirm revocation')
        except Exception:
            print(f'Could not confirm revocation. Inspect token ID {token_id}.', file=sys.stderr)
        raise


def verify_identity(account, token):
    identity = cf('accounts', 'tokens', 'verify', account=account, token=token['value'])
    if identity.get('status') != 'active' or identity.get('id') != token['id']:
        raise ValueError('Issued token failed identity verification')


def r2_credentials(token):
    return {'R2_ACCESS_KEY_ID': hex_id(token['id']),
            'R2_SECRET_ACCESS_KEY': hashlib.sha256(token['value'].encode()).hexdigest()}


def ensure_private_bucket(api, account, name):
    bucket_name(name)
    result = api('r2', 'buckets', 'get', name, account=account, missing_bucket=True)
    if result is None:
        result = api('r2', 'buckets', 'create', '--name', name, account=account)
    if result['name'] != name or result.get('jurisdiction', 'default') not in ('default', None):
        raise ValueError('Expected the configured default-jurisdiction bucket')
    if api('r2', 'buckets', 'domains', 'managed', 'get', name, account=account)['enabled'] is not False:
        raise ValueError('State bucket is public through r2.dev')
    if api('r2', 'buckets', 'domains', 'custom', 'list', '--bucket-name', name, account=account)['domains']:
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
        for attempt in range(5):
            try:
                result = subprocess.run([*common, '--write-out', '%{http_code}', '--request', method,
                                         *extra, url], input=auth, env=scrub_env(), check=True,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                return result.stdout[:-3]
            except subprocess.CalledProcessError as exc:
                if attempt == 4 or exc.returncode != 22 or exc.stdout not in (b'401', b'403'):
                    status = exc.stdout if exc.stdout and re.fullmatch(rb'[0-9]{3}', exc.stdout) else None
                    reason = f'HTTP {status.decode()}' if status else f'curl exit {exc.returncode}'
                    raise RuntimeError(f'R2 probe {method} failed ({reason})') from None
                time.sleep(2)
    expected = secrets.token_bytes(64)
    with tempfile.NamedTemporaryFile() as body:
        body.write(expected)
        body.flush()
        try:
            send('PUT', '--header', 'x-amz-content-sha256: ' + hashlib.sha256(expected).hexdigest(),
                 '--upload-file', body.name)
            if send('GET') != expected:
                raise ValueError('R2 probe failed its binary round trip')
        except BaseException:
            # Even a timed-out PUT can have reached R2. Preserve the original failure.
            try:
                send('DELETE')
            except Exception as cleanup:
                print(f'R2 probe cleanup failed for {url}: {cleanup}', file=sys.stderr)
            raise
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


def scrub_env():
    return {k: v for k, v in os.environ.items()
            if k not in {SECRET, 'CLOUDFLARE_TOKEN_ISSUER', 'CLOUDFLARE_R2_BOOTSTRAP_TOKEN',
                         'CLOUDFLARE_ACCOUNT_ID', 'CF_ACCOUNT_ID', 'CLOUDFLARE_API_KEY', 'CF_API_KEY',
                         'CLOUDFLARE_EMAIL', 'CF_EMAIL', 'CF_API_TOKEN', 'CLOUDFLARE_API_BASE_URL', 'WRANGLER_API_BASE_URL',
                         'DEBUG', 'WRANGLER_LOG', 'WRANGLER_LOG_SANITIZE',
                         'R2_SECRET_ACCESS_KEY', 'AWS_SECRET_ACCESS_KEY'}}


def onboard(args):
    path = ROOT / '.env'
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError('Use a regular .env file')
    subprocess.run(['git', 'check-ignore', '-q', '.env'], cwd=ROOT, env=scrub_env(), check=True)
    raw = path.read_bytes() if path.exists() else (ROOT / '.env.example').read_bytes()
    config = settings(raw)
    if args.command == 'discover':
        changes = discovery.discover(args, config, cf, hex_id, bucket_name)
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
    roles = {'terraform': ['Workers Scripts Write', 'Workers Routes Write'],
             'r2': ['Workers R2 Storage Bucket Item Write']}[args.command]
    groups = {}
    for role in roles:
        available = cf('accounts', 'tokens', 'permission-groups', 'list', '--name', role, account=account)
        matches = [g for g in available if g['name'] == role and g.get('is_selectable') is not False]
        if len(matches) != 1:
            raise ValueError('Issuer cannot select the required permission ' + role)
        groups[role] = matches[0]['id']
    if args.command == 'terraform':
        zones = {value for key, value in config.items() if key.endswith('_ZONE_ID') and value}
        grants = policies('terraform', account, groups, zones=zones)
        def deliver_terraform(token):
            verify_identity(account, token)
            save_env(path, raw, {SECRET: token['value']})
        issue(cf, account, 'Tixology local Terraform', grants, deliver_terraform)
    else:
        bucket = bucket_name(config.get('R2_STATE_BUCKET'))
        ensure_private_bucket(cf, account, bucket)
        grants = policies('r2', account, groups, bucket=bucket)
        def deliver_state(token):
            keys = r2_credentials(token)
            verify_r2(account, bucket, keys)
            save_env(path, raw, keys)
        issue(cf, account, 'Tixology state ' + bucket, grants, deliver_state)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    discover = commands.add_parser('discover', help='discover account and zone IDs using the cf CLI')
    discover.add_argument('--account-id', help='choose an accessible Cloudflare account')
    discover.add_argument('--dev-hostname', help='development DNS hostname')
    discover.add_argument('--prod-hostname', help='production DNS hostname')
    discover.add_argument('--state-bucket', help='name of the private R2 state bucket')
    commands.add_parser('terraform', help='mint a local provisioning token')
    commands.add_parser('r2', help='bootstrap a private state bucket and its local access keys')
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
    except (ValueError, RuntimeError, KeyError, OSError, subprocess.SubprocessError) as exc:
        sys.exit(f'Credential onboarding failed: {exc}')
