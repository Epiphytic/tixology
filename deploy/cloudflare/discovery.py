"""Discover nonsecret deployment settings using an operator's Wrangler OAuth session."""
import json
import re
import subprocess
import sys
import tempfile
from urllib.error import HTTPError
from urllib.parse import urlencode


WRANGLER = ['npx', '--yes', 'wrangler@4.170.0']
LOGIN = 'npx --yes wrangler@4.170.0 login'
HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')


def oauth_token(env):
    # An empty cwd also keeps Wrangler from loading the checkout's private .env.
    for name in ('CLOUDFLARE_ACCOUNT_ID', 'CF_ACCOUNT_ID', 'CLOUDFLARE_API_KEY', 'CF_API_KEY', 'CLOUDFLARE_EMAIL', 'CF_EMAIL', 'CF_API_TOKEN',
                 'CLOUDFLARE_API_BASE_URL', 'WRANGLER_API_BASE_URL'):
        env.pop(name, None)
    env.update(CI='1', WRANGLER_SEND_METRICS='false', WRANGLER_LOG='error')
    with tempfile.TemporaryDirectory() as directory:
        try:
            command = subprocess.run([*WRANGLER, 'auth', 'token', '--json'], check=True,
                                     cwd=directory, env=env, text=True, capture_output=True)
            auth = json.loads(command.stdout)
        except FileNotFoundError:
            raise ValueError('Install Node.js and npm to provide npx for Wrangler discovery') from None
        except (subprocess.CalledProcessError, json.JSONDecodeError):
            raise ValueError(f'Wrangler authentication failed. Check npx, then run {LOGIN} and retry.') from None
    if (not isinstance(auth, dict) or auth.get('type') != 'oauth'
            or not isinstance(auth.get('token'), str) or not auth['token']):
        raise ValueError(f'Expected a Wrangler OAuth login. Run {LOGIN} and retry.')
    return auth['token']


def pages(api, path, filters):
    page = 1
    while True:
        query = urlencode(dict(filters, page=page, per_page=50))
        response = api('GET', path + '?' + query, with_page=True)
        info = response['result_info']
        if info['page'] != page or not isinstance(info.get('total_pages'), int):
            raise ValueError('Cloudflare returned invalid pagination')
        yield from response['result']
        if page >= info['total_pages']:
            return
        page += 1


def choose_account(accounts, selected):
    if selected:
        if selected not in {a['id'] for a in accounts}:
            raise ValueError('The configured account is inaccessible in the current Wrangler login')
        return selected
    if not accounts:
        raise ValueError('Wrangler login returned no accessible Cloudflare accounts')
    if len(accounts) == 1:
        return accounts[0]['id']
    for index, account in enumerate(accounts, 1):
        print(f"{index}. {account['name']} ({account['id']})")
    if not sys.stdin.isatty():
        raise ValueError('Select a listed account with --account-id')
    choice = input('Cloudflare account number: ').strip()
    if not choice.isdecimal() or not 1 <= int(choice) <= len(accounts):
        raise ValueError('Invalid Cloudflare account number')
    return accounts[int(choice) - 1]['id']


def discover(args, config, api, hex_id, bucket_name):
    changes = {}

    def select(key, supplied):
        current = config.get(key)
        if current and supplied and current != supplied:
            raise ValueError(f'{key} differs from the existing .env setting. Review that setting and retry.')
        if supplied and not current:
            changes[key] = supplied
        return supplied or current

    try:
        accounts = list(pages(api, '/accounts', {}))
        account = hex_id(choose_account(accounts, select('CLOUDFLARE_ACCOUNT_ID', args.account_id)))
        select('CLOUDFLARE_ACCOUNT_ID', account)
        zones = [z for z in pages(api, '/zones', {'account.id':account, 'status':'active'})
                 if z['status'] == 'active' and z['account']['id'] == account]
    except HTTPError as exc:
        if exc.code in (401, 403):
            raise ValueError(f'Cloudflare denied discovery. Use {LOGIN} with account:read and zone:read.') from None
        raise
    sites = [('DEV', args.dev_hostname), ('PROD', args.prod_hostname)]
    if sys.stdin.isatty() and any(not supplied and not config.get(site + '_HOSTNAME') for site, supplied in sites):
        print('Active zones: ' + ', '.join(sorted({zone['name'] for zone in zones})))
    hosts = set()
    for site, supplied in sites:
        key = site + '_HOSTNAME'
        host = select(key, supplied)
        if not host and sys.stdin.isatty():
            host = select(key, input(f'{site.lower()} hostname: ').strip())
        if not host or not HOST.fullmatch(host):
            raise ValueError(f'Supply a lowercase DNS hostname with --{site.lower()}-hostname')
        if host in hosts:
            raise ValueError('Dev and prod hostnames must be distinct')
        hosts.add(host)
        matches = sorted((z for z in zones if host == z['name'] or host.endswith('.' + z['name'])),
                         key=lambda z: len(z['name']), reverse=True)
        if not matches or (len(matches) > 1 and matches[0]['name'] == matches[1]['name']):
            raise ValueError(f'Could not identify one active authoritative zone for {host} in the selected account')
        select(site + '_ZONE_ID', hex_id(matches[0]['id']))
    bucket = select('R2_STATE_BUCKET', args.state_bucket)
    if not bucket:
        default = 'tixology-terraform-state'
        bucket = input(f'State bucket [{default}]: ').strip() if sys.stdin.isatty() else ''
        select('R2_STATE_BUCKET', bucket_name(bucket or default))
    else:
        bucket_name(bucket)
    return changes
