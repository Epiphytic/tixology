"""Discover nonsecret deployment settings from the active Cloudflare CLI identity."""
import re
import sys


HOST = re.compile(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?')


def pages(cf, resource, *filters):
    # cf emits bare result arrays without the API's pagination metadata.
    seen = set()
    page = 1
    while True:
        rows = cf(resource, 'list', *filters, '--page', str(page), '--per-page', '50')
        if not isinstance(rows, list):
            raise ValueError(f'Expected cf {resource} list to return an array')
        if not rows:
            return
        for row in rows:
            if row['id'] in seen:
                raise ValueError('Cloudflare returned duplicate IDs while paging. Retry discovery.')
            seen.add(row['id'])
            yield row
        page += 1


def choose_account(accounts, selected):
    if selected:
        if selected not in {a['id'] for a in accounts}:
            raise ValueError('The configured account is inaccessible in the current cf login')
        return selected
    if not accounts:
        raise ValueError('cf login returned no accessible Cloudflare accounts')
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


def discover(args, config, cf, hex_id, bucket_name):
    changes = {}

    def select(key, supplied):
        current = config.get(key)
        if current and supplied and current != supplied:
            raise ValueError(f'{key} differs from the existing .env setting. Review that setting and retry.')
        if supplied and not current:
            changes[key] = supplied
        return supplied or current

    accounts = list(pages(cf, 'accounts'))
    account = hex_id(choose_account(accounts, select('CLOUDFLARE_ACCOUNT_ID', args.account_id)))
    select('CLOUDFLARE_ACCOUNT_ID', account)
    zones = [z for z in pages(cf, 'zones', '--account-id', account, '--status', 'active')
             if z['status'] == 'active' and z['account']['id'] == account]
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
