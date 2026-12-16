# Browser dashboard upgrade qualification

This test serves two builds at the same disposable loopback origin in
Chrome. The predecessor is the first enrolled viewer from #463. The
candidate includes the explorer and the private invitation command.
The SQLite and local workerd tests use separate profiles and synthetic
Nostr identities. They require a local Chrome installation, the browser
build tools and a prebuilt Worker configuration without a build command.

## Reproduce

From the checkout, set `CLI`, `NATIVE`, `SIGNER` and `WORKER_CONFIG` to
absolute paths for the tested binaries and prebuilt configuration. Set
`WASM_BINDGEN` to the matching executable when it is outside PATH.
Run this in a disposable shell with a dedicated build directory.

```sh
set -euo pipefail
scratch=$(mktemp -d)
trap 'rm -r -- "$scratch"' EXIT
mkdir "$scratch"/{source,previous,current}
git archive 1dd933ef98efe0b890b5dee6674c0beee3da0b2a | tar -x -C "$scratch/source"
bash "$scratch/source/qa/dashboard-web/build.sh" "$scratch/previous"
bash qa/dashboard-web/build.sh "$scratch/current"
export PYTHONPATH=qa:crates/native/scripts
python3 -B qa/dashboard-web/upgrade.py --previous "$scratch/previous" \
  --assets "$scratch/current" --cli "$CLI" --native "$NATIVE" \
  --worker-config "$WORKER_CONFIG" --signer "$SIGNER"
python3 -B qa/dashboard_invite_delivery.py --cli "$CLI" --native "$NATIVE" \
  --worker-config "$WORKER_CONFIG" --signer "$SIGNER"
for host in native workerd; do
  python3 -B qa/dashboard-web/access_hosts.py --assets "$scratch/current" \
    --native "$NATIVE" --host "$host" --signer "$SIGNER"
done
node --test qa/dashboard-web/*.test.mjs
cargo test --locked --manifest-path crates/domain/Cargo.toml --lib dashboard_invitations
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tix dashboard::
TIXOLOGY_DASHBOARD_FIXTURE_NATIVE="$NATIVE" cargo test --locked \
  --manifest-path crates/cli/Cargo.toml --bin tix dashboard::native_tests -- \
  --ignored --test-threads=1 --skip dashboard_browser_signed_commands \
  --skip dashboard_standalone_fixture_cli
```

The optional `--fresh-agent` argument on dashboard_invite_delivery.py uses a
fresh Sol session to select the exact private action. The browser upgrade
test consumes the skill command directly. The fixture passes the resulting
link to Chrome by a one-use loopback redirect. Never use that test relay in
production. The link and key material stay out of command arguments and
test reports.

## Results

A local run with the viewer and CLI from `35964096` gave the following
elapsed milliseconds from process start to the scenario result, including
browser shutdown. Each cell is one observation.

| Signed host | Previous pairing | Upgrade | Rollback | Reinstall |
| --- | ---: | ---: | ---: | ---: |
| SQLite | 607 | 419 | 428 | 456 |
| workerd | 444 | 302 | 320 | 308 |

The installed viewer retained the same key and protected task on every
restart. The explorer module loaded only on the candidate. A public HEAD
and GET made no invitation requests. A second profile stayed empty.
Blocking IndexedDB prevented enrollment. Both access and read refused a
real sibling scope. Two simultaneous signed redemptions returned one
200 and one 403 per host. After revocation, reopening made no data read.
Forgetting the identity returned the profile to guest state.

| Brotli bytes | Previous | Candidate |
| --- | ---: | ---: |
| Shell | 4,970 | 7,201 |
| Dedicated worker | 1,268 | 1,294 |
| Authorization glue | 5,425 | 5,493 |
| Authorization Wasm | 45,370 | 46,338 |

Both hosts passed the 16 browser access cases. First search frames took
149 ms on SQLite and 46 ms on workerd. Each explorer scenario used 4,764
RDF body bytes. The fixed-clock domain test allows pairing just before
the 600-second boundary, denies pairing and approval at expiry, and caps
the grant at parent expiry. Ten JS tests, 20 CLI dashboard tests and 12
opt-in native tests passed. The existing CLI browser fixture showed 52
visible tickets, 101 comments, two runs and four actions. Phase, task
and agent took 1,231.5, 849.9 and 211.3 ms respectively. The live signed
command-history canary and standalone process harness remain separate.
This matrix covers desktop Chrome on loopback. It makes no claim about
production gateways, mobile browsers or Safari.

## Rollout and recovery

Publish the complete matching asset directory atomically at the approved
HTTPS origin. Preserve the storage origin and the signed API contract.
Check guest, enrolled and revoked profiles before expanding access.
If checks fail, restore the previous directory as a unit and verify the
same enrolled profile. Never transplant a profile between origins. A
rollback does not revoke a grant. Revoke the old browser grant separately
if the key was lost or the device changed. Forget the local identity,
request a new single-use invitation and verify the new browser fingerprint
and scope with the issuer before approval.
