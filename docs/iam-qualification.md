# IAM cross-client qualification

Use a disposable checkout, local Chrome, local workerd, and synthetic identities.
The host starts ephemeral loopback fixtures. The Linux guest has no network
interface available for reaching the host. The harness relays only the
fixture's signed deployment and project requests over Podman standard I/O to that
fixture's loopback address. Request bodies, handoffs, and authorization
headers are fixture inputs. Keep them out of saved logs and screenshots.

## Prepare the offline guest

Run from the repository root at the revision under qualification. The
example uses the pinned Linux ARM64 Tix CI image. Have this exact image
available locally before starting. Prepare the registry cache for the locked CLI,
native host and identity manifests before running offline. Use a new
`tix-iam11-qa` container for each qualification.

```sh
set -eu
iam_image=ghcr.io/epiphytic/tixology-ci@sha256:ec565ecbb26759b2265a4b33ed5d94bd8424e478721cd05704344acc9d20b26a
iam_guest=tix-iam11-qa
iam_stage=$(mktemp -d)
mkdir "$iam_stage/cargo"

cargo vendor --locked --versioned-dirs \
  --manifest-path crates/cli/Cargo.toml \
  --sync crates/native/Cargo.toml --sync crates/identity/Cargo.toml \
  "$iam_stage/vendor" --quiet > "$iam_stage/cargo/config.toml"
sed 's|^directory = .*|directory = "/workspace/vendor"|' \
  "$iam_stage/cargo/config.toml" > "$iam_stage/cargo/guest.toml"
mv "$iam_stage/cargo/guest.toml" "$iam_stage/cargo/config.toml"

podman run -d --pull=never --network=none --read-only \
  --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=384 \
  --timeout=3100 --memory=4300m --cpus=3 --name "$iam_guest" \
  --volume=/workspace -w /workspace "$iam_image" sleep 2800
git archive HEAD | podman exec -i "$iam_guest" tar --no-same-owner -xf -
tar -C "$iam_stage" -cf - cargo vendor |
  podman exec -i "$iam_guest" tar --no-same-owner -xf -

podman exec \
  -e CARGO_HOME=/workspace/cargo -e CARGO_TARGET_DIR=/workspace/target \
  -e CARGO_PROFILE_DEV_DEBUG=0 -e CARGO_BUILD_JOBS=2 \
  -e CARGO_INCREMENTAL=0 -e CARGO_NET_OFFLINE=true \
  "$iam_guest" cargo build --frozen --manifest-path crates/cli/Cargo.toml --bin tix
```

Check the guest image and network mode with
`podman inspect tix-iam11-qa --format '{{.ImageName}} {{.Image}} {{.HostConfig.NetworkMode}}'`.
Require network mode `none` and record the image digest, source commit and
tool versions with the qualification evidence. The
`/workspace` volume holds the checkout, vendored registry and build output.
The host harness launches the guest script inside `dbus-run-session`
with a temporary home, private runtime directory and disposable Secret
Service. It invokes `/workspace/target/debug/tix`.

## Run the qualification

Start Chrome and local workerd with the fixture prerequisites from the
repository QA setup. Run browser conformance and the signed host tests on
the same checkout used for the guest build.

```sh
make conformance-iam-browser
PYTHONPATH=crates/native/scripts python3 -B qa/iam_requests.py
PYTHONPATH=crates/native/scripts python3 -B qa/iam_devices.py
PYTHONPATH=crates/native/scripts CARGO_BUILD_JOBS=2 \
  uv run --no-project --with playwright==1.66.1 --with pillow==13.0.0 \
    --with zxing-cpp==3.2.2 python -B qa/iam_cross.py
```

The cross-client run qualifies both directions on both hosts. The guest
CLI requests access, an independent browser reviewer approves it, and the
CLI checks the effective grant before and after revocation. A browser
request then generates a QR code. The harness decodes the rendered canvas
and uses its link for CLI inspection and the device code for CLI approval.
The browser confirms the terminal status and clears the handoff display.

The guest bootstraps a fixture project with its epoch identity. Its worker
receives access only to the example ticket. The harness repeats a denied
read after verifying the grant, checks a neighboring ticket and a write
stay inaccessible, then repeats the read after revocation and after a
separate four-second elevation expires. The last administrator check
includes a successor whose authority depends on the original grant.

On the candidate containing `053a5776`, the two directions and lifecycle
checks took 6.857 seconds on SQLite and 6.464 seconds on local workerd,
including the wait for expiration. After shutdown the harness scanned two
SQLite fixture files and 28 workerd fixture files and their backup copies.
After decisions, it found no displayed or compact uppercase handoff code
or raw link token. Pending requests intentionally retain their proofs
for recovery until consumption. A positive control verifies detection
across a 64 KiB block boundary. The scan checks literal bytes
in fixture files. It cannot establish what an external telemetry collector
or provider retains.

The browser suites exercise passkey enrollment, login, logout, reviewer
identity, origin checks, the body-only proof, expiry and unavailable
handoffs, exact proposal review, and explicit signed decisions. Verify
that a browser cookie alone grants no signing authority and that GET,
cross-site requests, impersonation and unprivileged previews leave the
ledger unchanged. The signed device fixture checks enrollment and
revocation independently of browser presentation.

## Rehearse migration rollback

Use separate disposable ledger and browser state for SQLite and workerd.
Record the before and after binaries, schema and deployment generations.
Start with accepted and revoked grants, a revoked credential or device,
and a signed-in passkey browser. Stop the host before taking a consistent
ledger copy, including any SQLite WAL state and the Durable Object state.

1. Start the candidate on the retained state. Confirm active grants and
   sessions still follow policy. Revoke a grant and a browser credential
   or device on the candidate, then verify denial. Keep this post-revocation
   ledger as the rollback input.
2. Rehearse the previous binary on a copy of that ledger with the same
   configured origin and authority. Check effective access via the signed
   API and the passkey session endpoint using the same browser. An active
   session may require fresh authentication under the prior binary.
   A revoked session or grant must stay unusable. If the prior binary
   cannot enforce the retained policy, stop the rehearsal and use a
   compatible forward build.
3. Restart the candidate on the rehearsed data and repeat the denial and
   session checks. Retain post-upgrade revocations and audit entries when
   returning to service. A pre-upgrade snapshot is suitable for a fresh
   fixture, since restoring it over the active ledger would discard
   decisions and revocations made after the snapshot.

This is a rollback rehearsal procedure. Record results separately from the
cross-client fixture, which starts with fresh ledgers.

## Measurements and cleanup

Record the host, revision, pinned image digest, workload and elapsed
seconds. The cross-client harness reports time per host from fixture
start after host, browser and guest startup. Include setup and compilation
timings separately when comparing runs. The earlier access-browser
fixture at `de80d532` measured 3.070 seconds on SQLite and 3.046 seconds
on local workerd for its browser exercise. Each run included a 1.1-second
expiry wait and both an approval and a denial. These timings describe
that browser-only fixture.

After the last consumer finishes, verify there is no active fixture
process before removing the disposable guest and its anonymous volume.
Remove the staging directory and any diagnostic artifacts owned by the
run. Retain only sanitized pass/fail and timing evidence.

```sh
podman rm --force --volumes tix-iam11-qa
rm -r "$iam_stage"
```
