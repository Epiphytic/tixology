# Tixology CLI

Build a native `tixology` executable from the repository root.

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml
export PATH="$PWD/crates/cli/target/release:$PATH"
```

Set `TIXOLOGY_SECRET_KEY` to the signing identity’s 32-byte hex Nostr secret key before running these commands. `tixology pubkey` derives the public key locally. Avoid putting the secret key in shell history.

```sh
export TIXOLOGY_ORIGIN=http://127.0.0.1:8787
export TIXOLOGY_PROJECT=my-project
tixology pubkey
tixology bootstrap
```

For the deployed Worker, set the origin to its canonical public HTTPS origin, with no project path, query, or default port. `--origin` and `--project` override the environment. Bootstrap requires the configured operator’s key. It issues root grants to the signer by default or to the public key passed as its argument.

```sh
tixology read requirements
tixology request GET /nodes/requirements
tixology request POST /nodes --json node.json
tixology delegate grant.json
tixology handoff handoff.json
tixology ready
tixology ready --after /task/review/
tixology claim-next --lease-seconds 90
tixology claim review --lease-seconds 90
tixology heartbeat review --token-file lease-token.txt --lease-seconds 90
tixology complete review --token-file lease-token.txt
tixology reassign review "$ASSIGNEE_PUBKEY"
```

`delegate` takes the JSON for `POST /grants`. `handoff` submits one atomic request with the idempotency key, parent ID, child task (`id`, `path`, `title`), assignee public key, and grants. Reuse the unchanged handoff JSON when retrying the same operation. `request` takes a route within the project, including any percent-encoded query parameters. A filename of `-` reads JSON or a plain-text token from standard input.

Claim and heartbeat requests use a 60-second lease when `--lease-seconds` is omitted. Supply the token returned by the claim to subsequent heartbeat and completion calls. You can also set `TIXOLOGY_LEASE_TOKEN` instead of using a token file. Treat claim output, token files, and the token environment variable as credentials.

The CLI signs the HTTP method, full URL, and exact request body with NIP-98. It sends no automatic redirects and uses normal certificate verification for HTTPS. Successful response bodies go to stdout, and errors go to stderr. Exit status is `0` on success, `1` for request failures, and `2` for invalid input or missing configuration.

## Release footprint

On arm64 macOS with Rust 1.96.1, the stripped release binary occupied 3,191,648 bytes (3.04 MiB). Across 100 fresh processes, `pubkey` took 2.16 ms at the median and 2.53 ms at the 95th percentile. This includes process startup and local public-key derivation with warm filesystem caches.

Repeat on macOS from the repository root with the release build above.

```sh
cp crates/cli/target/release/tixology crates/cli/target/tixology-stripped
strip -x crates/cli/target/tixology-stripped
python3 - <<'PY'
import os
from pathlib import Path
from statistics import median
from subprocess import DEVNULL, run
from time import perf_counter

binary = Path("crates/cli/target/tixology-stripped")
env = dict(os.environ, TIXOLOGY_SECRET_KEY=f"{3:064x}")  # Public benchmark key
times = []
for _ in range(100):
    start = perf_counter()
    run([binary, "pubkey"], env=env, stdout=DEVNULL, check=True)
    times.append((perf_counter() - start) * 1000)
print(f"{binary.stat().st_size} bytes, median {median(times):.2f} ms, p95 {sorted(times)[94]:.2f} ms")
PY
```
