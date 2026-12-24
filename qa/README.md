# HTTP conformance

Run `uv run --with rdflib==7.4.0 python qa/run.py` from the repository root. It starts the native service and Wrangler on loopback with separate temporary project stores and runs the same Rust assertions against each. The fixture covers creation, retrieval, project isolation, path conflicts, validation, and absence of a partial write after a conflict. Both runtimes stop when the fixture exits.

## macOS native file events

Run `python3 -B qa/macos_file_events.py` for five native watcher trials
on the checkout volume. See the [macOS timeout record](../docs/incidents/macos-file-events-timeout.md)
for qualification, coverage gaps and host recovery.

## Repository history publication

Use the reviewed 8,191-statement and 8,277-statement history files to qualify the publisher with the pinned CLI. Run these commands from the repository root.

```sh
uv run --script qa/repository_history_publication.py native \
  --cli "$PINNED_TIX" --native "$PINNED_NATIVE" \
  --previous "$HISTORY_8191" --reviewed "$HISTORY_8277"
uv run --script qa/repository_history_publication.py workerd \
  --cli "$PINNED_TIX" --worker-config "$PINNED_WORKER_CONFIG" \
  --previous "$HISTORY_8191" --reviewed "$HISTORY_8277"
```

The test uses temporary Git history and local services. It checks signed publication at 8,192 and 8,193 statements. It interrupts a part upload and a commit response. It restarts the host and checks replay, access scope and readback of both formats. To check the original limit failure, add `--expect-old --publisher "$BASE_PUBLISHER"` to each command.

Build the CLI with `cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix`, then run `python3 qa/approval_recovery.py crates/cli/target/debug/tix`. The fixture uses independent signers against both local hosts and verifies the original conflict, unchanged pending proposal, single post-completion retry, and resulting tix revision.

Run `python3 qa/test_build_observer.py` for the plugin observer checks, including proposal paging, identifier handling, private summaries and persistent phase counts.

To exercise an already-running disposable server, set `TIXOLOGY_TEST_URL` to its origin and run `cargo test --manifest-path qa/Cargo.toml --locked`. Each invocation writes new test projects.

## Loopback SPIFFE mTLS

Run this command from the repository root.

```sh
cargo test --locked --manifest-path crates/native/Cargo.toml --bin tixology-native x509::loopback::
```

Each test starts the native TLS listener on an available loopback port.
The test creates a private test CA and a temporary directory.
The client uses the test CA to verify the server certificate.
The server checks the client certificate and gives the verified SPIFFE identity to the test application.
The tests check certificate rejection and access through alternate hostnames and routes.
The listener stops and the test removes the temporary files when the test ends.

## CLI, server and plugin upgrade matrix

Use the [upgrade matrix](upgrade-matrix.md) to qualify a pinned predecessor
and the candidate against disposable native SQLite and local workerd hosts.

## Detached review recovery after a plugin upgrade

Use a disposable Linux Secret Service.
Install Git, Python 3.12 or later, Codex CLI, D-Bus, and GNOME Keyring in the Linux test environment.
Build the CLI.
Build the native service.
For local workerd, install the Rust WebAssembly target, worker-build, and Node.js.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
cargo build --locked --manifest-path crates/native/Cargo.toml
```

Run `python3 qa/test_detached_recovery_upgrade.py` to check the fixture without a signing session.

Run the acceptance commands from the repository root.
The qualification below uses the 0.13.3 predecessor and the 0.13.4 candidate.
Use the same plugin inputs for native SQLite and local workerd.

```sh
cli=crates/cli/target/debug/tix
native=crates/native/target/debug/tixology-native
prior=8644176f82b655a3509e253ffd29fbf08c74cda4
current=a215239fbc385e5cda34598cb2332677d55e8c48
qa/detached-recovery-upgrade.sh native --cli "$cli" --native "$native" --prior "$prior" --current "$current" --red
qa/detached-recovery-upgrade.sh native --cli "$cli" --native "$native" --prior "$prior" --current "$current"
qa/detached-recovery-upgrade.sh workerd --cli "$cli" --prior "$prior" --current "$current" --red
qa/detached-recovery-upgrade.sh workerd --cli "$cli" --prior "$prior" --current "$current"
```

If the current plugin is in an external archive, replace `--current "$current"` with
`--current-snapshot "$snapshot" --current-sha256 "$snapshot_sha256"`.
Use a tar archive with `.agents/plugins` and `integrations/agent-turn` at its root.
Set `snapshot_sha256` to the SHA-256 digest from the archive provider.
The current plugin must have a higher version than the predecessor.

The `--red` command must exit with code 0 and print `RED CONFIRMED`.
It checks the exact 409 rejection, the absent receipt, and the signed revision acknowledgment.
It then requires exit code 2 and the exact `unrecognized arguments: --recover-review-handoff` error with its arguments.

The other commands must exit with code 0 and print `GREEN CONFIRMED`.
The fixture uses the standard Codex update commands in one private Codex home.
It compares each installed copy with its input snapshot.
The scripted host calls the installed launcher and hook scripts.
The fixture checks the foreign signer refusal.
It interrupts the first receipt read, the read after resubmission, and the read after the new host turn and resubmission.
It checks that each refusal preserves the armed handoff and the same signed claim.
It checks the replacement receipt and compares the response bytes from submission and replay.

## Command delivery after a plugin upgrade

Run these commands from the repository root with Git, Codex CLI and Python 3.12 or later.
The test gets agent-turn 0.13.4 from Git revision `a215239fbc385e5cda34598cb2332677d55e8c48`.
Make the candidate archive from the files in the checkout.
Keep the SHA-256 digest with the archive.
Use `--current FULL_COMMIT` in place of the two archive arguments for a candidate in Git.

```sh
archive=$(mktemp /tmp/tix-command-upgrade.XXXXXX)
git ls-files -z -- .agents/plugins integrations/agent-turn |
  COPYFILE_DISABLE=1 tar --null -cf "$archive" -T -
digest=$(shasum -a 256 "$archive" | cut -d ' ' -f 1)
PYTHONDONTWRITEBYTECODE=1 python3 qa/installed_command_upgrade.py fixture \
  --current-snapshot "$archive" --current-sha256 "$digest"
```

The `fixture` mode uses the installed launcher with a fixed Codex JSONL response and a CLI fixture.
It checks that the candidate installation keeps the 0.13.4 claim binding and activity records. Both candidate manifests must name the same newer version.
It checks stdout bytes, command redaction, duplicate removal, disabled capture and rejection of an incorrect generation.
Use `install` in place of `fixture` to check only the installation and version change.

For signed checks, use a disposable Linux environment with D-Bus and GNOME Keyring.
Supply a prebuilt Linux `tix` and `tixology-native` with command execution history support.
Supply a local Wrangler configuration for the prebuilt Worker.
Use a test npm cache that contains Wrangler 4.170.0 and workerd for that platform.
Both services use loopback and temporary stores.

```sh
cli=/absolute/path/to/tix
native=/absolute/path/to/tixology-native
worker=/absolute/path/to/local-worker.toml
fixture_npm_cache=/absolute/path/to/test-npm-cache
fixture_home=$(mktemp -d /tmp/tix-command-session.XXXXXX)
mkdir -m 700 "$fixture_home/run"
env -i PATH="$PATH" HOME="$fixture_home" XDG_RUNTIME_DIR="$fixture_home/run" \
  npm_config_cache="$fixture_npm_cache" PYTHONDONTWRITEBYTECODE=1 TIX_QA_PRIVATE_SESSION=1 \
  dbus-run-session -- bash -seu -- "$archive" "$digest" "$cli" "$native" "$worker" <<'SESSION'
printf disposable | gnome-keyring-daemon --unlock --components=secrets >/dev/null
python3 qa/installed_command_upgrade.py native --cli "$3" --native "$4" \
  --current-snapshot "$1" --current-sha256 "$2"
python3 qa/installed_command_upgrade.py workerd --cli "$3" --worker-config "$5" \
  --current-snapshot "$1" --current-sha256 "$2"
SESSION
```

The signed checks read the original tix's command history, latest command and action records through `tix`.
They also check that the other tix has no command records.

## Local dashboard

Run the [dashboard command history qualification](dashboard-command-qualification.md)
with a new Codex process and a disposable SQLite service.

Build the native service.
Run the dashboard's local tests.
Run the native dashboard tests for access scope, cursor resync, status watches and response times.

```sh
cargo build --locked --manifest-path crates/native/Cargo.toml
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology --test dashboard dashboard
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology dashboard_native -- --ignored --nocapture
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology dashboard_local_reader -- --ignored
```

Install Python 3 and Git for the local activity reader test.
For the browser test, install Node.js 22 or later and Chrome.
If the test cannot find Chrome, set `A5_CHROME` to its executable path.
The test uses a temporary Chrome profile and a temporary native project.

```sh
cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tixology dashboard_browser_fixture -- --ignored --nocapture
```

The browser test measures the time to show each view for 51 readable tix, 101 comments, two runs and four actions.
The native profile also checks a 131-tix subtree against the phase view limit.
It reports the first sample, the median of the next six samples and the maximum of those six samples.
Run these tests outside a bound agent signing session.

The root schema tests require a sqlite3 executable with FTS5. Install the Rust wasm32-unknown-unknown target and worker-build 0.9.0, and provide Node.js with npx and Python 3. Run all phase 1 checks from the repository root:

```sh
cargo test --locked
cargo test --locked --manifest-path crates/native/Cargo.toml
cargo clippy --locked --manifest-path crates/worker/Cargo.toml --target wasm32-unknown-unknown --all-features -- -D warnings
python3 crates/worker/tests/local.py
python3 qa/run.py
```

To measure the compressed release Worker including its JavaScript shim, run the following from crates/worker:

```sh
npx --yes wrangler@4.170.0 deploy --dry-run --outdir build/release
```

With the reverse-edge index included, Wrangler reported 437.99 KiB raw and 163.91 KiB gzipped. The test-only storage probe is excluded from this measurement.

Run `python3 qa/profile.py --samples 100` to time authenticated node creation and retrieval. Each host uses a fresh project, a release build, one warm-up pair, and a reused loopback HTTP connection. The timer starts after signing and stops after reading the response bytes. It includes signature verification, grant checks, and storage. Worker measurements also include Wrangler's local proxy.

On macOS 26.6 arm64, the phase 2 authenticated fixture over 100 pairs measured the following HTTP latencies. Repeat the command above for a current comparison.

| Runtime | POST p50 / p95 | GET p50 / p95 |
| --- | --- | --- |
| Native release | 0.776 / 0.909 ms | 0.449 / 0.518 ms |
| Local workerd release | 2.328 / 2.763 ms | 2.061 / 2.857 ms |

For the tix loop, use `python3 qa/profile.py --samples 100 --tasks`. This seeds 101 tix with distinct ordered paths, verifies the claim order, renews and completes each lease, and reports each operation separately. The first claim, renewal, and completion serve as warm-up.

On the phase 3 release build (macOS 26.6 arm64), draining the ordered fixture with 101 tix produced the following measurements over 100 timed requests per operation:

| Operation | Native p50 / p95 | Local workerd p50 / p95 |
| --- | --- | --- |
| Claim next | 0.847 / 0.966 ms | 2.181 / 2.717 ms |
| Heartbeat | 0.722 / 0.861 ms | 2.013 / 2.722 ms |
| Complete | 0.812 / 0.941 ms | 2.115 / 2.549 ms |

The domain test `claim_next_queue_uses_the_granted_path_range` also counts SQLite VM instructions to detect queue scans across unrelated branches. It exercises separate read and claim grants.

For export latency, run `python3 qa/profile.py --samples 100 --exports`. Exporting the same 101 readable nodes produced the following uncompressed sizes and p95 times on macOS 26.6 arm64. Each format was requested 100 times after warm-up on each local host.

| Format | Bytes | Native p95 | Local workerd p95 |
| --- | ---: | ---: | ---: |
| JSON-LD | 82,794 | 0.972 ms | 3.564 ms |
| YAML | 8,607 | 0.721 ms | 2.873 ms |
| Turtle | 71,293 | 0.767 ms | 2.850 ms |

For project memory, use `python3 qa/profile.py --samples 100 --memory`. On macOS 26.6 arm64, with 101 specifications and 101 ADRs on one specification, the 100 warmed single-result requests measured:

| Operation | Native p50 / p95 (ms) | Local workerd p50 / p95 (ms) |
| --- | ---: | ---: |
| Search | 0.616 / 0.751 | 2.193 / 2.770 |
| Timeline | 0.598 / 0.695 | 2.256 / 3.090 |
| Subtree with one history record | 0.705 / 0.820 | 2.866 / 3.647 |

The Rust benchmark includes work inside FTS5. Run `cargo test --release --manifest-path crates/domain/Cargo.toml project_search_wall_time -- --ignored --nocapture`. With 100,000 readable nonmatches, exact ancestor terms brought the median one-hit search from 3,841 µs to 56 µs over 200 warmed samples. With 100,000 hidden matches, the same search measured 61 µs.

Use `python3 qa/profile.py --samples 100 --watches` to measure a signed write through delivery to all 16 open sockets. Signing and connection setup precede timing. After one warm-up, 100 changes on macOS 26.6 arm64 measured native p50/p95 of 1.361/1.493 ms and local workerd 3.253/4.161 ms. The original native implementation opened one SQLite connection per delivered event and measured 15.167/21.916 ms in the same fixture. Each socket now reuses a connection and obtains a fresh read snapshot for each delivery.
## Release footprint and latency

Measured the final native and CLI binaries at `f718424`, the Worker at `cde1b7c`, and a rebuild of the phase 1 baseline at `af804f6` on the same Apple M5 Max (macOS 26.6 arm64, build 25G72, Rust 1.96.1, Node 22.22.2). Native used bundled SQLite 3.53.2. The local Worker used workerd SQLite 3.54.1. These are single-machine, sequential loopback measurements.

| Measurement | Phase 1 rebuild | Phase 7 release | Change |
| --- | ---: | ---: | ---: |
| Stripped native executable | 3,021,808 bytes | 4,443,808 bytes | +47.1% |
| Stripped CLI executable | — | 3,531,680 bytes | — |
| Native idle RSS before requests | 2,288 KiB | 2,592 KiB | +304 KiB |
| Worker upload, raw | 437.99 KiB | 1,223.57 KiB | 2.79× |
| Worker upload, gzip | 163.90 KiB | 470.09 KiB | 2.87× |

The same-machine phase 1 rebuild reproduced the executable size. Idle RSS was 32 KiB below the original 2,320 KiB reading, and Wrangler's gzip estimate differed from the original by 0.01 KiB. Native Mach-O `__text` grew from 2,411,384 to 3,441,304 bytes, accounting for 72% of the file growth. The Worker Wasm code section grew from 205,617 to 824,937 bytes and accounted for 77% of the upload growth. The Wasm data section grew by 77,776 bytes and the JavaScript shim by 10,505 bytes. These section totals capture the cumulative cost of authentication, graph and tix operations, format serialization, memory, and watches.

From the repository root, build the release binaries and run the profiles:

```sh
cargo build --locked --release --manifest-path crates/native/Cargo.toml
CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --locked --release --manifest-path crates/cli/Cargo.toml
stat -f '%z %N' crates/native/target/release/tixology-native crates/cli/target/release/tixology
xcrun size -m crates/native/target/release/tixology-native
python3 crates/native/scripts/baseline.py --samples 1200 --profile-output /tmp/tixology-release-native.sample
python3 qa/profile.py --samples 100 --tasks
```

Use the Wrangler dry-run command above for the Worker upload sizes. It bundles the release build with size optimization and LTO, including the JavaScript shim and excluding the test storage probe.

On the phase 7 profiling build (`4a906d9`), the native baseline script measured 5.441 ms to report its listening address and 10.762 ms for authenticated bootstrap with all migrations. Its 1,200 signed tix-node creation and read pairs measured POST at 1.064 / 2.697 ms and GET at 0.498 / 0.657 ms (p50 / p95). The unsigned phase 1 rebuild needed 5.414 ms for its first POST including migration, followed by 0.308 / 0.379 ms for POST and 0.143 / 0.176 ms for GET over 100 pairs. The final workload adds bootstrap, HTTP authentication, authorization and replay bookkeeping, so the runs compare the costs of the two delivered contracts.

The two-second native sample at a one-millisecond interval showed wait frames most often. Named leaf frames included `kevent` (1,510), `__psynch_cvwait` (1,166), and `semaphore_wait_trap` (1,011). File operations included `fsync` (73), `__open` (51), and `pwrite` (39). These are wall-clock samples across threads, and the single client signs between requests. The stripped profile identifies kernel waits and file operations without attributing application CPU time to individual features.

The signed comparison at `4a906d9` used the same node and tix workloads as the phase 2 and 3 profiles above. The requests used NIP-98 against hosts configured with the QA JWT issuer fixture. Each runtime created and retrieved 101 specification nodes and processed an ordered queue of 101 tix with a single client. The first response for each operation warmed the path, leaving 100 measured requests per operation. The clock excludes client signing and includes response transfer, signature verification, permission checks and SQLite operations. Worker results include the local proxy.

| Operation | Native p50 / p95 (ms) | Local workerd p50 / p95 (ms) |
| --- | ---: | ---: |
| Create specification | 1.135 / 1.354 | 3.041 / 4.369 |
| Read specification | 0.539 / 0.625 | 2.541 / 3.746 |
| Claim next | 1.648 / 2.293 | 3.157 / 5.445 |
| Heartbeat | 1.385 / 1.928 | 2.931 / 4.720 |
| Complete | 1.537 / 2.091 | 3.052 / 4.931 |

For signature-verification costs in isolation, run `cargo test --release --locked --manifest-path qa/Cargo.toml --test jwt signed_request_verification_profile -- --ignored --nocapture`. With one pinned issuer key and 500 warmed verifications on the release machine, p50/p95 were 39.0/42.8 µs for NIP-98, 151.1/158.4 µs for a bearer JWT, and 301.8/313.8 µs for a JWT with its per-request DPoP proof. This measures verification and principal derivation in-process. The HTTP measurements include authorization and storage.

## Mixed RDF mirror capture

Run `python3 -B qa/rdf_mirror_mutations.py native` and `python3 -B qa/rdf_mirror_mutations.py workerd` from the repository root. Use `--native PATH` or `--worker-config PATH` for prebuilt hosts.

Each host repeats the same signed mutations with capture disabled and enabled. The fixture checks ordered snapshots through restart, including staged approval, local assertion and retraction, and deletion. A failed queue insert must roll back approval before a single successful retry. Schema registry publication requires a separate check.

For delivery, use hosts built with the `mirror-fixture` feature and point the following commands at the native binary and local Worker config.

```sh
python3 -B qa/rdf_mirror_delivery.py --mixed native --native "$NATIVE"
python3 -B qa/rdf_mirror_delivery.py --mixed workerd --worker-config "$WORKER_CONFIG"
```

The loopback GitHub fixture blocks delivery during capture and drops the first commit response. Rate-limit and remote-unavailable messages are expected. The check matches eight commits to accepted events, verifies parent links, receipts and full file contents, and checks that a second restart preserves the confirmed head with no duplicates. A negative control drops the staged approval from a copy of the recorded history.

## Staged RDF publication profile

Run the offline checks with `python3 -B qa/test_rdf_publication_profile.py`.
For a signed run, start with a 1,000-assertion smoke test on each host.

```sh
python3 -B qa/profile.py --rdf-publication --host native --native "$NATIVE" --sizes 1000 --samples 10
python3 -B qa/profile.py --rdf-publication --host workerd --worker-config "$WORKER_CONFIG" --sizes 1000 --samples 10
```

Use a release native binary and a Wrangler config pointing at a prebuilt Worker.
Omitting the host runs both. Omitting sizes runs 1,000, 10,000 and 100,000
distinct assertions in separate disposable projects. Each directed chain is
split into sources of at most 8,192 statements. The first upload stops halfway
through its parts. After a process restart the client checks the stage ID and
missing-part list before sending the rest. Each source must retain one ready
revision with the expected indexed row count. Archive fallback fails the run.

Standard output contains one JSON record per completed host and scale.
Timings cover the signed HTTP request through reading the response body,
excluding signing and JSON decoding. The validation total sums advance times
per source. Response sizes count raw body bytes. Percentiles use nearest rank.
Check the sample count before interpreting p95, especially for a single commit.

The first page after restarting the server measures process-cold retrieval,
with no attempt to evict OS caches. A depth-two query reads three entities in
two pages. The profile follows every cursor and checks the terminal digest.
The reader can hold eight sessions, so at most seven warm first pages follow
the cold one. With `--samples 10`, the profile measures eleven continuations,
including three replays of the eighth first-page cursor.

### Measured publication and resume

On 2026-12-12, macOS 26.6 arm64, Rust 1.96.1, release builds at
`be18db6f`, local Wrangler 4.170.0. Use the commands above with
`--sizes 1000 10000 100000 --samples 100`. The workerd run split
the smoke case into a separate invocation. The two hosts ran in sequence.
An independent Linux QA guest was active. Each row used a fresh project,
resumed its first
source after process interruption, and verified every indexed assertion.

Times in ms are p50 / p95 except the single cold first page. The warm
first page has seven samples, continuation has 101 including 93 replays,
and commit and total validation have one sample per source. The nearest
rank p95 is the maximum for fewer than 20 samples.

| Host | Indexed | Sources | Parts | Advances | Part | Advance | Validation total | Commit | Cold | Warm | Continuation |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| native | 1000 | 1 | 4 | 6 | 27.87 / 33.49 | 23.24 / 25.60 | 141.96 / 141.96 | 24.89 / 24.89 | 22.67 | 12.05 / 12.37 | 13.59 / 15.74 |
| native | 10000 | 2 | 40 | 44 | 41.53 / 51.11 | 33.41 / 36.22 | 335.85 / 1141.38 | 33.32 / 35.44 | 39.58 | 18.57 / 19.80 | 17.28 / 18.48 |
| native | 100000 | 13 | 391 | 417 | 34.94 / 44.43 | 29.67 / 35.22 | 1001.50 / 1135.38 | 30.41 / 36.64 | 41.82 | 16.25 / 16.89 | 15.80 / 17.08 |
| workerd | 1000 | 1 | 4 | 6 | 17.49 / 29.17 | 8.92 / 12.42 | 57.57 / 57.57 | 12.81 / 12.81 | 55.77 | 7.68 / 9.38 | 5.97 / 8.27 |
| workerd | 10000 | 2 | 40 | 44 | 18.01 / 24.64 | 7.63 / 9.11 | 72.84 / 278.45 | 8.55 / 10.77 | 57.84 | 6.60 / 7.78 | 5.70 / 7.59 |
| workerd | 100000 | 13 | 391 | 417 | 16.45 / 22.04 | 8.03 / 11.74 | 282.30 / 366.22 | 8.50 / 12.57 | 73.21 | 7.93 / 9.14 | 6.94 / 8.48 |

The 100,000-assertion input occupied 3,777,785 bytes across 13 sources,
with 16 parts reused after restart. Each query traversed only two edges
from the first subject. These results do not measure high-degree subjects,
private branches or a single 100,000-statement upload.

## RDF neighborhood boundary profile

Run the offline checks and the signed profiles on both prebuilt hosts.

```sh
python3 -B qa/test_rdf_edge_profile.py
python3 -B qa/profile.py --rdf-edges --host native --native "$NATIVE" --samples 10
python3 -B qa/profile.py --rdf-edges --host workerd --worker-config "$WORKER_CONFIG" --samples 10
```

The blank case stages one connected component of 256 sequentially labelled
blank nodes with 2,041 statements. The 257th label fails canonical transport
validation with HTTP 400. A depth-one query reaches the hub and returns 256
statements across two entities.

The hidden case stages 4,096 outgoing edges from one root to distinct objects
using a private node as the predicate. One additional edge in that partition
fails with HTTP 413. Two other sources both publish the same two visible
statements. The scoped reader's depth-one result and digest must remain
unchanged. A separate unfiltered depth-zero probe checks the same redaction.
The operator sees one public root statement before these edges arrive and
exceeds the 4,096-statement work limit with HTTP 429 afterwards.

Each JSON record reports the boundary pair, response body sizes, timed pages
and plans for the production partition and outgoing statement queries. The
timing conventions and reader session cap match the staged publication profile.
Both cases verify full pages and a separately computed terminal digest after
restart. The plans come from Python SQLite on the retained host database and
identify that SQLite version. They do not measure internal workerd row reads.

On 2026-12-12 both local hosts returned matching SHA-256 digests for each
case. The commands above used macOS 26.6 arm64 and Rust 1.96.1 release
builds with local Wrangler 4.170.0. An independent Linux QA guest was active.
Times below are milliseconds for one first page after restart, then p50 / p95
for seven warm first pages and eleven continuations including three replays.
Body sizes are the first and continuation page byte counts.

| Host | Case | Indexed rows | Cold | Warm | Continuation | Bytes |
|---|---|---:|---:|---:|---:|---:|
| native | blank | 2041 | 45.67 | 16.93 / 17.70 | 17.47 / 41.84 | 232 / 20436 |
| native | hidden | 4100 | 45.55 | 18.49 / 19.58 | 17.79 / 18.70 | 236 / 235 |
| workerd | blank | 2041 | 36.48 | 6.34 / 7.01 | 6.51 / 8.54 | 232 / 20436 |
| workerd | hidden | 4100 | 42.76 | 7.30 / 10.51 | 7.03 / 7.68 | 236 / 235 |

SQLite 3.51.0 used the degree primary key and the covering index
`rdf_assertions_neighborhood_partition` in all four inspections.

## Scoped import profile

The [Phase 0 Geas qualification](../docs/geas-projection-qualification.md) pins a real RDF export and its evidence, exercises both hosts at their import limits, and records the multipart decision.

Run `python3 qa/profile.py --imports --samples 10` from the repository root. Each signed create uses a fresh source binding followed by an identical replay. The Beads inputs contain independent open issues. The Turtle inputs contain distinct triples with named subjects. Each workload gets one warm-up pair and ten timed pairs using the existing loopback signing harness. The table reports median and p95 wall time in milliseconds on macOS 26.6 arm64 at `c23073b`.

| Input | SQLite create | SQLite replay | Local workerd create | Local workerd replay |
| --- | ---: | ---: | ---: | ---: |
| 7 Beads issues | 1.45 / 2.90 | 1.06 / 2.52 | 3.52 / 3.78 | 2.80 / 3.35 |
| 512 Beads issues | 14.86 / 22.77 | 4.55 / 5.98 | 86.00 / 95.52 | 38.96 / 40.77 |
| 100 Turtle triples | 1.00 / 1.16 | 0.94 / 1.14 | 2.76 / 3.10 | 2.77 / 2.92 |
| 2,048 Turtle triples | 2.82 / 2.93 | 3.16 / 3.31 | 6.22 / 6.73 | 6.61 / 6.96 |

The 512-issue create previously measured 18.20 ms median on SQLite and 107.19 ms on workerd over five samples. Joining the lease deadline to the current-record read and checking cycles and readiness only when an affected edge or lifecycle can invalidate them reduced this cost.

The profiler samples resident set size after each workload. Native RSS rose from 6,624 KiB after warm-up to 13,984 KiB after all four workloads. Aggregate RSS for the local workerd server processes rose from 309,792 to 477,632 KiB. These snapshots include server runtime, caches and the growing project. They measure whole processes rather than a single request or deployed isolate.

Both hosts limit the signed envelope to 64 KiB. The decoded ceilings are 512 issues, 2,048 dependency entries or 2,048 parsed triples per request. Turtle additionally limits expanded terms to 256 KiB, blank nodes to 256, distinct canonical local references to 256, and blank-node matching work to 65,536 steps. The first limit reached applies.

At `dbffb00`, the stripped native release measured 4,879,248 bytes and the production Wrangler dry run reported 1,516.78 KiB raw and 581.84 KiB gzipped. The release build and dry-run commands are listed above.

### Linux signing keys

On Linux with D-Bus, GNOME Keyring and Python 3 installed, run the signing test against a disposable keyring. It starts a private session bus and SQLite server, exercises creation, duplicate and concurrent writes, import, bootstrap, and signed node operations, then measures 30 fresh CLI processes per credential source.

```sh
cargo build --release --locked --manifest-path crates/cli/Cargo.toml
cargo build --release --locked --manifest-path crates/native/Cargo.toml
qa/secret-service.sh crates/cli/target/release/tixology crates/native/target/release/tixology-native
```

On a Linux arm64 Podman VM with Rust 1.100.1, the release CLI's median `pubkey` time was 5.94 ms using GNOME Keyring and 0.47 ms using an environment key. Both measurements include CLI startup.

### Deployment authority

Run `python3 qa/deployment.py` to exercise cold-root authority on disposable SQLite and workerd hosts. Pass `native` or `worker` to select one. The fixture signs requests to two projects, tests deployment and local grant ancestry, keeps a watch open across revocation, and restarts each host with the same storage. It tests both voluntary cold-root revocation and configuration-only replacement while the old root is live. The output includes median and 95th percentile times for 32 signed reads, including curl process startup.

On Linux, run `qa/setup-keyring.sh crates/cli/target/release/tixology crates/native/target/release/tixology-native` with D-Bus and GNOME Keyring installed to exercise initial provisioning. It uses a private keyring, local configuration, and stand-ins for the Worker build and Terraform. It creates three named sites, declines each plan, and checks a repeated setup against the original public keys and settings. A local SQLite server then verifies the stored cold and working keys through epoch issuance, project bootstrap, and revocation.

Run `python3 qa/deployment.py --profile native` or `python3 qa/deployment.py --profile worker` to measure signed reads and fresh project bootstrap at 128 and 2,048 live deployment grants.

To run the SQLite projection benchmark, use the following command.

```sh
cargo test --release --locked --manifest-path crates/domain/Cargo.toml --test authority deployment::deployment_projection_wall_time -- --ignored --exact --nocapture
```

With 2,048 live deployment grants and 100,000 historical key revocations, the benchmark applied 196 pages of at most 512 revocations. The largest serialized page was 2,109,069 bytes, including the projected grants. On the measured local run, reading all pages took 28.9 ms and applying them took 108.4 ms. The average check for an unchanged revision was 10.8 µs over 1,000 iterations. These measurements exclude HTTP and Durable Object round trips.

## Workflow preview admission

The default host suites check that new pins against the shipped workflow packages are refused and ordinary task acceptance and claiming still work. Run `python3 qa/run.py --workflow-role-preview` to explicitly build both hosts with managed workflow admission and exercise the signed runtime suite.

## Agent workflow verification

`python3 qa/run.py` runs the HTTP and CLI contracts on disposable native SQLite and local workerd instances. It drives the interactive approval terminal with a PTY. The worker-pool fixture starts four independent CLI processes, admits a suggested child through a separate reviewer, and verifies that exactly one worker receives it before more work is added.

`python3 qa/agent_turn.py` runs deterministic adapter tests. With the host CLIs signed in, use [the plugin verification commands](../integrations/agent-turn/README.md#verification) to exercise real agent sessions. Model-provider latency varies. The tests verify server-side signer identity and tix state directly.

Native Keychain fixtures require an isolated macOS VM. Use a disposable guest account without iCloud Keychain or access to host credentials. The fixture requires `TIX_QA_MACOS_VM=1` and a guest that reports `kern.hv_vmm_present=1`. The live agent, credential collection, OIDC, secret delivery, worktree identity, and trace cost fixtures share this requirement when using macOS Keychain.

For credential tests in the isolated VM, build the CLI and native service and run the following.

```sh
TIX_QA_MACOS_VM=1 python3 qa/credential_gc.py crates/cli/target/debug/tix crates/native/target/debug/tixology-native
```

On Linux, `bash qa/secret-service.sh crates/cli/target/debug/tix crates/native/target/debug/tixology-native` starts its own D-Bus session and keyring. Install gnome-keyring, D-Bus, libsecret-tools, procps and Python 3. The fixture checks managed and unmanaged profiles, active and crashed worker processes, lease renewal and expiration, and subsequent-run collection. The Linux fixture also disconnects the child from
Secret Service after session startup, recovers a live claim in a new session,
and verifies heartbeat and completion.

On Apple Silicon, a 100-sample local run of `python3 qa/profile.py --tasks --samples 100` measured signed HTTP claim-next at 1.79 ms median and 1.97 ms p95 on the native release build, and 3.79 ms median and 5.37 ms p95 on local workerd. Each sample claimed, renewed and completed one tix from a queue of 101 tix. The first sample was discarded. These measurements cover the configured local service and exclude model time and CLI startup.

### Claimed context and scoped secret delivery

In the isolated macOS VM, build the debug CLI and run `TIX_QA_MACOS_VM=1 python3 qa/secret_session.py native worker`. It creates a disposable Keychain and a separate manager and worker. The consumer verifies a random credential by digest. The fixture checks that tix takeover prevents further consumption and scans the local fixture for plaintext copies outside the provider.

With `TIXOLOGY_TEST_URL` pointing to a disposable host, run the following profiles.

```sh
cargo test --locked --manifest-path qa/Cargo.toml --test agent_context claim_context_profile -- --ignored --nocapture
cargo test --locked --manifest-path qa/Cargo.toml --test secrets -- --ignored --nocapture
```

With 2,048 visible specs, the first context page took 56 ms on native SQLite and 67 ms on local workerd. Reading all 103 pages took 2.17 s and 1.28 s respectively. With 32 visible secret references and 512 unrelated references, median catalog reads at depths 1, 16 and 64 took 10.21, 10.13 and 10.40 ms on native and 11.16, 11.02 and 11.48 ms on workerd (30 signed HTTP samples per depth, including curl startup). Opening 128 relay connections across 16 identities and checking the limits took 0.63 s and 0.77 s respectively.

The macOS Keychain canary also times 20 cached consumer invocations. One local run measured 42.79 ms median on native and 72.22 ms on workerd, including CLI startup, the authority check, Keychain decryption, and the child Python digest check.

### Repository and worktree identities

In the isolated macOS VM, run `TIX_QA_MACOS_VM=1 python3 qa/worktree_identities.py crates/cli/target/debug/tix native worker`.
The fixture uses a disposable Keychain, one primary checkout, and three linked worktrees.
It checks tix, phase, and full grants, interrupted enrollment, revocation, cleanup,
and hook delivery after the host changes directory. The private Linux Secret Service
check also runs the native fixture.

On Apple Silicon, ten consecutive `tix pubkey` processes from a nested worktree
directory took 0.153 s during the SQLite run and 0.154 s during the workerd run.
This measures CLI startup, local Git scope discovery, and Keychain access.

## Archive a live execution trace

The CLI trace ring retains up to 4,096 records, 64 MiB, or 14 days. For a
multi-phase run, start the local archive collector before Phase 0 and supervise it
until Phase V finishes. It reads only the enrolled checkout, origin, and project
selected by the CLI. Linked worktrees share their checkout's trace scope. Use a
fresh archive directory for each study.

Run from the enrolled checkout using a CLI build that supports
`trace archive-batch`. Set the origin and project to the live workflow's values.
Use a directory outside Git whose parent already exists.

```sh
archive="${XDG_STATE_HOME:-$HOME/.local/state}/tixology/phase-p/evidence"
tix trace enable
python3 qa/trace_archive.py --archive "$archive" collect \
  --tix "$(command -v tix)" --origin "$TIXOLOGY_ORIGIN" --project "$TIXOLOGY_PROJECT"
```

The foreground collector polls every 5 seconds by default. The initial poll
copies already-retained records from the ring. The collector then resumes from
its last committed event ID, in batches of at most 64. SQLite commits records
and cursor together, and replay deduplicates by event ID. Restart the same
command following any interruption. Source lock contention is retried up to five
times. A nonzero exit means the collector needs attention. If the ring overwrites the last cursor before collection resumes,
the report marks the missing window. A busy source, disabled capture, trace
loss, and host coverage can limit what evidence exists. Only observed evidence
contributes to counts and timing.

At the end of the workflow, stop the collector with Ctrl-C or SIGTERM. Run the
same collect command with `--once` for a final drain. Then report:

```sh
python3 qa/trace_archive.py --archive "$archive" report
```

The report prints event counts and observed tix timelines keyed by scoped
hashes of tix and claim generation. Missing timestamps and unobserved,
queue, and active time appear as JSON nulls. Compare `last_caught_up_ms` to the
end of the study and check both source gaps and host gap events before using
the results. The report omits private prompt text and the raw event metadata.

The collector creates the archive directory with mode 0700 and the SQLite
database with mode 0600. The database contains private prompt text already
retained by the ring. Keep it local and out of backups and version control.
A database is capped at 512 MiB, plus the bounded SQLite rollback journal
needed for the current transaction. If a commit fails, the checkpoint and batch
remain uncommitted, and the collector exits nonzero. The default lifetime is
45 days from creation. Set `--retain-days` at creation to choose 1–90 days,
covering Phase V. A running collector purges the database at expiry. If stopped,
the next archive command enforces expiry. To delete it earlier, stop collection
and run:

```sh
python3 qa/trace_archive.py --archive "$archive" purge
```

Archive purge and CLI ring purge are separate operations. Each deletes its own
local store.

Run the overflow, interruption, and isolation checks against the compiled CLI:

```sh
TIX_ARCHIVE_TEST_CLI=/absolute/path/to/tix python3 qa/test_trace_archive.py
```

## Ordinary phased handoffs

Run `qa/ordinary-handoff.sh /absolute/path/to/tix /absolute/path/to/tixology-native` on Linux with a disposable Secret Service. The script starts its own keyring and runs against native SQLite and local workerd. Supply `native` or `worker` as the last argument to exercise a single host. For the toolchain and build commands, see [.github/workflows/workflow-handoffs.yml](../.github/workflows/workflow-handoffs.yml).

The fixture uses a scripted process in place of the model. It starts the production worker loop with a scoped builder key, submits a first tix for review or puts it on hold, and checks that a fresh host claims and completes the second tix. A separate run kills the host after its Stop hook. The first tix must retain the same claim generation in that case. Signed HTTP contract tests exercise the reviewer and integrator paths on each host.

## Native Codex plugin upgrades

Use a checkout that contains Git revisions `82d07ad` and `3e9041e`. Install Python 3.12 or later and the Codex CLI. Install `pyte==0.8.2` and `ptyprocess==0.7.0` for native terminal tests. Run `python3 qa/test_codex_hook_upgrade.py` to test the terminal selection and receipt checks.

Run `python3 qa/codex_hook_upgrade.py` to test installation and recovery on the native host. The test creates a temporary Codex home. It installs plugin version 0.11.0 and upgrades it to 0.12.0 in the same cache. It verifies each installation against its Git revision. It uses a private pseudoterminal for native hook review. It uses a loopback provider for the model. The test does the upgrade while the provider holds a request.

Install `lsof` to test the setup guard. Run `python3 qa/codex_hook_upgrade.py --installer`. The test uses a temporary Codex home and a mock GitHub CLI. It checks setup deferral during native terminal and app-server sessions. It pauses attestation and starts overlapping terminal sessions in two Codex homes. It checks that a second installer for the same home defers and a second installer for a different home reaches attestation. It checks that late deferral preserves the cache and trust and that the original hooks run. The test then retries setup after the old sessions exit. It checks that the new hooks require native approval.

Run `python3 -B qa/test_assignment_upgrade.py` for the assignment upgrade
and rollback fixtures. The release handoff job uses a full-history checkout
to exercise historical plugin versions and A2 at
`10247beeb266fd92b7ea3f2f0149a25bda3bb1f3`. The fixture uses a synthetic
broker and preserves the same enrollment, worktree, signing configuration
and handoff operation during a rollback. It tests deferral while the
submission is awaiting its exact receipt.

Set `TIX_QA_NATIVE_ASSIGNMENT_UPGRADE=1` for native Codex tests.
Use a full checkout that includes the A2 revision and `c5f418fa` (0.24.0).
The tests use disposable homes and a loopback provider.
Check a clean install from HEAD. Verify the installed bytes and hook selection.
Stage the candidate during a live turn on each older version.
Wait for the original host to exit before activation.
Run the candidate and restore the previous selection.
Verify each handoff receipt and the original enrollment before cleanup.

To test the previous CLI, select a verified binary that supports
`bound-claim-next-v1` and predates `execution-brief-v1`.
The upgrade check uses a signed fixture with a temporary binding.

```sh
for host in native workerd; do
    PYTHONPATH=crates/native/scripts python3 -B qa/agent_knowledge_cli.py --host "$host" --previous-cli "$PREVIOUS_CLI"
done
```

The old CLI reads the claim. The candidate reads the execution brief.
The old CLI reads the same claim again.
Each read must preserve the claim ID, generation and binding bytes.
The published memory must remain readable.
The comparison uses only GET requests during the three binding reads.

Run `python3 qa/phased_worker_upgrade.py` in a full-history checkout with Codex installed to exercise a native 0.13.6 upgrade and reinstall. Two fixture workers retain distinct enrollment data. The installed launcher accepts each original signer and refuses a swapped signer before launch.

At commit `017310e408c956745d5ab3347dedc17d7fafd390`, `python3 qa/agent_turn.py` passed all 117 adapter tests in 122.747 seconds. Development qualification on 2026-12-09 used agent-turn 0.13.7, Git package tree `0c2037b6d95ff9de5506b6c68e725570c6a08683`, and Codex 0.174.0. The operator compared the installed package with its source, opened each worker’s own scoped signing session, and ran `agent-launch.py --expected-signer PUBLIC_KEY -- /usr/bin/touch MARKER`. Each trial used a fresh marker. The table records exit status and whether the host created it.

| Worker | Original key, first install | Other worker’s key, first install | Original key, reinstall | Other worker’s key, reinstall |
| --- | --- | --- | --- | --- |
| Development slot 4 | 0, created | 1, absent | 0, created | 1, absent |
| Development slot 5 | 0, created | 1, absent | 0, created | 1, absent |

The operator compared hashes and presence of the identity pointer, original provisioning receipt, guardian identity selection, optional runtime selector, and private archive configuration before and after both installations. All ten comparisons matched. A fresh Codex app-server command executor for each slot passed session check, matched the original public key and completed a signed development queue read. Both refused a mismatched expected key before the read. These were read-only development checks. The reproducible fixture above uses synthetic stores.

Run `python3 qa/codex_hook_upgrade.py --require-continuity --trace-hook-launch` to test continuity and show the native command runner trace. For continuity, Stop and PostToolUse must each complete once from the original approved release after the upgrade. In a fresh session, the changed hooks must require review and complete after native approval.

On macOS, Codex CLI 0.174.0 and 0.175.0 pass the fresh-session checks. The continuity check fails for both versions. Both original hooks report `No such file or directory (os error 2)` and the trace gives `hook.command_outcome=trust_error`. The same failure occurs with `codex plugin marketplace upgrade tixology` on a Git marketplace. Before the setup guard was added, the same failure occurred with `setup.sh --codex-plugin` and the installer test's synthetic release and GitHub responses. A test hook that uses a system executable to check the session working directory gives the same result.

The Codex installer removes the old plugin directory. The active session still uses this directory for its native content check. The check fails before Codex starts the hook shell. A stable command path only changes what Codex can run after the check. `PLUGIN_ROOT` points to the installed plugin directory. `PLUGIN_DATA` points to writable data and has no effect on which directory Codex checks. [Codex hooks](https://learn.chatgpt.com/docs/hooks) · [Codex command runner](https://github.com/openai/codex/blob/rust-v0.175.0/codex-rs/hooks/src/engine/command_runner.rs#L230-L294) · [Codex issue 31383](https://github.com/openai/codex/issues/31383)

In a control test, the active session used a separate Codex home. Both original hooks completed while the other home received the update. The continuity check requires an update to the active session's cache.

Run `python3 qa/codex_hook_upgrade.py --marketplace-pin` to test a temporary Git marketplace ref. The test registers a disposable Git repository and uses only the loopback model. It verifies two controls on Codex CLI 0.174.0. An unpinned startup removes the old cache. An explicit marketplace upgrade also removes the old cache. Both controls check the resulting failure of the original Stop and PostToolUse hooks.

With a matching ref, the test checks the Git lookup during each additional startup. It checks that the original cache stays present. It then adds a verified copy of the new release to the test cache and checks that startup keeps both copies. The original turn must complete both hooks. After the original host exits, the test removes the test copy and releases the ref. Startup must then install the new release. A fresh session must complete both hooks after native review.

Use a stable ref that matches the installed marketplace revision to delay automatic replacement during active sessions. Finish those sessions before you release the ref. Review the changed hooks in a fresh session after the upgrade. The pin test verifies this delay. Use `--require-continuity` to test hook execution during replacement itself.

## Bel handoff retry

Get the two job records for run `48305185804`. Run the check from the repository root.

```sh
gh api repos/Epiphytic/tixology/actions/jobs/148307604785 > bel-original-job.json
gh api repos/Epiphytic/tixology/actions/jobs/148325371060 > bel-retry-job.json
python3 qa/bel_handoff_rerun.py bel-original-job.json bel-retry-job.json
python3 -m unittest discover -s qa -p test_bel_handoff_rerun.py
```

Exit status 0 identifies a successful retry with all four cleanup steps.
Exit status 1 identifies a failed retry.
Exit status 2 identifies invalid evidence or input.
Exit status 3 identifies a retry that is still in progress.
Use a separate test to verify the supervisor restart policy.

## Bel supervisor restart policy

Use a disposable Linux guest with the same distribution and package versions as Bel.
Record the Linux image, package versions, upstream Git revision, and generated unit files.
Use an isolated runner and test repository for each run.
Install the runner with the normal installer.
Record the runner assignment, the supervisor invocation ID, and the cleanup result.

| Test | Required result |
| --- | --- |
| Baseline package update during a job | The package update requests a restart of the Bel supervisor. The supervisor restarts before cleanup is complete. The job loses its cleanup steps. |
| Candidate package update during a job | The package update completes. An unrelated service restarts as usual. The Bel supervisor keeps its invocation ID until the job and its cleanup are complete. |
| Candidate package update during cleanup | The supervisor keeps its invocation ID until the runner exits and cleanup is complete. |
| New job during drain | The supervisor completes accepted assignments. The supervisor stops new assignments during the drain. |
| Repeated restart request | One new supervisor invocation follows the drain. The new supervisor accepts and completes a job. |
| Unexpected supervisor exit | Recovery records the job and restart results accurately. The supervisor returns to service after recovery. |
| Guest reboot with a pending restart | The new supervisor checks the pending request before it resumes admission. It does not repeat a restart that the reboot completed. |
| Package update while idle | The supervisor restarts and completes a new job. |
| Installer upgrade and rollback | The installer applies and removes the restart policy through its usual procedure. Unrelated units, repositories, and runner custody keep their configuration. |

Use the distribution's package update command to start each package test.
Keep the package log and the systemd journal.
Compare their times with the job and cleanup records.

### Package update fixture

Use Ubuntu 24.04 with systemd as PID 1.
Use the Ubuntu `needrestart` package from the 3.6-7ubuntu4 series.
Install Python 3, a C compiler, GnuPG, and the Ubuntu `unattended-upgrades` package in the guest image.
Use the offline installer below to start the test supervisor.
Make sure the runner is idle before you prepare the fixture.
Run this command as root in the guest.

```sh
python3 qa/bel_package_restart.py --disposable-guest prepare
```

The fixture adds a systemd drop-in and starts an unrelated control unit.
Both units load a library from a fixture Debian package.
The update command replaces only that package.
The fixture signs a local APT origin with a temporary key.
The Ubuntu `unattended-upgrade` command reads only that origin for this test.
The installed `needrestart` configuration controls the package restart.
The command sends the APT log to standard error.
Standard output contains one JSON record with the `needrestart` version, the package version, and the systemd invocation IDs before and after the update.

Start a test job and keep its job step active.
Run the update command as root before you release the job step.

```sh
python3 qa/bel_package_restart.py --disposable-guest update --expect preserved
```

On the original supervisor, the expected result is `restarted` with exit status 1.
On the candidate, the expected result is `preserved` with exit status 0.
Exit status 2 identifies a fixture failure.
The unrelated unit must restart in both tests.
Repeat the candidate update while the job is active to test a second restart request.
Repeat the test in a fresh guest with the job in post-job cleanup.
Keep the cleanup step active until the package update is complete.

Release the job step or the cleanup step.
Wait for the runner to exit.
Wait for the supervisor to start again.
Use `before.time_us` from the first update record in the next command.

```sh
python3 qa/bel_package_restart.py --disposable-guest snapshot --since-us UPDATE_TIME_US
```

The snapshot must show one supervisor start after the update request.
Run a new job to verify admission after the restart.
Use a fresh guest for the idle, unexpected-exit, reboot, and rollback tests.
For the idle test, use `--expect eventual`. This command waits up to 60 seconds for the restart.
For the reboot test, enable persistent journal storage in the guest image.
Use the job record to verify cleanup.
Use the unattended-upgrade log to verify the package transaction.

### Optional GitHub test runner and held job

Use a dedicated test GitHub App installation and a private test repository.
Give the test runner access to the test repository only.
Use the same upstream Git revision for the installer and supervisor.
Use the Bel example configuration as the source for the test configuration.
Set the App, account, paths, network, worker image, and verified asset values for the isolated test installation.
Use the default `bel-ci` installation name for this fixture.
Install the supervisor and worker from the upstream checkout as root.

```sh
bash scripts/runners/setup-bel-container.sh --config "$BEL_FIXTURE_CONFIG" --dry-run
bash scripts/runners/setup-bel-container.sh --config "$BEL_FIXTURE_CONFIG"
```

`BEL_FIXTURE_CONFIG` is the path to the root-owned test configuration.
The installer needs LXD with its own storage and network in the Ubuntu guest.
The worker image and the Ubuntu package host can have different versions.
The test App key, rootless Docker archives, runner assets, and test repository are installer inputs.

Copy the contents of `qa/fixtures/bel-handoff-workload` to the root of the test repository.
Put the workflow on the default branch of that repository.
Run the workflow with a new gate ID for each job.

```sh
gate=$(openssl rand -hex 16)
gh workflow run bel-update.yml --repo "$BEL_FIXTURE_REPOSITORY" -f "gate=$gate"
```

`BEL_FIXTURE_REPOSITORY` is the test repository in `OWNER/REPO` format.
Use the test worker guest for the next steps.
The gate directory in that guest is `/var/tmp/tix-bel-GATE_ID`.
The action makes an `active.entered` file during the job.
Wait for `active.entered` before the active job test.
Use `touch active.release` in the gate directory to release the job.
The action makes a `post.entered` file when the post action starts.
Wait for `post.entered` before the post-job test.
Use `touch post.release` in the gate directory to release the post action.
A five-minute limit applies to each gate.
The `post.complete` file records completion of the post action.
Get the job record from GitHub to verify full cleanup and completion.

For the active job test, run the package update after `active.entered` and before `active.release`.
For the post-job test, release the active gate first.
Run the package update after `post.entered` and before `post.release`.
In both tests, compare the supervisor invocation ID with the ID from before the update.
Release the held gate only after the package update ends.
For the candidate, verify a successful post action, a successful job, and one subsequent supervisor start.

Run the local gate test with this command.

```sh
python3 -m unittest discover -s qa -p test_bel_workload.py
```


### Offline supervisor and held workload

Use a fresh Ubuntu 24.04 virtual machine for each scenario.
Run the commands in the virtual machine as root.
Record the exact upstream Git revisions used for the baseline and candidate.
The baseline revision is `d2286b91f86be965b73f4bf72527351bb968ecc7`.

Make the qualification marker after you confirm the virtual machine is disposable.
The marker applies only to this boot.

```sh
install -m 600 /etc/machine-id /run/tixology-bel-qualification
```

Set `BEL_UPSTREAM_CHECKOUT` to the upstream checkout inside the virtual machine.
Install the baseline with this command.

```sh
python3 qa/bel_offline_supervisor.py install --disposable-guest --upstream "$BEL_UPSTREAM_CHECKOUT"
```

For a candidate that supports the restart policy, add `--enable-restart`.
The adapter uses the upstream remote supervisor installer, service, pool, broker, and worker HTTP requests.
It supplies a local registration inventory and a local worker process.
It supplies the supervisor command through a systemd drop-in.
It uses no GitHub App key, runner registration, SSH service, or Docker service.
Use a separate GitHub test to verify the complete worker installation and actual runner cleanup.

Run the package fixture `prepare` command while the supervisor is idle.
Make one workload offer with a new name.

```sh
work=/var/lib/tix-bel-offline/workload
printf 'job1\n' > "$work/offer.tmp"
mv "$work/offer.tmp" "$work/offer"
```

Wait for `job1/active.entered` in the workload directory.
Run the package fixture `update --expect preserved` command.
The baseline must report a restart and exit with status 1.
The baseline workload must report interruption.
For the candidate, verify that the package fixture exits with status 0.
Verify that the workload has an active admission lease in `/var/lib/tix-bel-offline/state/admission.json`.
Release the active phase with `touch "$work/job1/active.release"`.
Wait for `job1/post.entered`.
Read the admission record again.
The lease must stay active during the post phase.
Verify that `job1/runner.exit` and `job1/cleanup.complete` are absent.

For the separate post-phase test, run the update after `post.entered` in a fresh virtual machine.
For the repeated update test, run a second update before releasing the held phase.
For the candidate, the supervisor must keep its invocation ID while the post phase is held.
Release the post phase with `touch "$work/job1/post.release"`.
Wait for `job1/cleanup.complete`.
Read `job1/runner.exit`.
A value of `0` records a successful exit of the child runner process.
The worker sends the `runner_exited` heartbeat field only after it observes that exit and completes cleanup.
Use the snapshot command with the first update timestamp to count subsequent supervisor starts.
Verify that the lease is released and that there is one start.
Offer a second workload with a new name.
Release its active and post phases to verify that admission works again.

For the unexpected-exit test, use `systemctl kill --kill-whom=all --signal=SIGKILL bel-ci-supervisor.service` in the disposable virtual machine.
Record the interruption and the new invocation ID.
For the reboot test, reboot the disposable virtual machine while the update request is pending.
Restore the boot-local qualification marker before you run the package fixture again.
Verify recovery and subsequent admission with a new workload.
For the idle test, run the package fixture with `--expect eventual` and no offer.
For the rollback test, wait for idle and run the candidate installer without `--enable-restart`.
Compare the generated service and restart hook before and after rollback.
Keep the package, journal, admission, and workload records for each scenario.

To test the offline broker and worker without systemd, point `BEL_UPSTREAM_RUNNERS` at the upstream `scripts/runners` directory.

```sh
BEL_UPSTREAM_RUNNERS="$BEL_UPSTREAM_CHECKOUT/scripts/runners" python3 -m unittest discover -s qa -p test_bel_offline_supervisor.py
```

The live Codex turn, trace, workflow proposer, and hook-probe tools create a fresh Codex home per run. Set `TIXOLOGY_QA_CODEX_API_KEY` to an independently issued QA credential. Only the Codex execution receives it as `CODEX_API_KEY`. File-based login and configuration in the caller’s home stay there. Run `python3 -m unittest discover -s qa -p test_live_codex_credentials.py` to exercise both temporary-home setup paths with synthetic credentials.

## Laptop listener admission with low persistent storage

Use an isolated Epiphytic/.github checkout. Use commit
`8868a6b02f1ed02054012e6f7f97bde6a894921a` for the initial test. Make
sure that `scripts/runners` in that checkout has no local changes.
Set `UPSTREAM_CHECKOUT` to the path of that checkout.

```sh
python3 qa/laptop_listener_admission.py "$UPSTREAM_CHECKOUT" red
```

The initial test starts four Linux ARM64 and four macOS listener launch
intents at 17 GiB free. It uses the upstream broker, pool, transport and
worker hook. The fixture replaces GitHub operations and guest commands.
The hook waits 900 simulated seconds on each platform. It exits with
code 1 and has no execution lease.

To check the three archived job logs from PR #159, add
`--logs "$LOG_DIRECTORY"`. Use the file names `148443362428.github.log`,
`148443362477.github.log` and `148443362588.github.log`.

Run the qualification checks against the merge commit for
Epiphytic/.github PR #20. Set `INSTALLER_SHA` to
`3a8bfad1c494a3856e106d659db70b16552a61c4`. Check out that commit
in `UPSTREAM_CHECKOUT`.

```sh
python3 qa/laptop_listener_admission.py "$UPSTREAM_CHECKOUT" qualification \
  --revision "$INSTALLER_SHA"
```

The fixture uses temporary runner state and loopback HTTP. The status
command for the upstream installer reads the laptop configuration.

```sh
python3 -B scripts/runners/runnerctl.py --config "$LAPTOP_CONFIG" status
```

Read `pool.storage_intake` for the storage state. Read
`pool.awaiting_capacity` for the offer reason. The fixture checks these
fields through the same loopback control endpoint.

GitHub can assign a job after local listener shutdown has started. The fixture
checks that an assignment before the local stop commit keeps its job
identity. It also checks that a busy registration stays in the inventory
after a local stop commit. Use the archived logs as evidence of the
original incident.

### Reproduce the code index

Warm the offline Cargo cache and use a pinned CLI and rust-analyzer 1.96.1.
From the repository root, run this check against a full commit ID.

```sh
python3 -B qa/code_reproducibility.py --commit "$commit" \
  --cli /abs/tix --cli-sha256 "$cli_sha256" \
  --rust-analyzer /abs/rust-analyzer
```

The verifier refreshes two disposable checkouts and compares every artifact.
It checks checkout B and proves each Turtle file against the root from A.
Both checkouts are removed. To exercise the small real-CLI fixture, set
`TIX_CODE_REPRO_CLI=/abs/tix` and run
`python3 -B -m unittest qa.test_code_reproducibility`.

### Staged code index

Stage the generated files. Run `tix code index check --staged` or enable
the pre-commit check with `TIX_CODE_INDEX_STAGED=1`.

For the local macOS ARM64 PR gate, build tix from HEAD with Cargo 1.96.1,
`--locked --offline`. Add `--pr-base <local-base>` and
`--rustc "$(rustup which --toolchain 1.96.1 rustc)"` above. Use
`--allow-bootstrap` only when both trees lack the corpus.

`tix code index refresh` publishes a complete directory on macOS and Linux.
It checks inputs before publication and prints no digest on failure.
Inspect any retained `docs/ontology/.tix-code-refresh` directory before
retrying. `code index verify` proves file membership against a trusted
digest.

### Local publication resource sampling

Use Python 3.11+ and macOS or Linux with procps. Run the ordinary latency
profile separately without sampling to avoid observer overhead.

```sh
python3 -B qa/test_host_resources.py
python3 -B qa/profile.py --rdf-publication --host-resources --samples 10 --sizes 1000 10000 100000 \
  --native crates/native/target/release/tixology-native \
  --worker-config crates/worker/build/qualified.toml --baseline-worker "$BASELINE_BUNDLE"
```

Set `BASELINE_BUNDLE` to the earlier worker-build output directory or omit
`--baseline-worker` and its argument. The workerd report includes the sum of
individually gzipped index.js, index_bg.wasm and worker/shim.mjs beside the
configured entry point, plus baseline and current minus baseline bytes if supplied.

Each `host_resources` record covers three separate processes or process trees.
`interrupt` includes bootstrap and partial upload. `publish` includes resume,
remaining uploads, validation and commits. `read` covers paged reads after restart.
Each window starts after host readiness and ends before shutdown. A sequential
fixture must launch one new subtree with a stable set of matching tixology-native
or workerd processes. Missing samples or changed PID and start-time pairs fail the run.

`observed_process_cpu_ms` sums local process user and system time deltas from
ps at 10 ms resolution on macOS and 1000 ms on Linux, where short runs can
round to zero. These measurements include background activity in the host and
cannot estimate deployed Worker invocation billing. `peak_rss_kib` is the largest
summed resident set observed at both boundaries and between them with a 50 ms
poll delay. Samples can miss transient peaks and shared pages can count twice.
`indexed_rows` counts persisted assertions after reopening the database.

#### Local process measurements at 77589017

Apple Silicon, macOS 26.6, ten requested samples per size. Each cell gives
observed CPU in ms / sampled peak RSS in KiB for one host lifetime.

| Host | Indexed rows | Interrupt | Publish | Read |
| --- | ---: | ---: | ---: | ---: |
| native | 1,000 | 600 / 22,976 | 390 / 21,008 | 290 / 19,184 |
| native | 10,000 | 1,230 / 23,200 | 2,730 / 21,680 | 330 / 19,136 |
| native | 100,000 | 1,210 / 23,104 | 29,860 / 22,160 | 310 / 19,376 |
| workerd | 1,000 | 680 / 289,216 | 400 / 389,360 | 400 / 397,632 |
| workerd | 10,000 | 1,370 / 515,280 | 1,630 / 512,992 | 470 / 395,472 |
| workerd | 100,000 | 1,220 / 511,744 | 10,130 / 565,968 | 420 / 396,336 |

With Rust 1.96.1 and the same locked release build command in both trees
(`worker-build --release --out-dir build/qualified --locked`), the summed
gzip size rose from 962,795 bytes at the RDF plan revision `9d029c7f` to
1,664,499 bytes at `b095d14c` (+701,704 bytes). This covers all intervening
changes. The measured Worker sources remained unchanged through this run.
Python 3.14.5 compressed each of `index.js`, `index_bg.wasm` and
`worker/shim.mjs` separately with `gzip.compress(data, mtime=0)`.

### Final staged publication transaction cost

```sh
python3 -B qa/test_rdf_commit_cost.py
python3 -B qa/rdf_commit_cost.py --native crates/native/target/release/tixology-native \
  --worker-config crates/worker/build/qualified.toml
```

The default run compares 1,000, 10,000 and 100,000 indexed assertions in 13
prior sources on each host. Use `--host native --sizes 1000` for a smoke test.
Only runs with multiple sizes compare growth. The driver builds a disposable
domain example with the locked domain dependencies, the native JSON database
adapter and bundled SQLite with statement scan status enabled. The shipping
build stays unchanged. For repeated checks at the same revision, reuse the
instrument with `--replay qa/target/commit-cost/debug/examples/rdf_commit_cost`.

Each fixture validates the same new one-part, one-assertion stage, stops for
SQLite backup, then reopens for the signed commit. The replay uses the recorded
actor, event, deadline, publication second and Nostr mechanism. It derives the
microsecond clock from whole seconds. The receipt and persisted event, stage,
publication, revision and assertion evidence must match the signed result.

JSONL reports logical SQLite work in the replay. These counters exclude host
startup, HTTP authentication, transaction setup and teardown, and snapshot
verification. They cannot estimate deployed billing. NVISIT sums scan-loop
visits, including repeated visits. VM steps count executed instructions.
SQLite total changes includes trigger writes and excludes separate index
maintenance charges. A calibration scan checks reuse and growth from 3 to
1,003 rows before each replay.

Counters must remain equal across input sizes within each host. The ceiling
of 6,400 visits allows for five schema lookups by `has_mirror_schema` and
small host catalog differences. The separate 64-visit limit outside the
catalog prevents those lookups from masking scans of application rows.
The other ceilings are 21,000 VM steps and 13 changes. This measures a fixed
commit with unchanged authorization and stage size. Changes to the schema
or SQLite version can require recalibration.

#### Replay results at 9c8a9b1d

On Apple Silicon with macOS 26.6, each row below held at all three sizes.
Each replay matched the corresponding signed commit and persisted effect.

| Snapshot | Visits | Schema | Other | Changes | VM steps |
| --- | ---: | ---: | ---: | ---: | ---: |
| native | 6,046 | 5,995 | 51 | 13 | 20,226 |
| workerd | 6,061 | 6,010 | 51 | 13 | 20,271 |

### Real graph publication and rebuild

Run with the Geas qualification environment and an existing upstream checkout.

```sh
target/geas/venv/bin/python -B qa/test_rdf_graph_profile.py
target/geas/venv/bin/python -B qa/rdf_graph_profile.py "$GEAS_CHECKOUT" \
  --native crates/native/target/release/tixology-native \
  --worker-config crates/worker/build/qualified.toml --samples 10
```

The Geas case builds and verifies the pinned topic and evidence, then retracts
the questioning claim's stance in a disposable copy. The repository case
uses a representative subset at the current checkout. It combines the full
`rdf-publication.ttl` modules from `docs/ontology/history` and
`docs/ontology/specification`, then removes one decision label in memory.
Use the same checkout for comparisons. The transport encoder covers the
named subjects and IRI or literal objects used by these inputs.

Each case checks a complete outgoing depth-one neighborhood against RDFLib
and an independently framed digest. Geas follows the claim to evidence
anchors. The repository case follows the decision to the affected capability.
Both revision exports use signed staged part reads, exact byte comparisons
and RDF graph isomorphism.

Only after stopping the disposable host does the driver delete version two's
assertion rows and seed its backfill queue. It verifies that no rows remain,
then reopens the host for bounded signed exact-version backfill requests.
The queue must drain. Both revisions must retain their IDs, part SHA-256
values, exact indexed triples, adjacency coverage and export content.

JSONL lists revision metrics in publication order. `total_ms` sums HTTP
round trips for each operation. Import and replacement include staging,
upload, validation and commit. Rebuild includes the signed backfill requests.
Fixture preparation, signing, process startup and offline verification are
excluded. Cold means one first query after another process restart. Warm
queries reuse that process. `ms` and `response_bytes` report per-request
distributions with nearest-rank percentiles.

#### Fixture timings at 6b7db02c

Apple Silicon, macOS 26.6, pinned Geas and the two RDF publication modules
as checked in before this benchmark updated the ontology. Times are in ms.
Import, replacement and rebuild sum the measured requests. Parentheses show
the number of rebuild requests. Cold is one first read after restarting the
host. Warm percentiles cover ten subsequent requests.

| Host | Input | Assertions | Import | Replace | Rebuild | Cold | Warm p50 / p95 |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| native | geas | 549 → 548 | 281.118 | 763.119 | 140.84 (3) | 46.784 | 21.295 / 22.334 |
| native | rdf-publication-modules | 2,447 → 2,446 | 965.078 | 2320.256 | 416.659 (10) | 27.001 | 13.253 / 14.92 |
| workerd | geas | 549 → 548 | 149.949 | 252.66 | 113.683 (3) | 68.079 | 8.478 / 10.056 |
| workerd | rdf-publication-modules | 2,447 → 2,446 | 425.575 | 847.391 | 280.015 (10) | 65.875 | 9.047 / 12.844 |

### Staged RDF publication limits

```sh
python3 -B qa/test_rdf_staging_bounds.py
python3 -B qa/rdf_staging_bounds.py --native crates/native/target/release/tixology-native \
  --worker-config crates/worker/build/qualified.toml
```

The greedy fixture packs 39 parts of 256 short statements, 24 parts of one
48 KiB statement, and a 232-statement tail of 16 KiB. Together these reach
64 parts, 2.5 MiB and 10,240 distinct statements (the historical baseline
measured below; current single-stage specification limits are 128 parts,
5 MiB and 20,480 distinct statements). A signed read verifies every
published byte. Traversal reaches depth two with 64 entities on the first
page and one on the second. Depth three and page size 65 must fail.

Each aggregate negative case exceeds one limit by one while retaining
the other two exact totals. A proposal must fail at begin. An ordinary
transfer can stage every part, but both advance and commit must fail.
Both oversized part descriptors must fail at begin. For an existing
transfer the driver tests 49,153-byte ingress and 257 valid statements.
The latter descriptor declares the maximum legal 256 statements while
matching the actual length and SHA-256 to isolate the count check.

The driver compares read-only SQLite snapshots of stage rows, reservations,
part references, receipts, published heads and neighborhood sessions around
each rejection. It delays explicit aborts until comparisons finish to avoid
racing collection of expired rows. It then verifies the committed receipt,
bytes and neighborhood digest again. JSONL timing distributions cover only
the successful publication's part uploads, validation advances, commit and
first signed readback. Use `--host native` or `--host workerd` for one host.

At `98c0c0ea` on Apple Silicon with macOS 26.6, both hosts returned the
same publication and neighborhood SHA-256 values. The following measurements
are HTTP times in ms. Pairs give p50 / p95. Each host made one commit.

| Host | 64 uploads | 66 advances | Commit | 64 part reads |
| --- | ---: | ---: | ---: | ---: |
| Native | 30.523 / 34.675 | 28.051 / 31.988 | 27.295 | 13.472 / 14.695 |
| workerd | 15.231 / 20.199 | 8.387 / 11.599 | 9.034 | 4.804 / 6.091 |

Separate `rdf_revision_index.check_revision_cap` runs with both values of
`legacy_only` on both hosts filled the 128 MiB and 262,144 assertion
reservation budgets. The legacy-only case also occupied 4,096 revision
slots. One additional part remained readable from fallback storage in
each case. Capacity for complete indexed retrieval ends at the reservation
limit even when publication succeeds. These checks seed accounting rows
in stopped disposable fixtures and measure quota behavior.

### Interrupted CLI publication and legacy conflict

Use the pinned macOS tix 0.8.0 executable as `OLD_TIX` and the current
release-mode binary as `NEW_TIX`. The script checks the old binary's SHA-256
before running any CLI operation. The Python environment needs RDFLib.

```sh
target/geas/venv/bin/python -B qa/test_rdf_dev_qualification.py
target/geas/venv/bin/python -B qa/rdf_dev_qualification.py \
  --old-cli "$OLD_TIX" --new-cli "$NEW_TIX" \
  --native crates/native/target/release/tixology-native \
  --worker-config crates/worker/build/qualified.toml
```

Local runs bootstrap disposable hosts. The current client preflights 2,560
statements and opens a new ten-part stage with expected version zero. During
the first import, at most twelve signed status probes wait for evidence of
an accepted part. The driver interrupts and reaps just that importer. The
number accepted can vary with scheduling. A repeat begin must recover the
same stage with a nonempty suffix still missing. A fresh status check confirms
the suffix before one resume attempt. The resulting receipt must identify the
original stage and version one. A divergent inline import with the old
client must return HTTP 409 and an import conflict under `conflict_on_change`.
The driver compares source-scoped Turtle exports with the input using RDF
isomorphism before and after that refusal.

For an authorized dev run, choose a fresh reviewed `QA_SOURCE` matching
`qa-rdf-` plus 32 lowercase hexadecimal digits. Record it before starting.
Run under the installed signing broker with the explicit dev options below.
Both CLI children inherit the signing session directly.

```sh
tix session run --no-prompt -- target/geas/venv/bin/python -B qa/rdf_dev_qualification.py \
  --old-cli "$OLD_TIX" --new-cli "$NEW_TIX" --dev \
  --origin https://tix.dev.epiphytic.org --project tixology --source "$QA_SOURCE"
```

The dev run writes to `/spec/qa/rdf/` only after confirming source version
zero. A successful run leaves one scratch publication. A failed run can
leave an open transfer or a committed result. Inspect the recorded binding
before considering another run. Reports omit command output, source names
and signing details.

At `5b8b7200`, local native, local workerd and dev each returned the same
graph for the 2,560 assertions. The runs retained one, two and one accepted
parts respectively before resume. All three refused the conflicting legacy
import with HTTP 409 and kept the original version-one receipt.

For rollout, deploy the compatible server before updating writers. Retain
the old documents while verifying both source versions and exports. Keep
old clients read-only for migrated sources by retiring their write grants
at cutover. The conflict test covers the explicit conflict policy only.
A writer with permission to replace data can choose a different policy.
For rollback, pause new writes, keep the compatible reader and storage,
and compare the retained exports before restoring any writer. A client
rollback alone cannot convert a staged history to the older storage format.

### Phase V execution review

```sh
python3 -B qa/test_phase_v_report.py
python3 -B qa/phase_v_report.py "$SANITIZED_INPUT"
```

Use the fixed, access-controlled collection containing only the format 1
CLI aggregate `trace-summary.json` and 62 verified signed-readback arrays
`workflow-000.json` through `workflow-061.json`. Verification of provenance
belongs to collection. The driver validates the pinned reviewed-build digest,
work revision, full transition and state sequence, identifiers and clock.
The 14-event path requires another integration claim before integration.
The input SHA-256 covers a compact sorted-key JSON array of the parsed CLI
summary followed by receipt arrays in filename order.

Workflow intervals use recorded microseconds and nearest-rank p50 and p95
with sample counts. Ready starts at enrollment into the ready state. Elapsed
time includes waiting. Task prefixes describe only the observed cohort.
CLI rates are fractions. UTC day numbers count days since the Unix epoch.
The driver emits fixed categories, folds unfamiliar labels into `other`,
and counts phase tag presence without disclosing tags. No CLI-to-ticket
join is available. Unknown queue time, active time and unobserved attempts
remain null. Known eviction and drop counters limit coverage.

Use the [repository RDF profiler](rdf-profile.md) to compare the packed sizes of complete graphs and individual files at a Git revision.
