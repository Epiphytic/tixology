# SPIFFE mTLS loopback qualification

The local test meets the qualification in signed decision 1029 for this build.
Cloudflare-specific behavior remains untested and is optional for this qualification.
PR 115 passed its hosted handoff check and merged at `877984aab3a1426f5e46251a3bc506ef280ac01e`, which contains the tested sources.

| Evidence | Result |
| --- | --- |
| [Companion test-first record](https://tix.dev.epiphytic.org/projects/tixology/tasks/spiffe-loopback-mtls-test-service/turns?after=1180) | The first run failed all 11 tests before the fixture was implemented. The permissions test failed in a separate run before its fix. Both evidence file digests matched signed comment 1181. |
| [Independent verification](https://tix.dev.epiphytic.org/projects/tixology/tasks/spiffe-loopback-mtls-test-service/turns?after=1286) | All 12 tests passed at `9052539f601279f8bed304e5bec17aa2b1bbe673`. |
| [PR 115 fixture revision](https://github.com/Epiphytic/tixology/commit/7326c68e880e4843b9656fd6130398144abc43de) | The native and identity crates match the independently tested revision. All 12 tests passed in 0.07 s on macOS 26.6 arm64 with Rust 1.96.1. Three concurrent pairs passed all 12 tests per process and left six empty temporary directories. Each process took 0.075 to 0.081 s. |

The application receives the verified identity `spiffe://loopback.test/workload` from the TLS connection.
The server rejects an unknown issuer, a missing certificate, expired and future certificates, and an unconfigured URI trust domain.
The application returns HTTP 403 for a different workload in the configured trust domain, even if the request supplies the expected identity in a header.
The alternate hostname and route checks accept the verified peer and reject a client that sends the header without a certificate.
The client rejects a server hostname that is absent from the server certificate.
The cleanup checks verify that the listener refuses connections and that the key and its directory are gone after a successful request and after an injected panic.
The fixture also checks that the key and directory have private permissions.

## Repeat the test

Extract the exact revision into a new directory from a repository that has the commit.

```sh
fixture=$(mktemp -d)
git archive 7326c68e880e4843b9656fd6130398144abc43de | tar -x -C "$fixture"
cd "$fixture"
cargo test --locked --manifest-path crates/native/Cargo.toml --bin tixology-native x509::loopback::
```

Run the test executable printed by Cargo twice at the same time.
Set a different empty `TMPDIR` for each process.
Pass `x509::loopback::` to each process.
Verify that both processes report 12 passes.
Verify that both temporary directories are empty.
Repeat the pair two more times.
