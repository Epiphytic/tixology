# Work with project artifacts from the CLI

Check `tix artifact --help` for `upload` and `download`. Older releases,
including 1.49.2, lack these commands. To use this checkout without
replacing your installed CLI, run the following commands in a subshell.

```sh
cargo build --locked --manifest-path crates/cli/Cargo.toml --bin tix
export PATH="$(cargo metadata --no-deps --format-version 1 --manifest-path crates/cli/Cargo.toml | jq -r .target_directory)/debug:$PATH"
tix artifact --help
```

Use the project signer's ordinary Tix credentials and select the intended
deployment and project. The same commands work for humans and agents using
authorized project credentials. The server checks source and destination
permissions on each operation.

## Stream and verify files

Choose a stable 32-character lowercase hexadecimal artifact ID and keep the
original file and metadata until the upload completes.

```sh
tix --origin "$origin" --project "$project" artifact upload "$id" report.txt \
  --media-type text/plain --provenance "build report" --retention-policy reports
tix --origin "$origin" --project "$project" artifact download "$id" report-copy.txt
```

Upload signs 1 MiB chunks and retries the same chunk at the same position if a
transport failure interrupts the request. The service caps files at 256 MiB
and may apply a smaller deployment limit. Repeat the original command with the
same ID, bytes and metadata to resume an interrupted upload. The server verifies
the upload manifest before the client resumes at the committed position. Use
`artifact abort-upload "$id"` to release an unfinished upload. Reusing a
retired ID cannot restart it.

A write that exits 3 may have committed. For example, a lost upload
acknowledgment followed by a denial leaves the result uncertain. Keep the
original ID and inspect it before retrying. A direct denial or quota
rejection exits 1. Restore access or resolve the quota first. If the output
stream itself failed after finalization, inspect the archive even on exit 1.

Download reads the object's trusted metadata, uses its declared download
transport, and verifies the exact byte count and SHA-256 before publishing.
It creates a private temporary file beside the destination and atomically
publishes it only when verification succeeds and the destination is absent.

`artifact create` registers an inert HTTPS reference. The CLI does not fetch
that URL and downloading only works with archived file bytes.

## Use and reconcile references

Keep the original source artifact ID when linking it to another destination.
These commands print machine-readable JSON, including any continuation cursor
returned by a list operation.

```sh
tix artifact attach "$ticket" report-link "$source_project" "$id"
tix artifact list-links --node "$ticket"
tix artifact reconcile report-link "$source_project" "$id" --node "$ticket"
tix artifact detach "$ticket" report-link
```

Use the same relation and current claim fence when reconciling a prepared
ticket link. The ontology equivalent requires the exact destination,
graph source and graph version.

```sh
tix artifact list-links --destination /spec/repository/ \
  --graph-source specification --graph-version 12
tix artifact reconcile report-link "$source_project" "$id" \
  --destination /spec/repository/ --graph-source specification --graph-version 12
```

Pass a returned continuation cursor as `--after` to fetch another filtered
page. Detaching a reference leaves the source artifact available to its other
authorized destinations.

## Verify against local hosts

Build `tix` and `tixology-native` from the checkout. Build the CLI test binary
with `cargo test --locked --manifest-path crates/cli/Cargo.toml --bin tix --no-run`
and use its reported executable for `--broker`. This fixture supplies
disposable signing keys and archive state.

```sh
PYTHONPATH=crates/native/scripts:qa uv run --no-project \
  --with playwright==1.66.1 --with coincurve==21.0.0 --with bech32==1.2.0 \
  --with jsonschema==4.25.1 python -B qa/headless_artifacts.py \
  --host sqlite --native "$native_bin" --cli "$cli_bin" --broker "$broker_test_bin"
```

Run the same fixture with `--host workerd` for the local Worker. The workload
uploads 1,048,589 bytes through the bound signing broker, deliberately drops the
first committed chunk response, and downloads the result. It also checks
resumption, abort, a legacy single-object download, malformed responses,
no-clobber publication, and ticket link reconciliation.

On the macOS development host, this workload took 1.456 s to upload and
0.274 s to download on SQLite. With local workerd it took 0.465 s and
0.090 s, respectively.

To check independent signers, substitute `qa/iam_artifact_exchange.py` in
the same command. One signer uploads 1,048,613 bytes and links the file to
a ticket and a graph revision. A second signer finds and verifies the bytes,
reuses the file and loses access when the source grant is revoked. Upload
and download took 1.017 s and 0.262 s on SQLite, and 0.354 s and 0.095 s
on local workerd.
