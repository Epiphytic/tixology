# Local E2 RDF profile

## Run the profile

Use Python with `rdflib==7.4.0`. Install the locked Rust dependencies, the Wasm target, and the local Worker tools before the run. The profile uses Wrangler 4.170.0 through the QA host fixture.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa -p test_rdf_profile.py
PYTHONDONTWRITEBYTECODE=1 uv run --with rdflib==7.4.0 python qa/profile.py --rdf-only --samples 3
```

The profile reads the ontology files from Git at `HEAD`. Use `--rdf-repository-revision` to keep the same ontology inputs across runs. The profile uses the repository sync parser to include each root and its imported files. If the assembled graph exceeds a publication limit, the profile also measures each file in that graph on its own. This measures the files through staged publication. The repository publisher's history shard manifest is outside the scope of this profile.

The profile starts servers on loopback and makes a new temporary store for each host and fixture. Use `--rdf-host sqlite` or `--rdf-host workerd` for a single host. To use release artifacts from the same revision, supply `--rdf-native`, `--rdf-signer`, and `--rdf-worker-bundle`. Use `--baseline-worker` to compare the current Worker with a separately built baseline. The Worker size is the sum of the gzip sizes of `index.js`, `index_bg.wasm`, and `worker/shim.mjs`. The comparison is for these three files before Wrangler packaging.

One run per input serves as warm-up. Each timed publication uses a new source. The timer starts after signing and stops after it reads the full response. It includes loopback connection setup. The part and advance sample counts include each request in the timed runs. The p95 uses nearest rank. With three samples, p95 is the largest sample. The cursor test times at most three new first pages for each visibility condition. When the sample count is higher, the additional continuation measurements reuse the most recent cursor.

After each successful publication, the profile checks its destination, source, and version in the fixture database. An archive publication has a staged payload reference. An indexed publication has a ready assertion revision. The JSON field `publication_modes` gives the mode for each timed sample in run order. The first timed source ends in `-1`. The field `warmup_publication_mode` gives the mode for source `-0`. The profile groups timings by workload, host, and mode. Compare the same mode across hosts. The archive group includes all timed requests for each publication that committed in archive mode.

The profile records RSS before and after each workload. It also records the change in CPU time from the same local server processes. These CPU intervals include the warm-up and background activity. RSS is a point measurement. Per-invocation Worker CPU and peak RSS are unverified.

## Evidence scope

The signed E2 plan is pinned to `9d029c7f70c2fe336b60bbce3b32fc1bcf717ea9`. The ontology input is pinned to `00a55183b1c67a6281d43f2650937a1d7026a3ba` after PR 208. The local profile uses the repository and generated files on SQLite and local workerd. Signed E1 and D2 gate checks remain pending for integration.

The deterministic tests check the assertion counts, graph shapes, rejection results, and timing groups for mixed publication modes. The signed fixture checks that a restarted host reports the same upload and the missing part numbers. It completes the upload and checks every published part and the repeated commit receipt.

The at-limit fan-out case uses 33 readable edges and 4,096 hidden edges from the same root. The two sources use the same destination. The reader has a grant for the destination and lacks read permission on the second partition's predicate. The profile checks page contents, final digest, and continuation decisions with and without the hidden partition. It uses the direct neighborhood route. Linked intake uses the same traversal implementation.

The database checks count stored assertions and publication records. Query plans come from Python SQLite against each fixture database. Query plans show the selected access paths. Actual rows read per request and actual rows written by the final commit are unverified. The bounded final write requirement stays open.

The profile records the advertised transfer limits. Separate tests at and just above the byte, part, work, retention, and staging quotas remain pending. The 10,000 and 100,000 cases check rejection of publication. Transfer of all parts in these cases remains unverified.

## Results on the PR 213 product baseline

The run built the native server, signer, and Worker from `ff1fa0e206e035ac9b864ddc16fb06deefdb42e9`. The product build inputs match the PR base at `ee8537f2`. The run used macOS 26.6 arm64, Python 3.13.13, Rust via Cargo 1.96.1, worker-build 0.9.0, and Wrangler 4.170.0. It ran each fixture with one warm-up and three timed repetitions.

```sh
CARGO_TARGET_DIR="$PWD/.e2-build" cargo build --offline --locked --release --manifest-path crates/native/Cargo.toml
CARGO_TARGET_DIR="$PWD/.e2-build" cargo build --offline --locked --release --bin tixology-sign --manifest-path crates/identity/Cargo.toml
(cd crates/worker && CARGO_NET_OFFLINE=true worker-build --release --locked)
PYTHONDONTWRITEBYTECODE=1 npm_config_offline=true python qa/profile.py --rdf-only --samples 3 \
  --rdf-repository-revision 00a55183b1c67a6281d43f2650937a1d7026a3ba \
  --rdf-native .e2-build/release/tixology-native --rdf-signer .e2-build/release/tixology-sign \
  --rdf-worker-bundle crates/worker/build
```

The current Worker modules measured 1,482,822 gzip bytes. The earlier run at `00a55183` measured 1,481,503 gzip bytes for the Worker modules. The baseline before PR 198 at `d279ba08` measured 1,420,224 bytes. The increase was 61,279 bytes (4.31%). It covers all Worker changes between those two revisions.

### Publication limits

Both hosts indexed 8,192 named assertions in 32 parts. They rejected 8,193, 10,000, and 100,000 assertions at commit with HTTP 413. The server accepted the manifest and the test sent zero parts in each case. The 11,906-assertion history closure also exceeded the publication limits. Both hosts published all 14 history files individually and read back every part. The individual files total 11,906 assertions.

Both hosts published the 256-node connected blank graph of 2,048 assertions. The 257-node graph transferred nine parts and failed during validation with HTTP 400 and the noncanonical transport error. The 4,096-edge hidden partition published. The 4,097-edge case failed on the final part with HTTP 413 and the degree limit error. Depth 2 passed. Depth 3 returned HTTP 400.

The advertised publication limits are 8,192 statements, 64 parts, and 2 MiB. Each part can contain 256 statements and 48 KiB. The begin body can contain 64 KiB. The advertised manifest bound is 817 parts for a minimum-size begin envelope. Staging reserves up to 64 MiB per transfer and 256 MiB per project. It allows four open uploads per principal and sixteen per project.

### Latency

Each cell gives p50 / p95 in milliseconds and the sample count in parentheses. A dash indicates that the host had no timed publications in that mode.

| Workload | Assertions | Mode | Host | Part | Advance | Commit | Part read |
| --- | --- | --- | --- | --- | --- | --- | --- |
| named-1000 | 1,000 | indexed | sqlite | 51.445 / 167.609 (12) | 28.602 / 62.225 (18) | 22.353 / 113.205 (3) | 28.033 / 101.745 (12) |
| named-1000 | 1,000 | indexed | workerd | 14.799 / 44.450 (12) | 7.897 / 130.104 (18) | 8.364 / 9.415 (3) | 6.020 / 112.313 (12) |
| named-8192 | 8,192 | indexed | sqlite | 60.373 / 160.104 (96) | 36.235 / 109.722 (102) | 84.265 / 102.134 (3) | 9.485 / 114.389 (96) |
| named-8192 | 8,192 | indexed | workerd | 17.312 / 86.525 (96) | 7.551 / 9.612 (102) | 8.495 / 8.528 (3) | 5.151 / 9.671 (96) |
| dense-256 | 2,048 | indexed | sqlite | 71.562 / 225.713 (24) | 11.474 / 166.267 (30) | 14.097 / 165.098 (3) | 14.384 / 141.337 (24) |
| dense-256 | 2,048 | indexed | workerd | 13.395 / 17.684 (24) | 6.908 / 10.880 (30) | 7.217 / 7.475 (3) | 4.789 / 6.177 (24) |
| repo-specification | 5,244 | archive | sqlite | 37.419 / 108.258 (75) | 25.015 / 57.472 (162) | 11.856 / 13.153 (3) | 8.806 / 22.661 (75) |
| repo-specification | 5,244 | archive | workerd | 10.366 / 20.564 (75) | 10.961 / 30.664 (162) | 8.351 / 9.263 (3) | 6.021 / 24.459 (75) |
| repo-vocabulary | 60 | archive | sqlite | 20.298 / 20.298 (1) | 15.753 / 24.938 (6) | 22.458 / 22.458 (1) | 21.495 / 21.495 (1) |
| repo-vocabulary | 60 | indexed | sqlite | 27.746 / 41.382 (2) | 27.155 / 44.543 (6) | 28.257 / 33.807 (2) | 23.619 / 24.705 (2) |
| repo-vocabulary | 60 | archive | workerd | 7.093 / 7.093 (1) | 7.243 / 9.785 (6) | 7.628 / 7.628 (1) | 5.431 / 5.431 (1) |
| repo-vocabulary | 60 | indexed | workerd | 18.641 / 23.676 (2) | 7.239 / 8.757 (6) | 7.865 / 8.855 (2) | 5.151 / 5.601 (2) |
| hidden | 4,096 | indexed | sqlite | 32.294 / 64.614 (48) | 11.261 / 55.222 (54) | 15.355 / 37.290 (3) | 8.693 / 38.908 (48) |
| hidden | 4,096 | indexed | workerd | 16.076 / 26.900 (48) | 6.129 / 10.526 (54) | 6.388 / 6.785 (3) | 4.863 / 10.147 (48) |

| Rejected workload | Assertions | Manifest parts | Rejection phase | SQLite | Workerd |
| --- | --- | --- | --- | --- | --- |
| named-8193 | 8,193 | 33 | commit | 41.602 / 48.672 (3) | 6.156 / 6.271 (3) |
| named-10000 | 10,000 | 40 | commit | 33.511 / 44.146 (3) | 6.062 / 17.964 (3) |
| named-100000 | 100,000 | 391 | commit | 20.861 / 48.680 (3) | 5.352 / 5.771 (3) |
| dense-257 | 2,056 | 9 | advance | 15.131 / 17.961 (3) | 5.946 / 5.997 (3) |
| repo-history | 11,906 | 50 | commit | 16.562 / 52.460 (3) | 4.874 / 5.521 (3) |
| hidden-over | 4,097 | 17 | part | 21.204 / 37.618 (3) | 4.706 / 4.747 (3) |

| Repository history file | Assertions | Parts | Mode | SQLite commit | Workerd commit |
| --- | --- | --- | --- | --- | --- |
| `history.ttl` | 213 | 1 | indexed | 12.306 / 19.833 (3) | 6.524 / 6.690 (3) |
| `agent-hosts.ttl` | 551 | 3 | indexed | 36.663 / 58.733 (3) | 6.981 / 7.292 (3) |
| `ci-verification.ttl` | 644 | 3 | indexed | 37.645 / 38.798 (3) | 7.072 / 7.335 (3) |
| `context-history.ttl` | 961 | 4 | indexed | 23.606 / 32.337 (3) | 6.446 / 6.546 (3) |
| `dashboard-observability.ttl` | 94 | 1 | indexed | 16.494 / 22.782 (3) | 6.933 / 7.144 (3) |
| `delivery-operations.ttl` | 1,439 | 8 | indexed | 16.100 / 16.103 (3) | 13.253 / 15.364 (3) |
| `identity-authority.ttl` | 547 | 3 | indexed | 15.473 / 16.128 (3) | 7.007 / 20.121 (3) |
| `native-pool.ttl` | 2,426 | 11 | indexed | 23.103 / 23.979 (3) | 6.752 / 15.245 (3) |
| `project-runtime.ttl` | 75 | 1 | indexed | 19.199 / 30.205 (3) | 6.638 / 6.659 (3) |
| `rdf-publication.ttl` | 1,322 | 6 | indexed | 16.314 / 20.985 (3) | 6.904 / 6.956 (3) |
| `repository-ontologies.ttl` | 191 | 1 | indexed | 14.400 / 23.349 (3) | 5.943 / 6.331 (3) |
| `tasks-queue.ttl` | 342 | 2 | indexed | 23.862 / 28.606 (3) | 6.347 / 6.374 (3) |
| `workflow-packages.ttl` | 2,907 | 13 | indexed | 13.410 / 15.591 (2) | 20.669 / 20.669 (1) |
| `workflow-packages.ttl` | 2,907 | 13 | archive | 11.294 / 11.294 (1) | 11.585 / 15.076 (2) |
| `workflows.ttl` | 194 | 1 | indexed | 14.175 / 14.175 (1) | — |
| `workflows.ttl` | 194 | 1 | archive | 22.852 / 35.731 (2) | 7.889 / 8.572 (3) |

Both hosts returned the same 34 visible entities in pages of 16, 16, and 2 before and after the hidden partition was published. The final digest was `1478ffc524afb4617f02c8482e0e23e6abcb953fb0ea96e3be5165147cfef7eb` throughout.

| Fan-out query | Host | First page | Continuation | Hash only |
| --- | --- | --- | --- | --- |
| fanout-public | sqlite | 10.779 / 11.719 (3) | 10.081 / 10.393 (6) | 9.328 / 9.681 (3) |
| fanout-public | workerd | 11.911 / 14.903 (3) | 11.392 / 13.866 (6) | 10.001 / 11.301 (3) |
| fanout-hidden | sqlite | 10.738 / 10.893 (3) | 10.333 / 11.042 (6) | 10.393 / 10.414 (3) |
| fanout-hidden | workerd | 9.137 / 9.519 (3) | 9.666 / 12.398 (6) | 10.012 / 14.058 (3) |

### Resources and storage

| Workload | SQLite RSS in KiB | SQLite CPU in s | Workerd RSS in KiB | Workerd CPU in s |
| --- | --- | --- | --- | --- |
| named-1000 | 21,408 → 21,856 | 1.20 | 405,632 → 418,208 | 0.99 |
| named-8192 | 21,856 → 22,816 | 6.36 | 418,208 → 521,776 | 4.36 |
| named-100000 | 22,976 → 23,248 | 0.24 | 527,600 → 529,536 | 0.12 |
| dense-256 | 23,248 → 23,408 | 2.00 | 529,536 → 539,456 | 1.07 |
| repo-specification | 27,536 → 28,736 | 9.56 | 608,656 → 625,168 | 4.78 |
| hidden | 23,280 → 24,448 | 3.34 | 423,728 → 488,672 | 2.06 |
| fanout-hidden | 25,296 → 25,296 | 0.15 | 509,584 → 523,456 | 0.16 |

| Store | Host | Publication records | Ready revisions | Assertions in ready revisions | SQLite page bytes |
| --- | --- | --- | --- | --- | --- |
| publication | sqlite | 77 | 69 | 90,469 | 152,473,600 |
| fanout | sqlite | 5 | 5 | 16,450 | 45,359,104 |
| publication | workerd | 77 | 66 | 87,174 | 172,199,936 |
| fanout | workerd | 5 | 5 | 16,450 | 47,247,360 |

The upload workloads shared a publication store on each host. The store used archive fallback as it filled. SQLite committed eight publications in archive mode. Workerd committed eleven. The table lists the modes for the workloads that used archive fallback. Each cell lists the warm-up and then timed samples 1 through 3.

| Workload | SQLite modes | Workerd modes |
| --- | --- | --- |
| Specification closure | archive, archive, archive, archive | archive, archive, archive, archive |
| Vocabulary closure | indexed, indexed, indexed, archive | indexed, archive, indexed, indexed |
| `workflow-packages.ttl` | indexed, indexed, indexed, archive | indexed, indexed, archive, archive |
| `workflows.ttl` | indexed, archive, archive, indexed | archive, archive, archive, archive |

Each archive publication had readable parts. The fan-out fixture used a fresh store and indexed all five publications on each host.

SQLite 3.50.4 selected the primary key of `rdf_neighborhood_degree` with revision, direction, and entity. The partition query also used keys for the partition, requirements, and nodes. The forward assertion query used the covering `rdf_assertions_neighborhood_partition` index with partition, revision, subject, and the predicate/object keyset. Both fixture databases produced these plans.
