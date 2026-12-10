# Local E2 RDF profile

## Run the profile

Use Python with `rdflib==7.4.0`. Install the locked Rust dependencies, the Wasm target, and the local Worker tools before the run. The profile uses Wrangler 4.170.0 through the QA host fixture.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s qa -p test_rdf_profile.py
PYTHONDONTWRITEBYTECODE=1 uv run --with rdflib==7.4.0 python qa/profile.py --rdf-only --samples 3
```

The profile reads the ontology files from Git at `HEAD`. It uses the repository sync parser to include each root and its imported files. If the assembled graph exceeds a publication limit, the profile also measures each file in that graph on its own. This measures the files through staged publication. The repository publisher's history shard manifest is outside the scope of this profile.

The profile starts servers on loopback and makes a new temporary store for each host and fixture. Use `--rdf-host sqlite` or `--rdf-host workerd` for a single host. To use release artifacts from the same revision, supply `--rdf-native`, `--rdf-signer`, and `--rdf-worker-bundle`. Use `--baseline-worker` to compare the current Worker with a separately built baseline. The Worker size is the sum of the gzip sizes of `index.js`, `index_bg.wasm`, and `worker/shim.mjs`. The comparison is for these three files before Wrangler packaging.

One run per input serves as warm-up. Each timed publication uses a new source. The timer starts after signing and stops after it reads the full response. It includes loopback connection setup. The part and advance sample counts include each request in the timed runs. The p95 uses nearest rank. With three samples, p95 is the largest sample. The cursor test times at most three new first pages for each visibility condition. When the sample count is higher, the additional continuation measurements reuse the most recent cursor.

The profile records RSS before and after each workload. It also records the change in CPU time from the same local server processes. These CPU intervals include the warm-up and background activity. RSS is a point measurement. Per-invocation Worker CPU and peak RSS are unverified.

## Evidence scope

The signed E2 plan is pinned to `9d029c7f70c2fe336b60bbce3b32fc1bcf717ea9`. The qualification source is `00a55183b1c67a6281d43f2650937a1d7026a3ba` after PR 208. The local profile uses the repository and generated files on SQLite and local workerd. Signed E1 and D2 gate checks remain pending for integration.

The deterministic workload test first failed because `rdf_workloads` was absent. It now checks the assertion counts, graph shapes, and rejection results. The signed fixture checks that a restarted host reports the same upload and the missing part numbers. It completes the upload and checks every published part and the repeated commit receipt.

The at-limit fan-out case uses 33 readable edges and 4,096 hidden edges from the same root. The two sources use the same destination. The reader has a grant for the destination and lacks read permission on the second partition's predicate. The profile checks page contents, final digest, and continuation decisions with and without the hidden partition. It uses the direct neighborhood route. Linked intake uses the same traversal implementation.

The database checks count stored assertions and publication records. Query plans come from Python SQLite against each fixture database. Query plans show the selected access paths. Actual rows read per request and actual rows written by the final commit are unverified. The bounded final write requirement stays open.

The profile records the advertised transfer limits. Separate tests at and just above the byte, part, work, retention, and staging quotas remain pending. The 10,000 and 100,000 cases check rejection of publication. Transfer of all parts in these cases remains unverified.

## Results at `00a55183`

The run used macOS 26.6 arm64, Python 3.13.13, Rust via Cargo 1.96.1, worker-build 0.9.0, and Wrangler 4.170.0. It ran each fixture with one warm-up and three timed repetitions.

```sh
CARGO_TARGET_DIR="$PWD/.e2-build" cargo build --offline --locked --release --manifest-path crates/native/Cargo.toml
CARGO_TARGET_DIR="$PWD/.e2-signer" cargo build --offline --locked --release --bin tixology-sign --manifest-path crates/identity/Cargo.toml
(cd crates/worker && CARGO_NET_OFFLINE=true worker-build --release --locked)
mkdir .e2-baseline
git archive d279ba08e59f022cd25603305227498eb68438d7 | tar -x -C .e2-baseline
(cd .e2-baseline/crates/worker && CARGO_NET_OFFLINE=true worker-build --release --locked)
PYTHONDONTWRITEBYTECODE=1 npm_config_offline=true python qa/profile.py --rdf-only --samples 3 \
  --rdf-native .e2-build/release/tixology-native --rdf-signer .e2-signer/release/tixology-sign \
  --rdf-worker-bundle crates/worker/build --baseline-worker .e2-baseline/crates/worker/build
```

The Worker modules measured 1,481,503 gzip bytes. The baseline before PR 198 measured 1,420,224 bytes. The increase was 61,279 bytes (4.31%). It covers all Worker changes between the two revisions.

### Publication limits

Both hosts published 8,192 named assertions in 32 parts. They rejected 8,193, 10,000, and 100,000 assertions at commit with HTTP 413. The server accepted the manifest and the test sent zero parts in each case. The history closure also exceeded the publication limits. Both hosts published all 14 history files individually and read back every part.

Both hosts published the 256-node connected blank graph of 2,048 assertions. The 257-node graph transferred nine parts and failed during validation with HTTP 400 and the noncanonical transport error. The 4,096-edge hidden partition published. The 4,097-edge case failed on the final part with HTTP 413 and the degree limit error. Depth 2 passed. Depth 3 returned HTTP 400.

The advertised publication limits are 8,192 statements, 64 parts, and 2 MiB. Each part can contain 256 statements and 48 KiB. The begin body can contain 64 KiB. The advertised manifest bound is 817 parts for a minimum-size begin envelope. Staging reserves up to 64 MiB per transfer and 256 MiB per project. It allows four open uploads per principal and sixteen per project.

### Latency

Each cell gives p50 / p95 in milliseconds and the sample count in parentheses.

| Workload | Host | Part | Advance | Commit | Part read |
| --- | --- | ---: | ---: | ---: | ---: |
| named-1000 (1,000) | sqlite | 24.151 / 29.617 (12) | 17.048 / 19.742 (18) | 19.000 / 21.023 (3) | 12.218 / 23.782 (12) |
| named-1000 (1,000) | workerd | 14.129 / 22.598 (12) | 6.399 / 7.687 (18) | 7.502 / 7.580 (3) | 4.392 / 6.643 (12) |
| named-8192 (8,192) | sqlite | 27.449 / 32.344 (96) | 20.044 / 22.739 (102) | 24.149 / 25.139 (3) | 11.571 / 13.491 (96) |
| named-8192 (8,192) | workerd | 14.411 / 18.981 (96) | 7.192 / 10.286 (102) | 7.719 / 9.644 (3) | 5.020 / 6.659 (96) |
| dense-256 (2,048) | sqlite | 27.811 / 31.342 (24) | 19.434 / 23.294 (30) | 23.941 / 26.180 (3) | 11.388 / 28.924 (24) |
| dense-256 (2,048) | workerd | 18.291 / 25.484 (24) | 8.398 / 10.756 (30) | 10.470 / 20.955 (3) | 5.891 / 7.330 (24) |
| repo-specification (5,244) | sqlite | 34.726 / 49.137 (75) | 24.031 / 34.650 (162) | 23.366 / 25.304 (3) | 9.148 / 18.039 (75) |
| repo-specification (5,244) | workerd | 7.766 / 10.953 (75) | 8.721 / 19.901 (162) | 6.265 / 7.330 (3) | 4.173 / 10.684 (75) |
| repo-vocabulary (60) | sqlite | 36.143 / 39.708 (3) | 23.705 / 37.072 (12) | 26.431 / 37.856 (3) | 24.512 / 26.049 (3) |
| repo-vocabulary (60) | workerd | 4.040 / 9.369 (3) | 4.466 / 21.154 (18) | 6.027 / 10.361 (3) | 3.139 / 3.661 (3) |
| hidden (4,096) | sqlite | 22.402 / 32.207 (48) | 13.318 / 16.717 (54) | 15.137 / 17.857 (3) | 8.556 / 19.972 (48) |
| hidden (4,096) | workerd | 12.435 / 17.902 (48) | 4.726 / 7.142 (54) | 4.811 / 5.067 (3) | 3.227 / 4.226 (48) |

| Rejected workload | Assertions | Manifest parts | Rejection phase | SQLite | Workerd |
| --- | ---: | ---: | --- | ---: | ---: |
| named-8193 | 8,193 | 33 | commit | 18.111 / 19.229 (3) | 5.427 / 5.661 (3) |
| named-10000 | 10,000 | 40 | commit | 18.219 / 21.258 (3) | 4.701 / 5.345 (3) |
| named-100000 | 100,000 | 391 | commit | 16.034 / 16.598 (3) | 6.491 / 9.564 (3) |
| dense-257 | 2,056 | 9 | advance | 26.462 / 48.526 (3) | 6.324 / 6.513 (3) |
| repo-history | 11,906 | 50 | commit | 19.831 / 20.235 (3) | 6.960 / 8.257 (3) |
| hidden-over | 4,097 | 17 | part | 19.949 / 21.303 (3) | 3.477 / 3.960 (3) |

| Repository history file | Assertions | Parts | SQLite commit | Workerd commit |
| --- | ---: | ---: | ---: | ---: |
| `history.ttl` | 213 | 1 | 27.000 / 39.154 (3) | 7.158 / 8.891 (3) |
| `agent-hosts.ttl` | 551 | 3 | 22.513 / 23.588 (3) | 9.304 / 10.178 (3) |
| `ci-verification.ttl` | 644 | 3 | 22.564 / 24.279 (3) | 12.313 / 12.612 (3) |
| `context-history.ttl` | 961 | 4 | 25.230 / 25.793 (3) | 7.432 / 8.392 (3) |
| `dashboard-observability.ttl` | 94 | 1 | 24.017 / 24.087 (3) | 8.417 / 13.442 (3) |
| `delivery-operations.ttl` | 1,439 | 8 | 19.754 / 24.049 (3) | 10.252 / 10.278 (3) |
| `identity-authority.ttl` | 547 | 3 | 19.101 / 54.097 (3) | 10.666 / 15.997 (3) |
| `native-pool.ttl` | 2,426 | 11 | 17.249 / 21.589 (3) | 5.906 / 10.587 (3) |
| `project-runtime.ttl` | 75 | 1 | 17.309 / 17.585 (3) | 10.387 / 10.422 (3) |
| `rdf-publication.ttl` | 1,322 | 6 | 19.768 / 22.279 (3) | 6.759 / 37.076 (3) |
| `repository-ontologies.ttl` | 191 | 1 | 18.480 / 18.793 (3) | 5.994 / 6.556 (3) |
| `tasks-queue.ttl` | 342 | 2 | 18.311 / 21.839 (3) | 5.669 / 6.515 (3) |
| `workflow-packages.ttl` | 2,907 | 13 | 19.284 / 21.103 (3) | 8.505 / 15.017 (3) |
| `workflows.ttl` | 194 | 1 | 25.262 / 44.099 (3) | 4.493 / 5.270 (3) |

Both hosts returned the same 34 visible entities in pages of 16, 16, and 2 before and after the hidden partition was published. The final digest was `1478ffc524afb4617f02c8482e0e23e6abcb953fb0ea96e3be5165147cfef7eb` throughout.

| Fan-out query | Host | First page | Continuation | Hash only |
| --- | --- | ---: | ---: | ---: |
| fanout-public | sqlite | 14.301 / 15.003 (3) | 12.907 / 13.996 (6) | 13.904 / 14.727 (3) |
| fanout-public | workerd | 11.732 / 11.869 (3) | 13.118 / 16.416 (6) | 10.585 / 10.737 (3) |
| fanout-hidden | sqlite | 13.207 / 16.593 (3) | 13.219 / 13.576 (6) | 12.645 / 23.726 (3) |
| fanout-hidden | workerd | 8.181 / 8.375 (3) | 7.868 / 11.180 (6) | 8.479 / 10.382 (3) |

### Resources and storage

| Workload | SQLite RSS in KiB | SQLite CPU in s | Workerd RSS in KiB | Workerd CPU in s |
| --- | ---: | ---: | ---: | ---: |
| named-1000 | 21,488 → 21,696 | 1.66 | 425,984 → 411,552 | 0.85 |
| named-8192 | 21,696 → 22,800 | 9.48 | 411,552 → 512,976 | 3.74 |
| named-100000 | 22,864 → 23,136 | 0.32 | 518,384 → 519,664 | 0.12 |
| dense-256 | 23,136 → 23,264 | 2.93 | 519,664 → 528,752 | 1.29 |
| repo-specification | 27,936 → 28,800 | 10.19 | 590,848 → 618,192 | 3.33 |
| hidden | 23,248 → 24,144 | 4.12 | 415,280 → 478,224 | 1.66 |
| fanout-hidden | 25,104 → 25,104 | 0.20 | 501,616 → 513,328 | 0.14 |

| Store | Host | Publication records | Ready revisions | Assertions in ready revisions | SQLite page bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| publication | sqlite | 77 | 69 | 90,469 | 152,653,824 |
| fanout | sqlite | 5 | 5 | 16,450 | 45,187,072 |
| publication | workerd | 77 | 63 | 86,994 | 171,491,328 |
| fanout | workerd | 5 | 5 | 16,450 | 47,427,584 |

The publication store was shared by the upload workloads for each host. Some publications used archive fallback as the store filled. All four specification publications on each host had readable parts and no ready assertion revision. The fan-out fixture used a fresh store for indexed traversal.

SQLite 3.50.4 selected the primary key of `rdf_neighborhood_degree` with revision, direction, and entity. The partition query also used keys for the partition, requirements, and nodes. The forward assertion query used the covering `rdf_assertions_neighborhood_partition` index with partition, revision, subject, and the predicate/object keyset. Both fixture databases produced these plans.
