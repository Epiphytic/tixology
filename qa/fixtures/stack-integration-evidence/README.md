# Reviewed stack integration evidence

This packet supports independent review of the existing merges for
`workflow-reviewed-stack-integration`. The original service verdict is
`changes_requested` for revision 2, generation
`25e5fdd3dbf2e2e9140668b13cae9fb542e1db5fa2039f983645fbd12cfe4bb1`.
It applies to PR 79 head `1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8`.
See the retained review turn and signed comment 698 in
[tix-provenance.json](tix-provenance.json). Coordinator-signed comment 838
relays the independent Opus assessment of the evidence. Comment 1193 directs
the coordinator to proceed with the previously authorized hold. The
independent signed readback records hold
`69afe1e873988321093b29453401868953043d2da3284dc238675d95a2c7853e`
and the unconsumed review at readiness 697. The sequence 1195 in the
coordinator's handoff belongs to `pool-capacity-retained-review-claims`.
This packet uses the independent signed GET as the hold evidence. Comment 1199 assigns this
packet as rework for a separate review. Settlement of the service review
requires its own authorized transition.

## GitHub and Git

| PR | Reviewed head | Main merge | Merge time (UTC) | Exact main run |
| --- | --- | --- | --- | --- |
| [78](https://github.com/Epiphytic/tixology/pull/78) | `55250356f4f985ee0691bf415141ce4b20729080` | `ce2494b297ddcee161e6a2169875200a7e8a8e6b` | 2026-12-07 17:27:20 | [47878968636](https://github.com/Epiphytic/tixology/actions/runs/47878968636) |
| [79](https://github.com/Epiphytic/tixology/pull/79) | `1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8` | `0612e111264573b3685f9e1bf30ae5643314b329` | 2026-12-07 17:44:26 | [47882382349](https://github.com/Epiphytic/tixology/actions/runs/47882382349) |

Each merge has the reviewed head as its second parent and has the same
tree as that head. PR 79 follows PR 78 on the first-parent chain. Both
are ancestors of artifact base `dd364f68b651d88397f98970a25145b39d4de4d2`.
The [local code review archive index](local-code-reviews.json) gives the
filenames and SHA-256 digests for the two exact-head reviews. The PR 79
transcript records three passing
`builder_wake` unit tests with the preview feature on and one passing
`repository_ontology` test. Comments 724 and 725 identify the full
default suite log as a run at predecessor `ef837ede`.

The verifier gets the pull request path rules from
`.github/workflows/release-checks.yml` at each merge's first parent.
The copies at the reviewed heads have the same bytes. The Git first-parent
diffs and GitHub file lists agree. All 15 PR 78 paths and all 6 PR 79 paths
are outside the 20 configured rules. Each GitHub head has zero check runs
and zero commit statuses. Signed comment 674 gives the exemption for
**Release checks**. Each exact `main` push run for **Release CLI** passed
`select` and skipped `build` and `publish`.

### Historical releases

| PR | Intended version | Original run | Recorded attempts |
| --- | --- | --- | --- |
| 50 | v0.22.0 | [47867404617](https://github.com/Epiphytic/tixology/actions/runs/47867404617) | 1, 2 |
| 63 | v0.23.0 | [47871283000](https://github.com/Epiphytic/tixology/actions/runs/47871283000) | 1 |
| 65 | v0.24.0 | [47873668930](https://github.com/Epiphytic/tixology/actions/runs/47873668930) | 1 |
| 77 | v0.25.0 | [47875666696](https://github.com/Epiphytic/tixology/actions/runs/47875666696) | 1 |

For each recorded attempt, `select` and Linux x86_64 passed. Linux
ARM64 and both macOS builds failed. GitHub records a failed run and a
skipped `publish` job. Coordinator-signed comment 831 records the maintainer decision to
retain the failures and leave the versions without backfilled tags or
assets. The verifier compares each attempt's version with the
`TAG` value in its successful Linux x86_64 build log. It checks that each
exact tag ref is absent. The separate record is
`workflow-stack-historical-release-evidence`.

## Default-off admission

A default Native SQLite or Workerd build returns 409 for a known
built-in workflow digest on otherwise eligible acceptance. The tix stays
unaccepted and unpinned. An unknown digest returns 400. Acceptance without
a digest uses ordinary unpinned admission. New built-in pins require the
`workflow-role-preview` Cargo feature. Existing pins and exact supported
receipt replays remain subject to current scope and authority.
[Policy at the PR 79 merge](https://github.com/Epiphytic/tixology/blob/0612e111264573b3685f9e1bf30ae5643314b329/docs/ontology/specification.ttl).

The focused
[exact-head test](https://github.com/Epiphytic/tixology/blob/1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8/qa/tests/workflow_preview_default.rs)
exercises both known digests, the unknown digest, unchanged workflow
readback and ready count, ordinary acceptance, and `claim-next`.
Comment 821 authorized the isolated run. Comment 823 gives the log
digests. The receipt for each host records the exact head, tree, command,
start and end times, exit status, log digest, and binary digest.

| Host | Focused default result | Receipt and log |
| --- | --- | --- |
| Native SQLite | 1 passed | [Receipt](default-native.json), [log](default-native.log) |
| Local Workerd | 1 passed | [Receipt](default-worker.json), [log](default-worker.log) |

The [Native](phase-native.json) and [Workerd](phase-worker.json) opt-in
phase-wake envelopes are from a different test at the same head. Their
hashes match signed comment 674. The Workerd envelope identifies the
independent rebuild with WASM digest `b82f97286b84e09894826211be77358d4876523ad49c94d1c70c8144d90a6f67`.
The earlier `4422269e` WASM digest remains unmapped.

## Signed DEV ontology readback

An independent reviewer approved proposal
`e8e051efdc89b3d28b8ba46f4a7e0546ccbcce4cea0db2587e62cc7614a49274`.
The resulting source was `/spec/repository/`,
`stack-pr79-qualified-evidence-0612e111` version 1. The saved signed export
matches the approved content byte for byte. It contains 27 assertions
and has SHA-256
`fe82b2f22590ef55abcbe15b3787ebab074254554b20326a68038bbca2fa92d0`.
See comment 681, the [approved change](dev-approval.json), and the
[export](dev-readback.ttl). The source is the qualified PR 79 evidence
graph. The canonical specification remains v9 in that captured context.

## Reproduce the checks

Run these commands from the repository root with full Git history, Python
3.11 or later, and PyYAML. The second command also needs `gh` with read access to
`Epiphytic/tixology`. It compares read-only REST responses and existing
build log version values with the fields saved in [github.json](github.json).

```sh
python3 qa/stack_integration_evidence.py
python3 qa/stack_integration_evidence.py --github
python3 -m unittest discover -s qa -p test_stack_integration_evidence.py
```

To check the private transcript bytes, give the directory that contains
both files listed in the archive index. The verifier reads both files
and reports the number of matching digests.

```sh
python3 qa/stack_integration_evidence.py --transcripts /path/to/private/archive
```

A scoped DEV reader can get a fresh export with a read-only request.
Pass its Turtle bytes to the verifier.

```sh
printf '%s\n' '{"mode":"import","destination":"/spec/repository/","source":"stack-pr79-qualified-evidence-0612e111"}' |
  tix --origin https://tix.dev.epiphytic.org --project tixology export turtle - > /tmp/stack-dev-readback.ttl
python3 qa/stack_integration_evidence.py --dev-readback /tmp/stack-dev-readback.ttl
```

To repeat the focused tests, use Rust with the
`wasm32-unknown-unknown` target, `worker-build`, and Node.js with `npx`.
The historical harness specifies Wrangler 4.170.0. Use a new detached
checkout for the local builds. On a host with a low file descriptor limit,
raise it before starting Wrangler. The example uses 4096.

```sh
scratch=$(mktemp -d)
git clone --shared --no-checkout . "$scratch/source"
git -C "$scratch/source" switch --detach 1a939b6e3f1a99b11bff0fa4d85a08a3607d14c8
ulimit -n 4096
python3 qa/stack_integration_evidence.py --default-hosts "$scratch/source" --host-receipts "$scratch/receipts"
python3 qa/stack_integration_evidence.py --verify-host-receipts "$scratch/receipts"
```

The host test starts loopback services with temporary state and builds
with the default features. It builds the Worker before the harness starts
its local listener timeout. Each fresh receipt records `clean_tree: true`
and gives the binary digest under `tixology-native` or `index_bg.wasm`.
The receipt verifier checks each fresh log against its receipt. Compiler
versions and paths can change the build and log digests. Packet
verification checks the original logs against the fixed digests from
comment 823.

The packet includes selected GitHub response fields, signed-service
readback fields, and test output. It keeps signer material, request
credentials, lease tokens, and full transcripts outside the repository.
The signed comment references identify the service records a scoped
reviewer can fetch again. The archived bytes and digests support
comparison independently of any local state directory.
