# Queue guidance qualification

Run the offline instruction and trace checks from the repository root.

```sh
python3 -B -m unittest discover -s qa -p test_agent_queue_guidance.py
```

Build the CLI, the test signer and the native server from the same revision.
Build the local Worker in this checkout with `worker-build --release --locked`
from `crates/worker`. Use an absolute path for each executable. Include
`crates/native/scripts` in the Python module path.

```sh
PYTHONPATH=qa:crates/native/scripts python3 -B qa/agent_queue_guidance.py \
  --cli "$CLI" --native "$NATIVE" --signer "$SIGNER"
```

The fixture uses a disposable project on each loopback server. It compares
the unfinished list, phase, branch and completion audit. It verifies cursor
continuation, dispatch and the dependency read. It proposes a cycle, checks
exit status 5 and verifies that the graph did not change.

For an authorized model trial, add `--codex "$(command -v codex)"`.
This incurs model usage. Each trial gives a fresh agent one queue section
as its workspace instructions. The agent runs a local synthetic CLI in a
read-only sandbox. It receives only IDs, statuses and the continuation field
from signed fixture pages or exact status responses. The cursor test
substitutes a fixed token for the signed continuation. The sandbox receives no project credentials.
The evaluator requires an exact command trace and the correct sorted IDs.
A broad lookup before the right command fails the trial. The exercise tests
the instruction text. It does not test native skill discovery.

## Local sample

Codex CLI 0.177.4 with gpt-6.2-sol ran six fresh trials. The repository
section used SQLite responses. The skill section used equivalent workerd
responses. Both groups used one tool per trial and returned the expected
IDs. No trial claimed work. The model cost includes the host instructions.

| Question | Source | Total tokens | Cached input | Elapsed ms |
| --- | --- | ---: | ---: | ---: |
| Remaining queue | Repository | 31257 | 21273 | 10329 |
| Named phase | Repository | 31234 | 21274 | 10396 |
| Completion audit | Repository | 31218 | 21272 | 9854 |
| Remaining queue | Skill | 31202 | 21264 | 14852 |
| Named phase | Skill | 31240 | 21274 | 10535 |
| Completion audit | Skill | 31208 | 21275 | 6798 |

## Extended sample

An early exact-ID trial reached the eight-tool limit. Another added an
unsupported command. The fixture used status words as ticket IDs. An audit
trial selected the correct command but its answer failed the format check.
The parent harness asked for an object and the case asked for an array.

The updated fixture uses distinct ticket IDs. Both instructions request
one JSON object. The guidance now specifies a separate status check for
each explicitly requested ID. The following trials all returned the
expected IDs. Each question used the expected number of reads. No trial
claimed a ticket or requested a broader list.

| Question | Reads per trial | Repository ms | Skill ms |
| --- | ---: | ---: | ---: |
| Exact IDs | 2 | 17533 | 20757 |
| Branch | 1 | 13671 | 30816 |
| Two pages | 2 | 12126 | 24682 |
| Remaining queue | 1 | 10943 | 24808 |
| Named phase | 1 | 56255 | 33026 |
| Completion audit | 1 | 25154 | 15198 |

A single trial per case cannot estimate a success rate.
See [live notification qualification](live-notification-qualification.md)
for separate installed-host tests of memory and commit suppression.
