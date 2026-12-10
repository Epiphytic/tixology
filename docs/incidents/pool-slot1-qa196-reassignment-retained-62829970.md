# Slot 1 custody after QA196 reassignment

## Verified records

- QA196 was in slot 1 under lease generation `62829970`. QA196 updates 2185,
  2188, and 2191 record its assignment, the repeated host exit, and the
  approved fixture recovery.
- QA196 updates 2197 and 2198 record the fixture correction and completion
  in slot 4 under lease generation `da1ea0d2`. The signed task status is
  `completed`.
- The retained QA196 checkpoint is under generation `0c6f2aac`. Git bundle
  verification passed. The bundle contains commit
  `26e373c9e52c22af776a0ae8705442bc1218dd27`, which QA196 update 2191
  identifies as the prior fixture artifact. This identifies the Git content
  of the checkpoint. The disposition of its lease generation is open.
- Incident update 2224 records the change in the live slot markers to the
  incident generation `e1441f00`. A current read of `active.json` and
  `guardian-slot.json` returned this incident and this generation in both
  files.
- Incident update 2227 records that the guardian held the incident lease
  after repeated host exits. Coordinator comment 2235 confirms that the
  guardian reached its retry limit after two clean Codex exits. A clean
  host exit with no accepted handoff can leave the claim with the broker.
  The cause of each host exit is open.

## Evidence necessary for an idle reattach

The incident intake records four pending historical activity outbox entries
and zero overflow rows. The live slot markers cannot establish which
historical writes the server accepted. The signed QA196 completion receipt
establishes the fixture result. Receipt matching for each of the four
entries is open.

Before an idle reattach, obtain the disposition of generations `62829970`
and `0c6f2aac` from the previous slot 1 owner and independent review.
Compare each pending entry with its signed server receipt. Obtain signed
coordinator authorization for the recovery scope. Keep the retained worktree,
journals, and receipts until the coordinator records their disposition.

## Verification

- Read `tix status qa196-feedback-1796876681` and
  `tix comments qa196-feedback-1796876681 --after 2184`.
- Read `tix comments pool-slot1-qa196-reassignment-retained-62829970`
  for the incident sequence numbers.
- Run `git bundle verify` on the retained QA196 bundle.
- Run `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest qa.test_native_pool_slot_capacity qa.test_native_pool_detached_listener qa.test_native_pool_detached_reassignment`.
  This ran 41 tests with two skips and no failures.
- From the slot checkout, run
  `PYTHONPATH="$(cd ../.. && pwd)" PYTHONDONTWRITEBYTECODE=1 python3 qa/test_native_pool_expired_reassignment.py ../..`.
  This ran 14 disposable tests against copies of the installed pool scripts.
  There were three skips and one failure. The acknowledged-archive case
  recorded no fresh claim wait where the test expected one. This result
  does not establish the cause of the live incident.
- Run `cargo test --locked --manifest-path qa/Cargo.toml --test repository_ontology`.
  Both tests passed. Independent reconciliation found that the existing
  specification covers the custody checks. The history records the resolved
  fixture and the open custody checks.
- The scoped read of specification version 53 returned 1,163,749 bytes.
  Its SHA-256 was
  `9ec6965595247882ca092a53bc95ca4617f9af23e7aed09ee113c0c4829feceb`.

The installed CLI has no `tix trace recovery-report` command. The incident
receipt coverage is limited to the signed task records and local evidence
identified here.
