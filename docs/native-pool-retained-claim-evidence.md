# Retained native claim evidence for December 9, 2026

## Reserved Slot 2 provider recovery

The original `native-pool-provider-capacity-readback-recovery` claim used
generation `e2a94435`. Signed status showed the expiry move from 21:34:25
to 21:47:32, then to 22:01:10 UTC. The 22:11:55 observer wake projected
22:16:46 UTC. A later signed read showed 22:29:03 UTC for the same claimant
and generation, and the 22:15:58 sweep cleared the alert. The matching
host receipt still reported its last recorded renewal at 20:27:42 UTC.

Readiness 1997 identifies the original artifact
`b40e6317acec96b74f2b14c8213e84f1d2a0d40f`. Update 2064 records
independent qualification of the corrected installer merged in PR 170
at `7b8b7f4f8c0054c6f47794bb2b59f2aa2c2b0746`. Update 2065 accepts
readiness 1997 against that merge and records claimant completion.
Signed status now returns
`completed`. The original claim is settled, and the separate Slot 2
reservation remains under coordinator custody. The three processes named
in the original provider incident were absent in the December 10 UTC
process check. Keep the retained reservation and its checkout
available for the current owner.
[Signed recovery updates](https://tix.dev.epiphytic.org/projects/tixology/tasks/native-pool-provider-capacity-readback-recovery/turns?after=1996)
[PR 170](https://github.com/Epiphytic/tixology/pull/170)

Use signed task status to verify the server expiry and the host receipt
to verify what the local supervisor recorded. The service requires the
lease owner and current lease token for renewal. The signed expiry and
the retained receipt leave the requesting local process undetermined.
Preserve that uncertainty in the observer record.
[Initial lease readback](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-observer-provider-lease-e2a94435/turns)
[22:11 UTC checkpoint](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-observer-provider-lease-e2a94435-221155-checkpoint/turns)
[Provider lease incident](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-slot2-provider-capacity-lease-stopped-e2a94435/turns)

The three follow-ups still awaited independent review at this readback.
The checkpoint child identifies the PR 170 merge as its artifact.
The observer artifact `3902242456354cf284e7c633bd8d8c7eab812e5a`
and lease-stopped artifact `b954a088243dbf244fe1d0e567a2ab16bf12f94b`
are evidence-only proposals. This document reconciles their signed
records and both ontology updates against the later settlement.

## Slot 1 coordination hold

The Slot 1 coordination host exited with a terminal review-required
receipt. Signed update 2015 authorized the enrolled claimant on
generation `3e9f93ec` to use the structured hold path. Update 2086
records the coordinator's custody disposition. The resulting signed
hold names the coordinator as the next owner and includes the verified
Git checkpoint in its evidence. Update 2032 records the original hold
under operation `7b3e1d93`. The natural positive admission test remains
pending on its parent and watcher.
[Signed coordination updates](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-slot5-retained-review-hold-20261209-b016fa68/turns?after=2013)
[Host exit investigation](https://tix.dev.epiphytic.org/projects/tixology/tasks/pool-slot1-coordination-hold-host-exit-3e9f93ec/turns)

The detached review routing artifact referenced by the investigation is
the exact PR 171 merge, `09f5325b11aef833cc337502f7c96eccddae9086`.
Use the signed hold and checkpoint to verify custody and the GitHub
merge to verify the reviewed routing implementation.
[PR 171](https://github.com/Epiphytic/tixology/pull/171)

The Slot 1 investigation still awaited independent review at readback.
Its earlier update 2057 observed a claimed state. Update 2086 and the
later signed hold supply the custody disposition that update requested.
