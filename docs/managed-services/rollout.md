# Upgrading managed sessions

Use `tixology-agent-rollout` in a trusted supervisor. Keep one private
rollout database per enrolled host and stable session slot. The library
coordinates decisions. The supervisor supplies the installed runtime,
release registry, environment broker, native launch and settlement adapters.

## Select and launch

1. Stage a default selection for the engine. Resolve the latest verified
   installation using the existing registry. A trusted local build is an
   explicit source choice. A stable installation cannot replace a newer
   pending stable version with an older one. Use an exact target digest
   only for a deliberate pin.
2. For Codex, reserve the release under its registry lock. Keep its
   commit, manifest digest and reservation reference. Check the scope and
   actual digest against the anchor. Use the [Codex selector](../workflow/codex-plugin-release-selection.md)
   for fresh launches, resume pins, native trust and review. Preserve the
   operator's marketplace settings. Never approve new hooks automatically.
3. Use the same scope and attempt when reconciling a reservation. If the
   response is lost, consult the original registry reference before
   continuing. Preserve an ambiguous attempt for reconciliation.
4. At a safe turn boundary call `begin` with current supervisor evidence.
   Immediate still needs that boundary. Idle requires an idle worker.
   After-assignment waits for assignment completion. Canary uses a stable
   cohort based on scope and target, with the threshold in basis points.
   Refresh versioned environment references for every launch. Never put
   secret values in the rollout database.
5. Start the verified immutable launch plan once. Accept only a matching
   native startup receipt. On failure keep the prior verified selection,
   hold the failed attempt and reject a failed candidate in its owning
   registry. A trust hold alone does not establish a broken candidate.

Do not replace the prior runtime, plugin cache or environment references
in place. Confirm process exit and settlement of all retained handoffs
independently. Only then release the reference through its registry and
acknowledge release. Keep the registry's own active, previous, session
and live hook locks intact. The rollout database holds up to 64 outstanding
attempts. Treat a full database as a signal to reconcile retained attempts.

## Supervise the daemon separately

Use the existing service recovery tools to pause and stop the installed
daemon. Check the authenticated artifact digest and the minimum readable
journal format before replacing it. Supply absolute paths.

```sh
tix-agent-recover --root "$root" supervise-upgrade --candidate "$candidate" --sha256 "$sha256" --format-floor "$floor"
```

The operation requires a rollback-compatible prior executable. It starts
the candidate paused, checks the local recovery endpoint and stops it
before committing the result. A successful paused health check permits
verification. Rejection or timeout restores the previous executable only
after stop is confirmed. An uncertain outcome requires explicit recovery.
Inspect the stopped service and its journal before restarting or resuming.
