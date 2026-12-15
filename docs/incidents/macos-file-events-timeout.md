# macOS native file event timeout

The Apple Silicon test host on macOS 26.6 returned the helper's readiness
message. The unchanged watcher test then timed out while it waited for the
first file creation. The test had yet to send the flush command. The test
and watcher source at `v1.37.0`, `v1.38.0`, and `cc56a3a8` had matching
Git blobs, with `notify` 8.2.2 in all three CLI lock files.

## Local evidence

| Probe | Fixture location | Observed result |
| --- | --- | --- |
| Original Tix test at `cc56a3a8` | Default system temporary directory | First creation timed out after readiness |
| Five unchanged Tix tests | Temporary children of checkout `target/` | Five first-creation timeouts after readiness |
| Five bounded qualification trials | Temporary children of checkout `target/` on the same filesystem | 0/5 passed. One creation timeout after readiness and four readiness timeouts. Each trial took 5.16 to 9.63 s. |
| Initial independent native probe | Default system temporary directory, `/private/tmp`, checkout | 0/2, 1/2 and 2/2 matching creation callbacks, respectively |
| Later independent native probe | Default system temporary directory, checkout `target/` and checkout | 0/4 matching pathname callbacks in each location |

The independent probe used CoreServices directly. It created a stream with
`kFSEventStreamEventIdSinceNow`, `kFSEventStreamCreateFlagFileEvents` and
`kFSEventStreamCreateFlagNoDefer`. After starting the stream, it created
one file, wrote one byte and closed the file. The second series tested
dispatch queue and CFRunLoop delivery at zero and 50 ms latency. It counted
an event when the callback path matched the canonical test file path.
These failures occurred without Tix or `notify` in the probe process.

The results show intermittent delivery on this host, including outside
system temporary directories. The cause within the host and the scope
across other Macs remain unknown. A successful stream registration alone
cannot establish event delivery.

## Qualify the watched volume

1. Use a disposable checkout on the volume that contains the worktree of
   interest. Use a canonical path. Confirm that the checkout and worktree
   resolve to the same filesystem with `df -P`.
2. Run `python3 -B qa/macos_file_events.py` from the checkout. The launcher
   creates isolated fixture directories under the checkout's gitignored
   `target/`. It checks the volume before it builds or tests. It uses
   synthetic files and checks normal creation, pre-flush ordering and
   exclusion of a file outside the root reached by a symlink.
3. Check all five results. Each trial must pass for qualification.
   Readiness followed by a creation timeout identifies missing delivery
   in the fixture. An unavailable gap or an unfenced acknowledgment
   marks incomplete coverage. Keep that gap in the run evidence.
4. If the same-volume test fails, record the macOS version, CLI revision,
   test stage and coverage outcome. Request the same qualification on
   another authorized Mac. Use the **Qualify macOS file events** manual
   workflow on `main` for the Epiphytic Apple Silicon runner. Record the
   workflow SHA and all five outcomes with the local results.
5. After the host owner restores delivery, rerun all five trials on the
   affected volume. When they pass, start a fresh watcher for that
   worktree. Keep coverage gaps from the period before recovery.

Use the synthetic fixture for diagnostic output. Share test stages and
counts. Keep watched user paths, file contents, and Git metadata out of
the incident evidence.
