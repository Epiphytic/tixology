# Optional sync to Beads

The sync worker copies task titles and completion status from one Tix project to one Beads tracker. Tix controls task state and scheduling. The default is disabled. Installing `bd` does not enable the worker. The `--sync` option of `tix import` controls the import operation only.

## Enable the worker

1. Install Python 3.9 or later.
2. Install `tix` and Beads CLI 1.0.4.
3. Initialize the Beads tracker.
4. Configure a Tix signing identity with read access to the task scope.
5. Save the project settings in a JSON file.

```json
{
  "enabled": true,
  "origin": "https://tix.example.org",
  "project": "my-project",
  "scope": "/task/team/",
  "tracker": "/srv/team-tracker",
  "prefix": "team",
  "import_sources": ["tracker"],
  "interval_seconds": 60
}
```

Use the canonical Tix origin and the Beads issue prefix. Use a canonical task path ending in `/` for `scope`. The `tracker` path identifies a directory with a `.beads` subdirectory. A relative tracker path is relative to the JSON file. The default import source is `tracker`. The default interval is 60 seconds.

Keep credentials in the CLI credential stores or the service environment. Keep the JSON file free of credentials. Use a working directory that selects the configured Tix signing identity. If you supply credentials through the environment, use a working directory without a conflicting Git enrollment.

6. Start the worker as a separate process.

```sh
python3 /path/to/tixology/integrations/beads-sync/sync.py --config /srv/mirror.json
```

The worker reads committed task data through the signed Tix API. It can find changes from any Tix client. It checks the current state at each interval. If multiple edits occur between checks, the worker can apply them in one Beads update. Task writes do not wait for the worker.

Set `enabled` to `false` to disable sync. The worker reads the settings before each check and exits if sync is disabled or the settings file is absent.

## Field and state mapping

| Tix | Beads |
| --- | --- |
| Task title | Issue title |
| `completed` | `closed` |
| `open`, `claimed`, `awaiting_review`, `reviewing`, `held`, or `accepted` | `open` |
| Native task ID | Issue ID made from the prefix and a hash of the origin, project and task ID |
| Task from a configured import source | Original Beads issue ID |

Keep the origin, project and prefix the same to retain native issue IDs. The worker checks the import identity before it uses the original issue ID. Each configured import source must refer to the selected tracker.

The worker uses the Tix value when a Beads edit changes the title or status. Other Beads fields, such as notes and priority, stay under Beads control. The worker sends no task documents or lease data to Beads. It uses a generated external reference to verify ownership of each native issue. It does not replace an issue with a different external reference.

Changes in Beads do not cause writes to Tix. The worker ignores tasks outside the scope. It does not delete Beads issues.

## Check sync

Run a check without writing to Beads.

```sh
python3 /path/to/tixology/integrations/beads-sync/sync.py --config /srv/mirror.json --check
```

Each check reports counts for `current`, `updated`, `pending`, and `failed`. The `pending` count in check mode shows the number of tasks that need a Beads write. Standard error gives the reason for a failure. Check mode exits with status 1 if a write is pending or a check fails.

Use `--once` for one pass that applies updates. The worker reads Tix again after a restart. It checks the same issue IDs before retrying a write. If a tracker becomes unavailable, the next check can apply the changes after the tracker returns.

If an imported issue is missing, verify the tracker and the import source. If two tasks map to the same issue, correct the scope or import source selection. If another issue uses a native issue ID, inspect its external reference before you make changes in Beads.
