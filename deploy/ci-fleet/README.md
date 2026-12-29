# Fleet CI Persistent Polling Listener Templates

Sanitized service templates for running `tix ci event poll` as a persistent
non-interactive fleet listener with locked cursor/deduplication state.

Replace all placeholder values (`<OWNER>/<REPO>`, `<REPOSITORY_ID>`,
`<GITHUB_APP_ID>`, `<GITHUB_INSTALLATION_ID>`, and paths) locally on each host.
Do **not** commit real credentials, private keys, tokens, hostnames, or
user-specific paths to this repository.

## Required Host Preparation

1. Install the attested `tix` binary to `/usr/local/bin/tix` (mode `0755`).
2. Create the dedicated state directory with private permissions:
   - `install -d -m 0700 -o tix-ci -g tix-ci /var/lib/tix-ci`
3. Provision credentials outside the repository with mode `0600`, owned by `tix-ci`:
   - GitHub App private key: `/etc/tix-ci/github-app.pem` (recommended; `chown tix-ci:tix-ci` and `chmod 0600`), or
   - Token file passed via `--token-file /etc/tix-ci/github-token` (mutually exclusive with `--app-id`/`--installation-id`/`--private-key-path`; `chown tix-ci:tix-ci` and `chmod 0600`).
4. Smoke-test one bounded poll as the `tix-ci` user before enabling daemon mode:
   ```sh
   sudo -u tix-ci tix ci event poll \
     --repository <OWNER>/<REPO> \
     --repository-id <REPOSITORY_ID> \
     --state-file /var/lib/tix-ci/github-poll-state.json \
     --max-iterations 1 \
     --app-id <GITHUB_APP_ID> \
     --installation-id <GITHUB_INSTALLATION_ID> \
     --private-key-path /etc/tix-ci/github-app.pem
   ```
   Confirm `/var/lib/tix-ci/github-poll-state.json` is created with mode `0600`
   and that repeating the command emits no duplicate envelopes.

## systemd (Linux)

```sh
sudo install -m 0644 deploy/ci-fleet/tix-ci-event-poll.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now tix-ci-event-poll.service
sudo journalctl -u tix-ci-event-poll.service -f
```

## launchd (macOS)

```sh
sudo install -d -m 0700 -o tix-ci /var/lib/tix-ci
sudo install -d -m 0700 -o tix-ci /var/log/tix-ci
sudo install -m 0644 deploy/ci-fleet/org.epiphytic.tix-ci-event-poll.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/org.epiphytic.tix-ci-event-poll.plist
```

## Operational Notes

- Omit `--max-iterations` only when `--interval-secs >= 1` is configured.
- The poller holds an exclusive lock on `<state-file>.lock` and writes state
  atomically (`0600`, `O_NOFOLLOW`, `fsync`, rename). Symlinks, group/world
  permissions, wrong ownership, and corrupted state fail closed.
- In loop mode each poll emits and flushes one compact JSON array line (JSONL)
  to stdout before committing cursor state. Single-shot mode (neither
  `--interval-secs` nor `--max-iterations`) also prints a compact JSON array.
- For container CI execution via `tix ci driver tick`, install `podman` or
  `docker` (or configure `container_runtime` in the host config JSON) and
  ensure pinned digest image references are pre-pulled (`--pull=never`).
  Podman uses `--http-proxy=false`, `--timeout=<secs>`, and `rm --time=0`;
  Docker omits those Podman-only flags.
