# Check CLI and agent compatibility

Run `tix doctor` in the worker environment you want to check.
Use `tix doctor --json` for a versioned report.
Use `tix doctor --offline` to omit HTTP requests and keep the local checks.

The report identifies the running CLI, its version, and the version of
agent-turn packaged with its source. It checks whether the launcher selects
the same executable and whether Codex, Claude Code, agy, and Python 3 are
available on PATH. Availability means the file is executable. The report
uses local protocol identifiers from the running CLI.

## Plugin and hooks

Use `--plugin-dir DIRECTORY` to inspect a selected installed package.
Use `--plugin-version VERSION` to inspect an exact version in the Codex cache.
If the current host supplies `CLAUDE_PLUGIN_ROOT`, doctor uses that directory
unless you specify a directory or version. An explicit directory takes
precedence when both options are present. Automatic selection inspects up
to 32 cache entries. A larger cache or multiple installed versions require
an explicit selection. Retained versions can be examined in place.

Check the version drift finding against your reviewed pin. Drift compares
the selected version with the version shipped in the CLI source.
The command reads the manifest and checks the declared hook script files.
For a matching version it also compares the manifest with the source
inventory. The command does not run the hooks or start a host.
Use Codex `/hooks` to check enablement and trust. Starting the Codex
app-server can refresh the marketplace, so doctor leaves native trust
unverified. Any installation, upgrade, or trust change remains explicit.

## Signing session and service

Run the command from the launcher environment to check an inherited broker.
Doctor checks the selected profile, origin, project, and public signer.
It compares the signer against the inherited workspace pin, public identity
pointer, or enrollment reference when supplied. Use `--expected-signer`
with the public key from the original enrollment. The command uses the
launcher's existing public-key and session-check messages. It sends a
binding check for the inherited turn binding when one is present.
A missing or expired lease requires recovery with the original signer.

Outside an inherited session, the local report can still identify missing
files, mismatched versions, and adapter availability. Supply `--origin`
and `--project` to probe a service from this environment. Service checks
use only the selected target and make read requests. Without a verified
inherited signer the command can observe reachability and an authentication
challenge. A verified signer can check intake capabilities, read permission,
and detached-review support for a bound tix. Doctor does not open the
credential store or ask for interaction.

The local broker connection limit is 500 ms per message. Each HTTP
probe has a limit of 600 ms. The doctor report has a four-second diagnostic
deadline. There are no redirects or retries. A failed service probe leaves
the local report available.

## Output

Standard output contains the report. JSON schema version 1 includes
`executable`, `cli_version`, the packaged and selected plugin versions,
protocol identifiers, and a list of `checks`. Each check has a stable
`code`, a `severity`, and a fixed `message`. Findings use `ok`, `info`,
or `warning`. An unknown or unavailable probe does not imply compatibility.

Exit status 0 means that doctor produced a report. Read the checks to
make a compatibility decision. Exit status 1 means output failed.
Exit status 2 indicates invalid CLI usage. Reports omit credentials,
socket and configuration paths, public signer keys, project and tix IDs,
and raw hook commands or errors.

## Verify

```sh
cargo test --locked --manifest-path crates/cli/Cargo.toml --test doctor
```
