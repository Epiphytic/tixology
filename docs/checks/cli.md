# CI commands

Use the enrolled project's credentials. Submit a request for the current
ticket revision. Supply the approved plan digest and the check IDs in their
required order.

```sh
tix ci request TICKET --revision REVISION --plan-sha256 SHA256 --check FIRST --check SECOND
tix ci list TICKET --all
tix ci list TICKET REQUEST --all
tix ci watch TICKET REQUEST
```

Use `--after` to continue a list with its next cursor. Use `--all` to read all
pages. The request state is `superseded` after the request stops matching the
current ticket.

```sh
tix ci inspect TICKET REQUEST
tix ci inspect TICKET REQUEST RUN
tix ci export TICKET REQUEST RUN > receipt.json
tix ci verify TICKET REQUEST RUN --trust trusted-assignment.json
tix ci logs TICKET REQUEST RUN --raw > run.log
```

The exported JSON contains the signed DSSE envelope. The verifier checks the
signature and request binding against a trusted assignment record. Obtain that
record independently of the receipt. It contains `check_id`, `request_sha256`,
`attempt`, `listener_key` (lowercase x-only hex), `generation`, `image`,
`devcontainer`, `issued_at_ms`, `expires_at_ms`, `admitted_at_ms`,
`independent_reviewer`, and `error_tail_limit`. Times use Unix milliseconds.

The server verifies archived bytes before it sends them. The log command
reads all available pages in order, including any verified partial archive.
Without `--raw`, it emits JSON records with positions, stream names, and
base64 data.

An authorized operator can use `tix ci cancel TICKET REQUEST RUN` to cancel
the selected generation, or `tix ci rerun TICKET REQUEST RUN` to authorize
another attempt after a verified failure.
