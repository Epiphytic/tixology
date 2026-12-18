# Supervisor command broker

`CommandBroker` implements the supervisor's broker interface using a trusted
local `tix-agent-command` installation and its existing issuer policy. The
adapter checks the dispatch against the exact policy scope, runs one bounded
client subprocess, then checks the receipt against the original dispatch.

The diagnostic binary accepts one newline-terminated supervisor dispatch as
JSON on stdin and returns one broker receipt as JSON on stdout. Run it within
the issuer's existing signed Tix session.

```sh
tix-agent-supervisor-broker --executable /absolute/tix-agent-command \
  --policy /absolute/issuer-policy.json send < dispatch.json
tix-agent-supervisor-broker --executable /absolute/tix-agent-command \
  --policy /absolute/issuer-policy.json result < dispatch.json
```

Store the policy in a trusted directory with mode 0600. The dispatch and
receipt can contain command payloads. Treat both as private. An unconfirmed
send calls for a separate read of the original operation. The adapter never
repeats the send automatically.
