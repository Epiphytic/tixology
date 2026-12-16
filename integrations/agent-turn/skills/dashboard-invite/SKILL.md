---
name: dashboard-invite
description: Use when the requesting user asks for a single-use read-only dashboard invitation in this private chat, a replacement, or cancellation.
---

Confirm the selected project, its approved HTTPS origin and one existing task or specification branch with the requester. Use only the authorized issuer with read delegation there. Never use a worker claim or change signing configuration.

The host must already offer a private message channel to this requester. Only the trusted host can provide the connected chat socket on descriptor 3. Never open, redirect, copy or inspect that descriptor. Without this integration, explain that the issuer can run the command directly in a private terminal with `--delivery terminal`. Never run terminal delivery from an agent tool.

Use the host's private delivery action to run exactly one command for the requested operation. Substitute the confirmed project, scope and previous invitation ID.

```sh
tix --project PROJECT dashboard-invite issue --scope /task/example/ --delivery chat
tix --project PROJECT dashboard-invite cancel --invitation-id ID
tix --project PROJECT dashboard-invite reissue --invitation-id ID --scope /task/example/ --delivery chat
```

The host delivers one clickable message. Never paste a second copy, request a raw API reply, enable debug or store the link in tool output, history, analytics, comments or a file. A preview grants no access. The issuer must independently verify the full browser fingerprint, project and scope before approving the pairing. Never approve based on possession of a link.

If signing or delegation is unavailable, stop and report the missing authority. If delivery is uncertain, cancel the pending ID before replacement. Never retry issuance blindly. Cancellation does not revoke an already approved grant. For failures requiring follow-up, use [record-findings](../record-findings/SKILL.md) with sanitized evidence only.
