<a name="watching-task-status"></a>

# Watching tix status

Connect to a project's `GET /watch` WebSocket endpoint with the same Authorization header used for HTTP. Sign the external HTTP(S) URL, including the exact query string, when using Nostr. Use one selector per subscription.

| Query | Events |
| --- | --- |
| `?task=parser` | Status changes for the tix with ID `parser` |
| `?branch=/task/parser/` | Changes at that path and below it |
| `?branch=/task/parser/&status=completed` | Completions in the branch |

The server sends one JSON object per change. The three statuses are `open`, `claimed`, and `completed`. Open tix can have dependencies or an assignee. Use the ready queue to find work you can claim.

```json
{"id":"csv","path":"/task/parser/csv/","status":"completed"}
```

A branch subscription requires a live read grant covering the branch. Delivery checks the subscriber's current grants. Failed transactions produce no event. A lease expiring can produce an open event without another client request.

Reconnect by opening a new subscription, then call `GET /tasks/{id}/status` for the current state of each tix you follow. The socket streams live changes. Consumers that lose their connection should refresh before acting on cached state.

Creating a tix emits an `open` event. If a matching change arrives after the read grant expires or is revoked, the server closes the socket with code 4003. A native subscriber that falls behind its bounded queue receives 4013 and should reconnect and refresh. For a disconnected branch subscription, export the branch again to discover newly created tix, then refresh their statuses.

The native host permits 64 simultaneous watchers per project and returns HTTP 429 at capacity. Disconnecting frees a slot.

Queue workers subscribe to `/watch?queue=tasks` and reviewers subscribe to `/watch?queue=approvals`. Use `tix next-task --wait` or `tix approvals list --wait` for a single result. Each client checks again after subscribing and reconnecting. Approval notifications contain only `{"status":"approvals"}`. Fetch the pending queue to see what the current signer can review. Each decision runs a fresh authorization and version check. Inspect an outcome by proposal ID, or query `GET /history/proposals/outcomes` for the scoped audit.
