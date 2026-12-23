# Request project access

In a deployment-authority installation, sign
`POST /v1/deployment/requests` with the Nostr key that needs access. A key
can submit an enrollment or elevation request before it has any project
grants. Use the deployment's advertised origin in the signed URL and body.
The deployment rejects requests signed by revoked keys, including replaced
cold roots on the first request after rotation.

The JSON body includes `operation_id`, `kind` (`enrollment` or
`elevation`), `origin`, `project`, `principal`, `scope`, `permissions`,
`duration_seconds`, `delegable`, and `reason`. The principal is the
signing key's lowercase hex public key. The scope is a canonical branch
path. Optional `ticket` and `agent_identity` fields associate the request
with a ticket or agent. The requested grant duration may be up to seven
days. The request itself expires after 15 minutes by default. Set
`request_ttl_seconds` to a smaller positive number for a shorter window.

The response gives the request ID, its canonical digest and a handoff with
an opaque link, a human code and a URL payload for QR rendering. The link
carries the proof in its fragment for a review client. Share either
representation with the reviewer. An identical signed retry with the same
operation ID recovers a pending handoff. Changing the input under that ID
returns a conflict. The ledger caps pending requests per requester and
project and caps hourly submissions per requester and deployment. The last
32 of 128 project pending slots and 256 of 1,024 deployment hourly slots
are reserved for requesters with live grants in the requested project. A
requester without such a grant can submit 16 new requests per source per
UTC hour. Native uses the peer socket address, grouping IPv6 addresses by
/64 and IPv4-mapped addresses with their exact IPv4 addresses. Clients behind
a reverse proxy share the proxy's bucket. The Worker uses Cloudflare's source
network ASN, so clients on the same source network share a bucket. Requests
without trusted source metadata share one bucket. The ledger keeps salted
source counters for the active hour.

Each successful new submission prunes up to 32 requests that expired or
were cancelled at least an hour earlier. Status and operation-ID replay
remain available until a request is pruned. Approved and denied records
remain available for audit.

Only the requester can sign `GET /v1/deployment/requests/{request_id}`
to see status. It returns pending, approved, denied, cancelled or expired
without returning handoff credentials. Sign
`POST /v1/deployment/requests/{request_id}/cancel` with an empty JSON
object to cancel a pending request. Repeat cancellation returns the same
receipt. Submission, preview and status reads leave grants unchanged.

## Review and decide an access request

Sign each review request with the Nostr key that holds a live matching
delegation grant in the project. Put the handoff proof in the body of
`POST /v1/deployment/requests/preview`. The `proof` object has a
`kind` of `code`, `link`, or `request_id` and a `value` containing
the code, the link's `access` fragment value, or the request ID.
An eligible reviewer can discover pending requests using a signed
`POST /v1/deployment/requests/pending` with `project` and optional
`after`. Pass the returned `next_after` as `after` for another page.
Each page contains up to 32 eligible requests. Preview and listing leave
the request and its credentials unchanged.

A handoff-only preview returns the immutable `request`, verified signing
`requester`, their `current_access` in the project, and `eligible_parents`. Its
`requested_delta` reports the permissions that lack coverage over the full
requested scope, duration and delegation setting.
Supply a `proposal` with `parent_id`, `scope`, `permissions`,
`expires_at` (Unix seconds), and `delegable` for the exact intended grant.
The proposal can narrow the requested access and must fit the reviewer's
live parent grant. A successful preview returns `proposed_grant` and
`review_digest`, plus `can_deny` for the selected parent. Missing or unavailable handoffs and previews by keys with
insufficient rights return 404. A requester cannot decide their own request. A denial requires the selected
parent grant to cover the full requested scope and permissions. A reviewer
with narrower delegation can approve a proposal within that delegation.

Sign `POST /v1/deployment/requests/decisions` with that same reviewer key.
Send the proof, proposal, `review_digest`, a stable `operation_id` and
`decision` set to `approved` or `denied`. The server rechecks the
reviewer, requester, expiry, proposal and live grant lineage in the
decision transaction. Approval issues the scoped grant and publishes a
new deployment ledger version. Grant IDs starting with `iam-` are reserved
for access-request approvals. Each decision consumes both handoff
representations and appends an audit entry. The receipt contains
`request`, `review_digest`, `operation_id`, `decision`, and `grant`
(`null` for a denial). An exact signed retry can omit the proof and
proposal and recover the same receipt with status 200.

Requesters can sign
`GET /v1/deployment/requests/{request_id}/effective` to check current
access from an approved decision. It returns `{"grant":null}` when the
request has no effective grant. The endpoint checks the current
deployment generation, revocation, expiry and parent lineage before
returning a grant. A revoked signing key cannot call this endpoint.

To manage individual signing devices after enrollment, see
[device enrollment and recovery](iam-devices.md).


## Use the browser request page

Open `/v1/deployment/request` on the intended deployment. Enter the Nostr
public key as an `npub` or lowercase hex. Connect a NIP-07 browser signer
or sign the displayed method, URL and exact body with a local Nostr
signer and paste its NIP-98 authorization header. A registered passkey
can sign you into the page and identify the account. The account's Nostr
key authorizes each signed request and decision.

Enter the project, scope, permissions, duration and reason to send a
request. A pending request provides an approval link, a device code and
a QR code for that link. Share one with the intended reviewer and use
**Check status** to follow the request. The signed creation response
includes `qr_modules` in the handoff when the link can be encoded.
Each row is a string of dark (`1`) and light (`0`) modules. The browser
renders that matrix locally.

A reviewer can open the approval link or enter the device code under
**Review a request**. Sign-in takes place on the same page, which clears
the link fragment at startup and retains the proof temporarily in
memory. The request preview shows the original requester key and its
SHA-256 fingerprint prefix, project, scope, reported requester type and
ticket, reason, current access and requested change. Choose a live
delegating grant and preview the proposed scope, permissions, expiry
and delegation before signing **Grant access** or **Deny request**.
The proposal uses the deployment clock and caps the duration at the
selected parent grant's displayed expiry.
Denial is available when the selected parent covers the entire request.

Run the disposable Chrome conformance fixture against both local hosts.

```sh
PYTHONPATH=crates/native/scripts uv run --no-project --with playwright==1.66.1 python -B qa/iam_browser.py
```
