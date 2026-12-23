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

## Connect an authorized reviewer

The internal `iam_requests::pending_handoff` function returns the immutable
request and digest from the link proof or code. Authenticate and authorize the
reviewer before returning this data. The proof identifies a request. Approval
authority comes from the reviewer's own live deployment grant.

Within the authority transaction, recheck reviewer authority against the
immutable request, then call `iam_requests::record_decision` with the
reviewer's public key, the reviewed request digest and the handoff proof.
The transition checks expiry and rejects revoked requesters and reviewers
before consuming both proof formats together. An approved transition must be
coupled to the grant and audit writes in that same transaction. IAM03 supplies
the state transition and leaves the decision endpoint and grant writes to IAM05.
