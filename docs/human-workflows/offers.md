# Offer a time window for shared work

A trusted local controller creates one `Offers` instance per person.
Preview an exact task revision with a start, end, expected completion
and earlier expiration time, all in Unix milliseconds. Optionally include
a short public rationale. Show the preview to the person before sharing
it. The allowlist excludes calendar details, private projects, financial
information and unselected commentary. A rationale is public text and
must be checked by its author.

Declining consumes a preview locally. Confirmation checks availability
again and returns only the approved offer. The authenticated channel
supplies the author. When availability changes, call `recheck`, withdraw
unavailable offers and relay the withdrawal to the recipient. Discard
unconfirmed offers on logout or restart. The offer alone reserves no
time, confers no project grant and never authorizes spending.

Use a private controller and a single time authority for every device
belonging to the same person. The controller must recheck the recipient,
grant, exact offer, version and consent at award time. A lost reply requires
an authoritative lookup. A missing or stale read does not prove a claim
failed.

## Recovery contract

Use `award(user, offer)` with an active confirmed offer and synchronous
authorization and approval checks. The project key for time allocation is
the JSON pair of canonical origin and project ID. The local ledger reserves
the exact interval and journals the task and operation in one transaction.
Only the task reference with its expected version and the independent random operation ID
cross the project claim boundary. The project adapter must atomically
check that version, the same identity, current grants, external gates and
exclusive task ownership. It must fence the operation ID across retries.
An ordinary unversioned claim is insufficient.

A definitive refusal frees the time in the same transaction that records
the refusal. A lost reply keeps the reservation and records unknown.
At startup call `recoverPending(user)` with the same private ledger
and authenticated controller to query the authoritative operation result.
It enumerates unresolved awards even if the offer cache is gone. For one
known offer use `recover(user, offerId)`. Legacy records retain their
original operation ID. New claims never disclose the public offer ID.
After an unknown lookup, an optional `fence` adapter must atomically
return any committed outcome or permanently refuse that operation, even
if its request is in flight. With no fence, a partition, or revoked access,
retain uncertain time and retry reconciliation when authorized. Without
authoritative resolution the interval remains unavailable until it passes.
Use refused only for a settled negative result that cannot later commit.
Never turn silence into a second claim. A successful claim retains its
reserved interval. The ledger contains no project signing material.

Run `node --test clients/human/award.test.mjs`. Project claim and lookup
are simulated in these races. The tests use separate SQLite connections
for HIDs on one person's device ledger and separate ledgers across people.
