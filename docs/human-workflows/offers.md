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
