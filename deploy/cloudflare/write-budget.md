# Watch Durable Object SQLite writes

> Note (RCP-11): The Python `deploy/cloudflare/write_budget.py` script and
> `deploy/cloudflare/tests/test_write_budget.py` suite are retired. Their Rust
> replacement lives in `crates/plugin-cloud-cloudflare/src/write_budget.rs` and
> is verified by `crates/plugin-cloud-cloudflare/tests/conformance.rs`.

Run the check on a trusted operator machine. Supply
`CLOUDFLARE_ACCOUNT_ID` and `CLOUDFLARE_API_TOKEN` through the local
credential manager. Limit the token to Account Analytics Read on the
selected account. Do not use a deployment token in a scheduled job.
Look up the Project namespace ID under the correct Worker. The
`--environment` label does not select a namespace. Check both values.

```sh
python3 -B deploy/cloudflare/write_budget.py --environment dev \
  --namespace "$DEV_NAMESPACE" --project tixology \
  --start "$CYCLE_START" --end "$CYCLE_END" --state "$HOME/.tix-cost" \
  --threshold 70 --threshold 90 --threshold 100 --hourly 500000 \
  --publish-time "$PUBLISH_UNIX_SECONDS"
```

Supply UTC dates as YYYY-MM-DD. Use the first day of the next cycle
for the exclusive end and change both dates at rollover. Wait for the
first complete analytics bucket. Use a separate invocation for production.
Repeat the optional publication time for each recent publish. Omit it
when no time is known. The monitor counts each project bucket once if
it overlaps a ten-minute window on either side of a publish. This shows
correlation only.

Run every 15 minutes from an existing operations scheduler. Send standard
output to a durable local log. Route nonempty `new_alerts` and nonzero
exit codes through the approved on-call channel. The program sends no
messages. Keep the state directory private and stable across runs.
Threshold alerts fire once per cycle and scope. Projection, rate and
idle-or-stale alerts rearm when the condition clears. Verify the namespace
and analytics access on a stale reading. An idle project can also be stale.
On a burst compare the publication timestamps and check pending imports
before retrying. Pause discretionary backfills if the account is near
its limit. Do not delete data to reduce the counter.

The account total includes other namespaces. Project totals are a subset.
The rate is the selected project's last hour. Day counts use the UTC day
of the most recent complete interval. The query omits the newest five
to ten minutes. Monitoring uses a single GraphQL request, no project
requests and no database writes. It updates a private file only when
the alert set or scope changes. Two Dev samples took 615 and 301 ms
and returned 2,954 bytes each. The second emitted no new alerts.

The estimate assumes [Workers Paid SQL pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/)
with 50 million included rows per month and USD 1 per additional million,
rounded up. After one hour, the projection extends the observed account rate to the
cycle end. This excludes storage, requests, compute, discounts and taxes.
The monitor does not read invoices and assumes no billing access. Confirm
the cycle, plan and actual charge with the billing owner. See [analytics](https://developers.cloudflare.com/durable-objects/observability/metrics-and-analytics/).

Run `python3 -B -m unittest deploy.cloudflare.tests.test_write_budget`
with synthetic responses before changing the monitor.
