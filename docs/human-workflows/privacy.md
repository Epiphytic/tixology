# Personal and shared estimates

Use a separate `PersonalEstimates` instance for each unlocked person. The
instance owns an in-memory map by origin, project and exact task ID. Drop
it on logout and clear it before switching users. No override is written
to a ticket, to disk or to browser storage by this component. Reloading
loses unshared overrides.

Only task-level requirements belong in `document.human_work`. Every
reader of the task may receive those fields. Keep personal ratings,
capacity, history and scheduling inputs out of shared records. The
client reads ratings by name from `forPlanning(task)`. This local view
does not serialize ratings. Never pass a rendered personal view to a log,
prompt, notification, shared search or export. Give each of those
consumers the original record through `shared(task, channel)`.

To publish an estimate, show the human the exact origin, project, task,
version and selected changes from `preview`. Only after explicit
confirmation pass the same preview object to `confirm`. Use its
`human_work` as part of a document revision with the returned
`expected_version`. Preserve unrelated fields and normal authorization.
This method performs no network request. A stale revision requires a
fresh preview. A record with a different provenance requires manual
review so estimates cannot silently replace observed requirements.

This boundary prevents accidental mixing by cooperating clients. Code
with direct access to the unlocked profile can read individual ratings.
Do not share that process with untrusted adapters.

Run `node --test clients/human/estimates.test.mjs` from the checkout.
