# Private check-ins

Give each unlocked profile a separate local key-value store and a
`CheckIn` instance. Configure defaults in minutes, 0–10 energy, focus
and stress levels, location, available tools, a spending cap in minor
currency units, a three-letter currency, an interruptions flag and a
planning objective. The SQLite persistence test in
`clients/human/checkin.test.mjs` shows the store interface.

`suggest` accepts structured changes or short phrases such as “low
energy, no spending, 30 minutes” and “three hours for focused work”.
Only these concepts and numeric minute or hour durations are inferred.
Show the full values and inferred keys privately for correction before
calling `accept`. Use structured input for other fields. Confirmation
expires after five minutes. Starting a new session invalidates earlier
suggestions. Review the full time budget on every confirmation.

The accepted override lasts for the session duration or until cleared.
Restart restores only explicit defaults. Clear the controller on logout
and never send the current capacity, previews or transcript to a project.
The preview omits its fields from JSON, but the controller can read
the values directly. Run `node --test clients/human/checkin.test.mjs`.
