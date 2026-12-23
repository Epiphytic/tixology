# Local CI signatures

Use an explicit native Tix signing profile on the host. Keep each enrollment
file in an owner-only directory outside the repository. Use an absolute
canonical file path. The enrollment contains the local listener `id` and the
trusted agentd `listener` record. A receipt enrollment also supplies the
`devcontainer` identity, the optional `independent_reviewer` approval, and
the optional `error_tail_limit`. The default tail limit is 10.

Send only the typed assignment on standard input for each participant.

```sh
tix --profile ISSUER ci sign-assignment --role issuer --enrollment ENROLLMENT < assignment.json
tix --profile LISTENER ci sign-assignment --role listener --enrollment ENROLLMENT < assignment.json
```

Each command writes one signed request. Collect both requests in the signed
assignment record. Prepare the receipt input object with the CI `request`,
the full signed `assignment`, the offer's numeric `attempt`, and the typed
`statement`.

```sh
tix --profile LISTENER ci sign-receipt --enrollment ENROLLMENT < receipt-input.json
```

The command writes one DSSE envelope. The host keeps the signing profiles.
The server must still check the live assignment and verify the archived
evidence before it accepts the receipt.
