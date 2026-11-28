# Agent policies and signing

fhirctl is growing an agent gateway: a program that will sit between an agent program, such as a chat tool connected over MCP, and your FHIR server and let the agent see only what a policy allows. **The gateway itself is not built yet.** What ships now is the part you need first: the policy format, a checker that explains a policy and refuses leaky rules, and the commands that make the keys and sign a policy. You can write, check and sign policies today, and the gateway will load them unchanged when it ships.

## What you can do now

1. Make a deployment once. This creates a random deployment ID and the admin signing key.

   ```
   fhirctl gateway init --deployment clinic-lab --dir ./gateway
   ```

   It asks for a passphrase twice and writes `gateway/gateway.json` (the config) and `gateway/admin.key` (the admin key, locked with your passphrase, readable only by you). It never overwrites either file.

2. Make a key for each person who will bind an agent to a patient, approve its writes, or switch it off.

   ```
   fhirctl gateway keygen --person dr-lee
   ```

   It prints a key ID and a public key. Paste them under that person in the policy.

3. Start from an example and edit it.

   ```
   fhirctl policy example read-only-single-patient > policy.json
   ```

   Four examples ship: `read-only-single-patient`, `read-and-task-drafts`, `deny-everything` and `behavioral-health`. They are starting points for your own minimum-necessary policy, not recommendations. The behavioral-health example's code list is a short starter list that you must review.

4. Check it. The check explains every rule in plain words, warns on risky ones and refuses rules that would leak hidden data.

   ```
   fhirctl policy check policy.json
   ```

5. Sign it with the admin key, then check the signature.

   ```
   fhirctl policy sign policy.json --config gateway/gateway.json --key gateway/admin.key
   fhirctl policy check policy.json --config gateway/gateway.json
   ```

   Signing writes `policy.json.sig`. A policy that the check refuses is never signed.

### Passphrases

Every command that makes or uses a key reads the passphrase from the terminal. For scripts, `--passphrase-fd 0` reads it from standard input (on Windows only `0` works). A passphrase in an environment variable or on the command line is refused. If `FHIRCTL_KEYSTORE_PASSPHRASE` is set, these commands stop and ask you to unset it. Passphrases must be at least 12 characters.

## What a policy says

A policy names each agent ("agent") and what it may do. Anything not listed is denied.

- **Which records and fields it reads.** Per resource type, a list of fields, which can reach inside nested data (`component.code`), and `value[x]` for every form of a choice field. `["*"]` means every field and draws a warning. `Group`, `List` and `Bundle` can never be read, because each can pull in other patients' records.
- **How it may search.** Per type, the search parameters it may use. Parameters that pull in other records or pick fields (`_include`, `_revinclude`, `_has`, chained parameters, `_contained`, `_elements`, `_summary`, `_query`) are never allowed, even if listed.
- **Which sensitive labels it may see.** Records with a sensitive label (such as PSY, HIV or 42CFRPart2), or with a label fhirctl does not know, are withheld unless the policy allows that label and gives a reason. You can also withhold records by category or code.
- **What it may propose to change.** Per type, the exact fields. Every change will need approval by a second person.
- **Who is involved.** Which people may hold its binding, bind it to a patient, approve its writes, grant raw (unmasked) mode, or switch it off, with their keys.
- **Limits.** Records per call, calls per minute and per day, the smallest count it is told exactly (11 by default; below that it hears "fewer than 11"), and how long its tokens last.
- **A serial number and an end date.** Raise the serial each time you change the policy. After the end date the policy stops working.

The full format is in the examples. Keys use snake case. The old names `maxPerCall` and `writeTypes` are refused with the new name, and `allow_self_approval` is refused: the person who binds an agent, and the person it acts for, can never approve its writes.

## What the check catches, and what it does not

It catches:

- a field rule of `*`, raw mode, write types with no fields listed, allowed sensitive labels and `debug_upstream_errors` (warnings);
- a search parameter whose field is hidden by the field rules, because a search would reveal the hidden value (refused);
- a search parameter fhirctl cannot match to a field (refused rather than guessed);
- `_text`, `_content` or `_filter` when any field of that type is hidden (refused);
- a search on a masked field such as name or birth date, since results show whether a guessed value matches (warning);
- an agent over a local connection that can write while more than one person may hold its binding (refused).

It does not catch:

- whether the rules match your own minimum-necessary policy. That is your decision.
- parameters outside its built-in table of common search parameters. Those are refused, so you may need to drop a parameter you know is safe.
- sensitive records that nobody labelled or coded. An unlabelled record is released unless a type, category or code rule withholds it. fhirctl does not decide whether a record falls under 42 CFR Part 2, psychotherapy note rules or state law.

## What the signature proves, and what it does not

A signature proves the policy is byte for byte what the admin key signed, for this deployment, as a policy. A signature made for another deployment, or for another kind of file (such as a binding), is refused. So is a policy signed by a key that is not the deployment's admin key.

`policy check --config` also refuses a policy past its end date, and with `--last-serial N` one whose serial is lower than N. The gateway will keep the highest serial it has seen so an older signed policy cannot be swapped back in. Until then, that check is only as good as the number you pass.

A signature does not prove who held the admin key. Keep `admin.key` and its passphrase away from the machine the agent runs on.

## Not built yet

The gateway, binding an agent to a patient, approvals, raw grants, the kill switch and the signed log are later steps. The rules above are written and tested as code today, and nothing yet applies them to live traffic.

## For whoever builds this

- Packages: `internal/signed` (typed signed files, key files, gateway config) and `internal/policy` (format, check, filtering, search rules, signed load). Commands: `cmd/fhirctl/gateway_init.go`, `cmd/fhirctl/policy_cmd.go`.
- Signed file: JSON envelope `{type, deployment_id, key_id, public_key, payload, signature}`, Ed25519. The signed message is `"fhirctl signed payload\0" + type + "\0" + deployment_id + "\0" + key_id + "\0" + payload bytes`, so the type and deployment are inside the signature, not only checked beside it. `key_id` is the hex SHA-256 of the public key and must match it. Types: `fhirctl.approval.v1`, `fhirctl.binding.v1`, `fhirctl.rawgrant.v1`, `fhirctl.policy.v1`, `fhirctl.attestation.v1`, `fhirctl.revoke.v1`, `fhirctl.checkpoint.v1`, `fhirctl.hostcheck.v1`. `signed.Verify` checks type, then deployment, then trusted key, then signature. Envelopes with unknown or duplicate fields are refused.
- Policy signature payload: `{policy_sha256, serial, not_after}`. `policy.LoadSigned(policy, sig, cfg, Seen{Serial, SHA256}, now)` refuses a bad signature, changed bytes, a lower serial, an equal serial with a different hash, and an expired policy.
- Key file: `fhirctl.key.v1`, PBKDF2-SHA256 with 600,000 rounds, AES-256-GCM with the key ID as associated data. Raw keys (such as audit keys) are refused as unprotected. Commands refuse a key file with group or other permission bits, except on Windows. Hardware keys are not supported yet.
- Config: `gateway.json` with `format` `fhirctl.gateway-config.v1`, `deployment_name`, `deployment_id` (32 hex characters from 16 random bytes) and `admin_key_sha256`.
- Path walker (`internal/policy/paths.go`): dotted element names, `[x]` for choice elements, arrays passed through, `_element` follows `element`, `contained` filtered by each contained type's own rule and kept only when the parent rule lists `contained`. Patch paths: plain names with numeric indexes, optional leading type, no functions; `Agent.CheckPatchPaths` compares them with `write_types` paths.
- Search target table: `internal/policy/search.go` (`commonTargets`, `typeTargets`). Extend it to allow more parameters.
- Logic present but not yet wired to a gateway: `Agent.Release` (labels, deny lists, field rules), `Agent.CountOf` and `Agent.CountQuery` (counts inside the bound patient, "fewer than" below `min_count`), `CleanBundle` (drops upstream total, links and scores), `CheckValues` and `Outputs` (refuse mask placeholders, scrub tokens and values the session produced by masking; a value retyped by hand is not caught).
- Not in this step: the `upstream.ignore_fhir_ports` warning and the public client ID warning (both belong to gateway config that does not exist yet), hardware keys, and `gateway attest`. Other `fhirctl gateway` subcommands print that they are not built yet and exit 2.
- Tests: unit tests in each package, fuzz targets `FuzzParse` (policy and signed), `FuzzParseSearch`, `FuzzFilter`, `FuzzPatchPath` whose seeds run in `go test ./...`, in-process command tests, and binary tests `TestBinaryGatewayPolicyFlow` and `TestBinaryPassphraseEnvRefused`. The signed package lowers PBKDF2 rounds in its own `TestMain` to stay fast; `TestKDFDefault` checks the shipped value. Command tests use the real 600,000 rounds and share two deployments made once.
