# Run summary

After a run, fhirctl writes a short file that says what the run did and which files it left behind. With an audit key, the file is signed. Anyone with the matching `.pub` file can later check that the summary and the files are unchanged.

```
fhirctl audit keygen team
fhirctl export --from https://src/fhir --types Patient,Observation --out ./export \
  --audit-log export.log --audit-key team.key
fhirctl verify-summary ./export team.pub
```

## Where each command writes it

| Command | File | Folder |
|---|---|---|
| export | `run-summary.json` | the output folder |
| protect | `run-summary.json` | the output folder |
| import | `import-summary.json` | the input folder |
| copy | none | |

Copy writes nothing to disk, so it has no files to hash, and a summary of zero files proves little. Writing a file into whatever folder the shell is in would also surprise people and leave server addresses in random places. The audit log (`--audit-log`, `--audit-key`) remains the signed record for copy. A test checks that copy leaves the current folder empty.

Import uses a different name so it does not overwrite the export summary in the same folder.

Export and import sign the summary when `--audit-key` is given. They already require `--audit-log` with it. Protect takes `--audit-key` on its own.

## What is in the file

- schema version, tool version and command
- start and end time, in UTC
- the source and target server base URLs, with any user name, password, query string and fragment removed. `https://user:pass@host/fhir?x=1` becomes `https://host/fhir`.
- resources per type (export and protect), and written, skipped, rejected and bad-line counts (import)
- for each file in the folder: its name, size and SHA-256
- when signed: the SHA-256 fingerprint of the public key and an Ed25519 signature

It holds no resource content. The files listed are every regular file directly in the folder, except `run-summary.json`, `import-summary.json`, `.fhirctl-checkpoint.json` and `*.errors.ndjson`. Those four change between runs, so they are left out and are never reported as extra. The summary file is written with permission 0600.

The signature covers the compact JSON of the summary with the signature field left empty. A summary with a field the tool does not know is refused, because that field would sit outside the signed bytes.

## Checking it

`fhirctl verify-summary DIR PUB` reads `DIR/run-summary.json`, or `DIR/import-summary.json` when there is no run summary. DIR can also be the summary file itself. It exits 0 when the signature is valid and every file matches. It exits 1 when:

- the summary is not signed, was signed with another key, or was changed after signing, or
- a listed file changed, a listed file is missing, or a file not in the list is in the folder. Each one is printed by name.

## What it proves

- The summary was written by someone holding the private key, and has not been edited since.
- The listed files have the same bytes as when the run ended, and no files were added or removed in that folder.

## What it does not prove

- It does not prove the server stored the data. Import and protect record what fhirctl sent or wrote, not what the server kept. Compare with `fhirctl export` and `fhirctl diff` for that.
- It does not prove the data is correct, complete, or matches the source server. Export counts are what the server returned.
- It does not prove when the run happened. The times come from the local clock.
- It does not protect against someone with the private key. They can write a new, valid summary for changed files.
- An unsigned summary only catches accidental changes. Anyone can rewrite it.
- With an import checkpoint at a custom path (`--checkpoint`) inside the folder, that file is not on the skip list and will be listed and checked like any other file.
- Files in subfolders are not listed or checked.
