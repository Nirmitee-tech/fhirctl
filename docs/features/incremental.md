# Incremental export

`export --since` saves only the records that changed after a given time. Use it to keep a copy up to date without pulling the whole server every night.

```
fhirctl export --from https://src/fhir --types Patient,Observation --out ./data --since 2026-11-01T08:00:00Z
fhirctl export --from https://src/fhir --types Patient,Observation --out ./data --since 2026-11-01
fhirctl export --from https://src/fhir --types Patient,Observation --out ./data --since last
```

## What `--since` accepts

- An RFC 3339 time with a zone, such as `2026-11-01T08:00:00Z` or `2026-11-01T13:30:00+05:30`. The time is sent to the server in UTC.
- A date, such as `2026-11-01`. The server decides which time zone the date means.
- `last`, which uses the time saved by the previous export to the same `--out` folder, for each server and type.

A time without a zone, such as `2026-11-01T08:00:00`, is refused, because the server would have to guess the zone. Any other text is refused with exit code 1 before the server is contacted.

The command adds `_lastUpdated=ge<time>` to each type search. The server then returns every record whose `meta.lastUpdated` is at or after that time.

## The state file

Every export, with or without `--since`, records where it got to in `.fhirctl-export-state.json` in the `--out` folder:

```json
{
  "version": 1,
  "servers": {
    "https://src/fhir": {
      "Patient": {
        "next": "2026-11-28T09:55:00Z",
        "serverTime": "2026-11-28T10:00:00Z",
        "count": 412
      }
    }
  }
}
```

- `serverTime` is the server's own clock when the export of that type started. It comes from the search Bundle's `meta.lastUpdated`. When the Bundle has none, it comes from the HTTP `Date` header of the first page.
- `next` is `serverTime` minus 5 minutes. The next `--since last` run asks for `_lastUpdated=ge<next>`.
- The file holds server URLs, times and counts only. It holds no patient data. Its permission is 0600.
- A type is recorded only after its file was fully written and closed with no error. If a run stops halfway, the types that finished are recorded and the rest keep their old position.
- If a type has no saved position, `--since last` exports all its records and says so.
- If the server sends neither a Bundle time nor a `Date` header, the type is not recorded and the command says so. fhirctl never uses the local clock alone, because a laptop clock that runs fast would make the next run skip records.
- If the file is damaged, the command stops and tells you to delete it. Deleting it means the next `--since last` exports everything again.

## Why records can arrive twice

The saved position goes back 5 minutes before the server time. This overlap covers two cases:

- A record written while the export was paging can carry a `lastUpdated` a little before the time the server reported.
- Some servers update their search index a short time after the write, so a record can be invisible to a search for a moment.

The cost is that a record changed in those 5 minutes comes back in the next run as well. This is harmless: `import` writes each record by its id, so the second copy replaces the first with the same content.

## What the files hold after an incremental run

Each run replaces `<Type>.ndjson` with that run's records only. Import or move the files before the next run if you want to keep them.

An import checkpoint left in the folder (`.fhirctl-checkpoint.json`) would make the next import skip lines of the new files. An export with `--since` removes it and prints a line saying so.

## Limits

- Deleted records are not reported. A `_lastUpdated` search returns only records that still exist. Use `_history` or a full export with `diff` to find deletions.
- The result is only as good as the server's `meta.lastUpdated`. A server that does not change it on every update, or that loads data with old timestamps, will hide those records from incremental runs.
- Records changed more than 5 minutes before the server time, but indexed later than that, can still be missed. Raise this in an issue if your server's index lags that much.
- The overlap is fixed at 5 minutes. There is no flag to change it.
- The state is keyed by the exact server URL. `https://src/fhir` and `https://src/fhir/` are treated as the same, because fhirctl trims the trailing slash, but a different host name for the same server is not.
- This has been tested against the built-in test server only, not yet against HAPI, Epic or Cerner.
