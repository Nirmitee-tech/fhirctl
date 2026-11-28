# Free-text scrubbing

Package `internal/scrub` removes identifiers that people type into free-text fields of FHIR resources. Each value it finds is replaced with a typed placeholder such as `[NAME]` or `[PHONE]`, so a reader can still tell what kind of thing was there.

This is a pattern scrubber. It is not HIPAA Safe Harbor certification, and it does not make data de-identified on its own. Treat its output as reduced risk, not as no risk.

## How to use it

1. Read every Patient resource first (for example `Patient.ndjson`) and pass each one to `Known.AddPatient`. This learns each patient's own values.
2. Scrub the other resources with `Scrubber.Resource`. It finds the patient through `subject`, `patient` or `beneficiary` (a `Patient/<id>` or `urn:uuid:<id>` reference) and uses only that patient's values. `ResourceFor` lets you name the patient yourself.
3. Each call returns a report with counts per placeholder, the patient used, a flag when no learned patient matched, and the number of attachments dropped.

## Fields it scans

- Narrative `text.div` of any resource, including contained resources. Only the text between tags is changed, so the XHTML stays valid.
- `note[].text` in any annotation.
- `Observation.valueString`, including component values.
- `DocumentReference.description`.
- Any field named `comment`, at any depth.
- `Communication.payload[].contentString`.
- Attachment `data` when `contentType` is `text/plain`. The data is decoded, scrubbed and encoded again. If it cannot be decoded as base64 text, the data is removed rather than passed on.

Other fields are not touched. Code labels such as `code.text` are left alone, and the structured identifier fields are the job of `internal/mask`.

## What it catches

From the patient's own record:

- Full names in common orders ("Hope Okonkwo", "Okonkwo, Hope", "Hope M. Okonkwo"), and a title with the family name ("Mrs. Okonkwo").
- Each given and family name on its own, when it is at least 3 letters long and is not on the stop-word list.
- Names of contacts listed on the Patient resource, such as a son named as the care proxy.
- Phone numbers, in any common US layout, matched by their digits.
- Email addresses, web addresses and other contact values.
- Address lines, city (with the same stop-word rule as names), postal code and the 5-digit part of a ZIP+4.
- Identifier values of 3 characters or more.
- Birth date in about 15 written forms, such as `1962-03-15`, `03/15/1962`, `3/15/62`, `March 15, 1962` and `15 Mar 1962`. These become `[DOB]`.

By pattern, for any text:

- US phone numbers: `(617) 555-0142`, `617-555-0142`, `617.555.0142`, `6175550142`, `+1 617 555 0142`, and 7-digit `555-0142`.
- Email addresses, web addresses (`http`, `https`, `ftp`, `www.`), IPv4 addresses and full-form IPv6 addresses.
- SSNs written as `123-45-6789`, and SSNs after a label ("SSN 123456789", "social security no. 321 54 9876").
- Record numbers after a label such as MRN, MR#, medical record number, patient id, account number, chart number, member id or policy number. The value must contain a digit.
- Dates: ISO dates and date-times, `1/2/2024` and `01-02-24` style, and dates with month names. By default they become `[DATE]`. With `DatesShift`, each date is moved by a fixed number of days and written as `YYYY-MM-DD`. A date that cannot be read is still replaced.

Matching ignores case and respects word edges, including for accented names, so "Okonkwos" and "Josélito" are left alone.

## The stop-word trade-off

Some names are also ordinary words: Hope, Will, May, Grace, Brown, Graves, Wilson. Removing them everywhere would also remove "no hope of recovery", "will start antibiotics", "brown sputum" and "Wilson disease" from every note for that patient. So a name on the stop-word list is not removed when it stands alone. It is still removed inside a full name and after a title.

Single words shorter than 3 letters, such as "Al" or "Li", are treated the same way. The minimum can be raised with `Known.MinTokenLen`.

The cost is a known leak: for a patient named Hope, the note "Hope said she is tired" keeps the word Hope. If that is not acceptable, drop free text for those patients instead of scrubbing it. `IsStopWord` tells you whether a name is affected.

## What it does not catch

- A stop-word name or city standing alone ("Hope said", "moved back to Hope").
- Names shorter than the minimum length standing alone.
- Nicknames, misspellings and rare spellings that are not on the Patient resource ("Okonkow").
- Relatives, staff and other people not listed on the Patient resource.
- Any learned value in a resource that does not point to a learned patient. Only the patterns run there, and the report sets `NoPatient`.
- A year on its own, ages, and dates written in words ("the fifteenth of March").
- Day-first dates with dots ("31.12.2024") are replaced, not shifted, when shifting is on.
- Non-US phone numbers, compressed IPv6 addresses, and labelled numbers with no digit.
- Fields outside the list above, and attachments in any format other than plain text (PDF, RTF, HTML, images).
- Identifying facts that are not identifiers, such as a rare job or a news event.

It also removes too much in places: any 10-digit number and any `ddd-dddd` number is treated as a phone number.

## How it is measured

The test set in `internal/scrub/scrub_test.go` has 34 synthetic notes with 61 planted values across three made-up patients and the pattern types above. Measured on 28 Nov 2026: 61 of 61 planted values removed (100%), and every listed clinical phrase kept. This is a small, hand-written set, written by the same person who wrote the rules, so it shows the rules work as designed. It does not measure recall on real notes. A larger set of realistic notes is still needed before any recall figure is published.

A separate test pins each known miss listed above, so this page stays true if the behaviour changes.

Speed, measured on 28 Nov 2026 on an Apple M4 Pro with `go test -bench=. ./internal/scrub`: about 0.54 ms for one resource with 35 short notes, about 4 MB per second on one core.
