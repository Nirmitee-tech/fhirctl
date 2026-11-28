# Synthetic test data

`fhirctl seed` makes FHIR R4 test data that you can load into a test server or feed to the other commands. The data is synthetic and is not clinically realistic. Use it to test tools, not to study health.

```
fhirctl seed --out ./synthetic --patients 100 --seed 1
fhirctl seed --to http://localhost:8080/fhir --patients 20
fhirctl seed --out ./notes --notes        # free-text notes for testing protect
```

## Flags

- `--patients N` sets the number of patients. The default is 100.
- `--seed S` picks the random seed. The same seed, patient count and `--notes` setting give byte-identical files on every run. A test checks this.
- `--out DIR` writes `Patient.ndjson`, `Encounter.ndjson`, `Observation.ndjson`, `Condition.ndjson`, `MedicationRequest.ndjson` and `AllergyIntolerance.ndjson`.
- `--to URL` writes the data to a temporary folder, loads it with the same code as `fhirctl import`, then deletes the folder. Login uses the `FHIRCTL_TO_*` settings.
- `--notes` adds a note to each Condition and AllergyIntolerance that contains that patient's own name and phone number. Run `fhirctl protect` on the result to see the identifiers removed.

## What it makes

For each patient: one Patient, one to three Encounters, a heart rate (LOINC 8867-4) and a blood pressure panel (85354-9, with systolic 8480-6 and diastolic 8462-4 components) per encounter, a lab result (glucose, hemoglobin or cholesterol) for about half the encounters, one or two Conditions (SNOMED CT), one MedicationRequest (RxNorm) per condition, and an AllergyIntolerance for about one patient in three.

- Names come from a built-in list of obviously fake names such as "Testy Testperson".
- Phone numbers are in the fictional 555-0100 to 555-0199 range, emails end in `@example.com`, and the state is `ZZ`.
- Depression and its medicine carry the PSY sensitivity label in `meta.security`, so you can test label handling.
- Every reference points to a record in the same output. An Encounter's subject is its own Patient.
- Ids start with `s<seed>-`, so two seeds loaded into one server do not overwrite each other. The same seed loaded twice writes the same records again.

## How it was checked

- 500 patients (seed 7) pass `internal/validate` with 0 issues, and every reference resolves. Validate is a structural check only, so this does not prove the data meets US Core or any profile.
- A test runs the real binary: seed with `--notes`, then protect, and confirms that no released note still contains its patient's family name or phone number.
- Speed, measured on 28 Nov 2026 on an Apple M4 Pro with Go 1.26.5: about 224,000 records per second, generating in memory without writing to disk (`go test -bench=. ./internal/seed/`). Writing files and loading a server are slower, and those were not measured.

## Limits

- The codes are common examples chosen by hand. They were not checked against a terminology server or a current LOINC, SNOMED CT or RxNorm release.
- The mix of conditions, medicines, values and dates follows no real population. Values are random within a plausible range and do not match each other (a diabetic patient's glucose is not higher, for example).
- Notes use three fixed sentence patterns. They test protect on easy cases only: the full name or family name and the phone number as written on the Patient. They do not test nicknames, misspellings or relatives.
- Only six resource types are made. There are no Practitioners, Organizations, Locations or narratives.
- `--to` does not resume after a stop. Run it again: the same seed writes the same records.
