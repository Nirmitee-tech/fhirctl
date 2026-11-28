# Flatten to CSV

`fhirctl flatten` turns a folder of NDJSON files into one CSV file per resource type, with fixed columns, for spreadsheets and analytics tools.

```
fhirctl flatten ./data ./csv --format csv
```

Output:

```
Condition              3 rows -> csv/Condition.csv
Encounter              4 rows -> csv/Encounter.csv
MedicationRequest      3 rows -> csv/MedicationRequest.csv
Observation            8 rows -> csv/Observation.csv
Patient                3 rows -> csv/Patient.csv
Skipped types with no CSV columns: Organization 1.
The CSV files hold patient data unless the input was protected first. Keep them as safe as the NDJSON.
```

## Warning: the CSV files hold patient data

Flatten copies names, birth dates, postal codes, codes and values into plain text files. CSV files are easy to open, email and upload, and that makes them easy to leak. Unless you ran `fhirctl protect` on the input first, treat every CSV file as protected health information. Even after `protect`, a birth date with a postal code can point to one person, so check what you release.

Spreadsheet programs can run text that starts with `=`, `+`, `-` or `@` as a formula. Flatten writes values exactly as they are in the data and does not change them. Open files from data you do not trust with formulas turned off, or import them as text.

## Columns

These columns are a stable contract. New columns may be added at the end in a later release. Existing columns will not be renamed or reordered.

| File | Columns |
|---|---|
| Patient.csv | id, gender, birthDate, family, given, postalCode |
| Observation.csv | id, status, patient, encounter, effective, code_system, code, code_display, value, unit, components |
| Condition.csv | id, patient, clinicalStatus, code_system, code, code_display, onset |
| Encounter.csv | id, status, class, patient, start, end |
| MedicationRequest.csv | id, status, intent, patient, rxnorm, display, authoredOn |

Where each value comes from:

- **patient, encounter**: the `reference` text of `subject` and `encounter`, for example `Patient/p1`.
- **family, given**: the name with `use` = `official`, or else the first name. Given names are joined with a space.
- **postalCode**: the first address.
- **effective**: `effectiveDateTime`, else `effectiveInstant`, else `effectivePeriod.start`.
- **code_system, code, code_display**: the first coding of `code`. The display falls back to `code.text`.
- **value, unit**: for `valueQuantity`, the number exactly as written and the `unit` (or the UCUM `code`). For `valueCodeableConcept`, the first code, or the text. Also `valueString`, `valueBoolean`, `valueInteger` and `valueDateTime`.
- **components**: each component as `code=value unit`, joined with `; `. The label is the first code, or the text.
- **clinicalStatus**: the first code of `clinicalStatus`.
- **onset**: `onsetDateTime`, else `onsetPeriod.start`, else `onsetString`.
- **class**: the code of `class`. Both the R4 form (one Coding) and the R5 form (a list of CodeableConcepts) are read.
- **start, end**: `period.start` and `period.end`.
- **rxnorm**: the first coding of `medicationCodeableConcept` whose system is `http://www.nlm.nih.gov/research/umls/rxnorm`.
- **display**: the RxNorm display, else the first coding's display or the text, else `medicationReference.display`.

A field that is missing gives an empty cell. Commas, quotes and line breaks in values are quoted by the standard CSV rules (RFC 4180), so any CSV reader gets the value back unchanged.

## How it runs

- Every `*.ndjson` file in the input folder is read in name order. `*.errors.ndjson` files from import are skipped.
- The type comes from each record's `resourceType`, not from the file name.
- Every supported type gets a file, even with no rows, so a pipeline sees the same files each run.
- Records of other types are counted and listed as skipped. Lines that are not JSON objects are counted and skipped.
- One record is read and written at a time, so memory use stays flat however large the input is.
- The output files are created with permission 0600 and replace any old files of the same name.
- The output folder must differ from the input folder.
- `--format` may come before or after the folders. Only `csv` is supported.

## Limits

- Only the five types above are supported. Other types are skipped.
- Only the first coding, name, address and class are used. Records with several codings lose the rest.
- `value` for `valueRange`, `valueRatio`, `valuePeriod`, `valueSampledData` and `valueTime` is empty.
- Extensions are not read.
- Rows keep the order of the input. Two runs on the same input give the same bytes.
