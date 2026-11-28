# Patch checks

Package `internal/patch` and the command `fhirctl patch-check` read a change written as a FHIRPath Patch, apply it to a copy of a resource in memory, and list every element path the change really touches. Given a list of allowed paths, they refuse a patch that touches anything else.

This is a building block for a planned gateway, where an agent may propose a write and a person approves it. **The gateway itself is not built yet.** Today the check runs only on files you give it. It never writes to a server and never changes the resource file.

## Try it

```
fhirctl patch-check --resource patient.json --patch change.json --allow Patient.telecom
```

It prints the changed paths. It exits 0 when every changed path is allowed, and 1 when one is not, when the patch is in a form it does not accept, or when the patch does not fit the resource. Without `--allow`, it only lists the changed paths.

## What it accepts

A patch is a FHIR `Parameters` resource with one `operation` parameter per change. The five FHIRPath Patch types work: add, insert, delete, replace and move. Each needs exactly its own parts, and anything extra is refused.

Paths are plain element paths that start with the resource type, with optional numeric indexes, such as `Patient.name[0].given`. Anything else is refused, including `where()`, `resolve()`, `ofType()` and every other function, operators, and `$this`. A bare resource type such as `Patient` is accepted only as the place an add puts a new element. A patch may hold at most 100 operations, and an index may be at most 9999.

## How it decides

It does not trust the paths written in the patch. It applies the patch and compares the resource before and after, field by field. A changed field is listed by its path without indexes, such as `Patient.telecom.value`. If a whole new element appears or disappears, each field inside it is listed. An allowed entry covers itself and everything under it, so `Patient.telecom` allows `Patient.telecom.value`.

This catches a patch that names an allowed path but changes more, for example a replace of a whole name that also changes fields you did not list, or a move that reorders a list you did not list.

## What it does not catch

- It does not know the FHIR definitions. It cannot tell whether an element repeats, so an add to an element that already holds one value is refused. Use replace for that.
- Lists are compared position by position. An insert at the front marks the rest of that list as changed. This can refuse a patch that a smarter comparison would allow. It never lets one through that changes an unlisted path.
- It does not check that the new values are valid FHIR, that references stay with the right patient, or that a value is not a masked one such as `***`. The caller has to do those checks.
- A value whose field names are not plain element names is refused. This includes the `_given` form FHIR JSON uses for extensions on simple values.

## For whoever builds this

- Code: `internal/patch/path.go` (path language, the `Allowed` interface and `PathList`), `internal/patch/patch.go` (`Parse`, `Patch.Effect`, `Patch.Check`), `cmd/fhirctl/patch_cmd.go`.
- `Allowed` is `interface{ Allows(path string) bool }`, with index-free paths such as `Patient.telecom.value`. The policy package can implement it later. `internal/patch` does not import `internal/policy`, so there is no import cycle.
- Errors: `ErrPath` (path outside the language), `ErrFormat` (patch shape), `ErrApply` (does not fit the resource), `ErrNotAllowed` (unlisted path; the message names each one). `Check` returns the result with `ErrNotAllowed` so callers can show what would change.
- Numbers are decoded with `UseNumber`, so a decimal such as `1.50` keeps its form.
- Tests: `internal/patch/patch_test.go` (`TestT51` and the other unit tests), `FuzzParse` (its seeds run in `go test`; run longer with `go test -run=^$ -fuzz=FuzzParse ./internal/patch`), and `TestBinaryPatchCheck` in `cmd/fhirctl/patch_cmd_test.go`, which runs the real binary.
