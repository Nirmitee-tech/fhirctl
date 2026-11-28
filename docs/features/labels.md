# Sensitivity labels

Package `internal/labels` decides whether a resource may be released, based on the sensitivity labels in its `meta.security`. A resource that carries a label the policy does not allow is withheld, with a reason. If the labels cannot be read, the resource is withheld too. The check fails closed.

Labels only protect what someone labelled. A therapy note with no label is released. This package does not find sensitive content by itself. It is not HIPAA Safe Harbor certification and it is not a consent engine.

## Labels it knows

Confidentiality codes (`http://terminology.hl7.org/CodeSystem/v3-Confidentiality`):

- `R` restricted and `V` very restricted withhold the resource unless allowed.
- `U`, `L`, `M` and `N` are lower levels and are always released.

Sensitivity codes (`http://terminology.hl7.org/CodeSystem/v3-ActCode`), all withheld unless allowed:

- `42CFRPart2` substance use disorder records under 42 CFR Part 2
- `ETH` substance abuse, `SUD` substance use disorder
- `HIV` HIV and AIDS
- `PSY` psychiatry, `PSYTHPN` psychotherapy note, `MH` mental health, `BH` behavioral health
- `SDV` sexual assault, abuse or domestic violence
- `SEX` sexuality and reproductive health
- `SICKLE` sickle cell anemia
- `STD` sexually transmitted disease
- `GDIS` genetic disease

## The policy

A policy is a list of allowed labels. Use the short code for the labels above (`R`, `HIV`), or `system|code` for anything else. An empty list allows no labels. A short code the package does not know is an error, so a typo is caught when the policy is built.

`Release` returns one of two results:

- Released: the resource bytes, unchanged, with the labels found.
- Withheld: no resource, a reason in plain words, and the labels that caused it.

## What is withheld

- Any label not on the allow list. A resource with both `R` and `HIV` needs both allowed.
- Labels on resources in `contained` count as labels on the resource.
- Any code in a system the package does not know, and any unknown code in the two systems above, until the policy names it with `system|code`. For example, a server that adds `v3-ObservationValue|REDACTED` will have those resources withheld until the policy allows it.
- Malformed security data: invalid JSON, `meta` or `security` with the wrong shape, a coding without a system or a code, or contained resources nested inside contained resources.

A resource with no `meta.security`, or an empty list, is released.

## What it does not catch

- Sensitive data with no label.
- Labels on other resources that this one refers to. An Observation pointing to a labelled Condition is judged on its own labels only.
- Labels put in `meta.tag` instead of `meta.security`.
- Consent records. This package does not read Consent resources.

## Reports

`Summary` counts results as they are added and is safe to use from many goroutines. `Counts` gives the number released and withheld, the number of resources carrying each label, the number withheld because of each label, the number with no label (`unlabeled`), and the number that could not be read (`malformed`).

## How it is tested

Tests in `internal/labels/labels_test.go` cover every known code withheld by default and released when allowed, mixed labels, the allow list in both forms, unknown codes and systems, 12 kinds of malformed security data, contained resources, and the summary under concurrent use. One test sends 20 labelled resources through a policy that allows none of their labels and checks that zero are released.
