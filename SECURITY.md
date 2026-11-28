# Security policy

## Report a problem

Do not open a public issue for a security problem. Use GitHub private vulnerability reporting: on the repository page, open **Security**, then **Report a vulnerability**.

Include the version (`fhirctl version`), the steps to reproduce, and what you expected. Do not include real patient data.

We reply within 5 working days.

## Scope

fhirctl runs in your own environment and sends no telemetry. It talks only to the servers that you name. The [feature guide](docs/FEATURES.md) states what each control catches and what it does not.

Do not use fhirctl on real patient data before release 1.0, which follows an outside penetration test.
