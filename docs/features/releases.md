# Signed releases

No release has been published yet. Everything below describes how releases will work once the first version tag is pushed. Until then, build from source with `make build`.

## What a release contains

Each release on the GitHub releases page of Nirmitee-tech/fhirctl will have:

- one archive per platform: Linux, macOS and Windows, each for amd64 (Intel and AMD) and arm64 (Apple silicon and ARM servers). Linux and macOS archives are `.tar.gz`; Windows archives are `.zip`;
- `checksums.txt`, the SHA-256 of every archive;
- `checksums.txt.sig` and `checksums.txt.pem`, a signature over the checksums file and the short-lived certificate that made it;
- one SBOM (software bill of materials, a list of what went into the binary) per archive, in SPDX JSON format;
- a build provenance record on GitHub, which says which workflow, commit and tag built each archive.

The binaries are built with no C code (CGO off) and with local file paths stripped, so the same commit gives the same binary.

## Check which version you have

```
fhirctl version
```

prints, for example, `fhirctl 1.0.0 (commit 3f2a9c1, built 2027-01-10T09:00:00Z)`. A build from source prints `fhirctl 0.0.0-dev (commit none, built unknown)`.

## 1. Download

Pick the archive for your system and download it with `checksums.txt`, `checksums.txt.sig` and `checksums.txt.pem`. With the GitHub CLI:

```
gh release download v1.0.0 --repo Nirmitee-tech/fhirctl \
  --pattern 'fhirctl_1.0.0_linux_amd64.tar.gz' \
  --pattern 'checksums.txt*'
```

Replace `v1.0.0` and the file name with the version and platform you want.

## 2. Check the checksum

This proves the archive matches the one listed in `checksums.txt`. On its own it does not prove who made the list; step 3 does that.

Linux:

```
sha256sum --ignore-missing -c checksums.txt
```

macOS:

```
shasum -a 256 --ignore-missing -c checksums.txt
```

Windows (PowerShell): compare the output of `Get-FileHash fhirctl_1.0.0_windows_amd64.zip` with the line for that file in `checksums.txt`.

You should see `OK` next to your archive.

## 3. Check the signature

The checksums file is signed with cosign keyless signing from Sigstore. There is no long-lived key to steal. Instead, the release workflow proves its identity to Sigstore with a GitHub token, gets a certificate that names the workflow, and the signature is recorded in Sigstore's public log.

Install cosign (https://docs.sigstore.dev/cosign/system_config/installation/), then run:

```
cosign verify-blob \
  --certificate checksums.txt.pem \
  --signature checksums.txt.sig \
  --certificate-identity-regexp 'https://github.com/Nirmitee-tech/fhirctl/.github/workflows/release.yml@refs/tags/v.*' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

It prints `Verified OK` when the checksums file was signed by the release workflow of this repository, running for a version tag. Together with step 2, this ties your archive to that workflow.

## 4. Check the build provenance

GitHub records where each archive was built. Install the GitHub CLI, then:

```
gh attestation verify fhirctl_1.0.0_linux_amd64.tar.gz --repo Nirmitee-tech/fhirctl
```

It succeeds when GitHub holds a provenance record for that exact file, made by a workflow in this repository.

## What these checks do not cover

- They show the archive came from this repository's release workflow. They do not show the source code is free of bugs or that the workflow itself was not changed by someone with write access to the repository.
- The SBOM lists the Go modules compiled in. It is not a vulnerability scan; run a scanner such as `govulncheck` or `grype` against it if you need one.
- None of this has been run against a real published release yet, because none exists. The configuration has been checked locally with `make release-check`, which builds a snapshot without signing or publishing.

## For whoever builds this

- Config: `.goreleaser.yaml` (GoReleaser v2). Builds `./cmd/fhirctl` for linux, darwin and windows on amd64 and arm64 with `CGO_ENABLED=0`, `-trimpath`, and `-ldflags "-s -w -X main.version -X main.commit -X main.date"`. SBOMs come from syft (`sboms: artifacts: archive`).
- Workflow: `.github/workflows/release.yml`, triggered by pushing a tag matching `v*`. Permissions are `contents: write`, `id-token: write` and `attestations: write`. Steps: vet and race tests, install cosign and syft, `goreleaser release --clean`, `cosign sign-blob` on `dist/checksums.txt`, upload `.sig` and `.pem` with `gh release upload`, then `actions/attest-build-provenance` on `dist/*.tar.gz` and `dist/*.zip`.
- Local check: `make release-check` runs `goreleaser check` and a snapshot build into `dist/`. It skips SBOMs when syft is not installed, and never signs or publishes.
- Version strings: `cmd/fhirctl/main.go` defines `version`, `commit` and `date` with dev defaults. Tests: `TestRunVersionDefaults`, `TestBinaryVersion`, `TestBinaryVersionLdflags` in `cmd/fhirctl/main_test.go`.
