# Tenant isolation

When fhirctl works for more than one organisation on the same machine, each organisation (a tenant) gets its own folder. Its exported data, its keys and its audit log live there and nowhere else.

## How to use it

Set `FHIRCTL_TENANT` to the tenant's name. The tenant folder is `FHIRCTL_HOME/tenants/<name>`, and `FHIRCTL_HOME` defaults to `~/.fhirctl`. Output, checkpoint, audit log and key paths then resolve inside that folder, and a path that leaves it is refused. With no tenant set, paths work as before. [FEATURES.md](../FEATURES.md#tenants) lists which path goes where.

Environment variables are used instead of a `--tenant` flag so that every command picks the tenant up without its own flag, and a session or CI job sets it once.

## How it is laid out

One root folder holds a folder per tenant. Inside each tenant folder are three folders: `data`, `keys` and `audit`. Every one of these folders is created so that only the user running fhirctl can open it (permission 0700). If someone loosens the permission later, the next time fhirctl sets up that tenant it tightens it again.

A tenant name may use lowercase letters, digits and dashes, from 1 to 63 characters, and may not start or end with a dash. Anything else is refused before any folder is touched.

## What is protected

Every file path a tenant uses is checked before it is opened. The check refuses:

- a path that climbs out with `..`, anywhere in the path;
- an absolute path such as `/etc/passwd`;
- a Windows drive letter or network share, such as `C:\` or `\\server\share`, and any backslash, so a setting that is safe on Linux is also safe on Windows;
- a symbolic link, at any depth, that points outside the tenant folder, including links to another tenant, links that chain through other links, and links whose target does not exist;
- a tenant folder that is itself a link to somewhere else.

The tests try each of these tricks against a second tenant's real patient file and check that every one is refused.

## What is not protected

- **A race with an attacker on the same machine.** The check looks at the disk at the moment it runs. If another program swaps a folder for a link between the check and the moment the file is opened, the check cannot see it. This needs someone who can already write inside the tenant folder.
- **Other programs run by the same user.** Folder permissions stop other users of the machine. They do not stop another program running as you, or an administrator.
- **Encryption.** These folders are not encrypted. Use disk encryption for data at rest, and the encrypted temp store for data in the middle of a copy.

## For whoever builds this

- Commands: `cmd/fhirctl/scope.go`. `scopeFrom` reads the environment and calls `Root.Create`; `inTenant(sub, &path...)` rewrites paths in place and does nothing when no tenant is set. Tests: `cmd/fhirctl/scope_test.go`, including `TestBinaryTenantExport`.
- Package: `internal/tenant`. `NewRoot(dir)`, `Root.Create(id)`, `Root.Open(id)`, `Tenant.Resolve(rel)`. Refusals wrap `tenant.ErrEscape`; bad names wrap `tenant.ErrBadID`.
- `Resolve` works for files that do not exist yet: it resolves the longest existing part of the path with `filepath.EvalSymlinks` and re-attaches the rest.
- Tests: `internal/tenant/tenant_test.go`, `TestResolveRefusesEscapes` holds the list of tricks. Add any new trick there.
