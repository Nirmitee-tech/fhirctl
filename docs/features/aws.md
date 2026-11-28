# AWS HealthLake

fhirctl can talk to an AWS HealthLake data store. HealthLake does not accept a bearer token. Every request must carry an AWS Signature Version 4 signature, made from your AWS access key. fhirctl makes that signature itself, with no AWS SDK installed.

## Setup

1. Create an access key for an IAM user or role that may use your HealthLake data store.
2. Give fhirctl the key, either through environment variables or through the shared credentials file that the AWS command line tool also uses.
3. Set the region of the data store.
4. Use the data store endpoint as the server address, for example `https://healthlake.us-east-1.amazonaws.com/datastore/<datastore-id>/r4`.

## Environment variables

| Variable | Needed | What it does |
|---|---|---|
| `AWS_ACCESS_KEY_ID` | Yes, unless the file is used | The access key ID. |
| `AWS_SECRET_ACCESS_KEY` | Yes, unless the file is used | The secret access key. |
| `AWS_SESSION_TOKEN` | Only for temporary keys | The session token that comes with temporary keys. |
| `AWS_SHARED_CREDENTIALS_FILE` | No | Path to the credentials file. The default is `~/.aws/credentials`. |
| `AWS_PROFILE` | No | Which profile in that file to use. The default is `default`. |
| `AWS_REGION` | Yes | The region of the data store, for example `us-east-1`. `AWS_DEFAULT_REGION` is used if `AWS_REGION` is not set. |

fhirctl looks for the key in this order: the two environment variables first, then the profile in the credentials file. If only one of the two key variables is set, it stops with an error instead of falling back to the file, so a half-set environment is never silently ignored.

If no key is found, the error says so and names both places to put one.

## Example

Environment variables:

```sh
export AWS_ACCESS_KEY_ID=AKIA...
export AWS_SECRET_ACCESS_KEY=...
export AWS_REGION=us-east-1
```

Or a profile in `~/.aws/credentials`:

```ini
[healthlake]
aws_access_key_id = AKIA...
aws_secret_access_key = ...
```

```sh
export AWS_PROFILE=healthlake
export AWS_REGION=us-east-1
```

## What is signed

Each request is signed again on every retry, with the current time. The signature covers the method, the path, the query, the host, the content type, every `x-amz-` header, and a SHA-256 hash of the exact body bytes sent (also sent as the `x-amz-content-sha256` header). A body changed after signing makes the server refuse the request.

## Not supported

- **AWS IAM Identity Center (SSO) profiles.** Profiles that use `sso_start_url` or `sso_session` are not read. Run `aws configure export-credentials` and set the environment variables instead.
- **Instance, container and Lambda roles.** fhirctl does not ask the EC2 instance metadata service (IMDS) or the ECS and Lambda credential endpoints for keys.
- **Role assumption.** `role_arn`, `source_profile` and `credential_process` in a profile are ignored.
- **The `~/.aws/config` file.** Only the credentials file is read. The region must come from `AWS_REGION`, `AWS_DEFAULT_REGION` or the program settings.
- **Unusual characters in the path.** FHIR resource types and ids use only letters, digits, `-` and `.`, and these sign correctly. A path segment with other characters is encoded once, as in the published AWS test vectors, while AWS documents a second round of encoding for services other than S3. Such a request may be refused.
