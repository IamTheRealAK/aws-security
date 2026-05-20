# KMS baseline — customer-managed key policy patterns

CMK key policies are the access-control surface for every encryption operation in AWS. The pattern most teams default to — `kms:*` with a wildcard principal scoped only by `aws:PrincipalAccount` — is over-permissive. This chapter is the patterns I use instead.

## Contents

| File | Pattern |
|---|---|
| [`key-policy-application-data.json`](./key-policy-application-data.json) | Application data encryption — separate Key Admins (root + named admin role) from Key Users (application execution role). Explicit deny on cross-account access. |
| [`key-policy-cross-account-share.json`](./key-policy-cross-account-share.json) | Cross-account data sharing — grant a specific external account explicit decrypt access via condition keys (`aws:PrincipalOrgID`, `aws:SourceArn`). |
| [`key-policy-service-encrypted-only.json`](./key-policy-service-encrypted-only.json) | Service-encryption-only key — used by an AWS service (e.g., S3, RDS) on behalf of the account; no human-principal access path. |
| [`key-policy-audit-only.json`](./key-policy-audit-only.json) | Audit-only key — used for tamper-evident logging encryption where only the logging service writes and a SIEM-side audit role reads. |

## Operating principles

1. **Separation of Key Admins and Key Users.** Key Admins manage the key (rotate, schedule deletion, modify policy). Key Users perform cryptographic operations (encrypt, decrypt, generate-data-key). Never the same principal.
2. **Cross-account via grants, not sharing the key policy.** AWS KMS grants are the right primitive for delegating short-lived cryptographic permissions to an external principal. Editing the key policy to allow another account is the wrong default.
3. **`aws:PrincipalOrgID` and `aws:SourceArn` are the condition keys that matter.** Restrict cross-account access to known orgs and known source resources, not just to account IDs.
4. **Explicit deny beats explicit allow.** Use `Deny` with `aws:PrincipalArn` not-equals patterns to lock down sensitive keys against accidental policy expansion.
5. **Rotate annually, audit policy quarterly.** Automatic rotation enabled (`kms:EnableKeyRotation`). Manual policy review on a quarterly cadence to catch drift from the baseline pattern.

## References

- AWS KMS Developer Guide — Key policies
- AWS KMS Best Practices whitepaper
- CIS AWS Foundations Benchmark v3.0 §3.8 (KMS key rotation), §3.9 (CMK rotation enabled)
- NIST CSF v2 PR.DS-01 (data-at-rest protected), PR.DS-02 (data-in-transit protected)
