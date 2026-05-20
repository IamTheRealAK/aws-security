# IAM guardrails — identity layer hardening

IAM is the control plane for every AWS service. The patterns in this chapter are the identity-layer guardrails I deploy alongside the SCP layer to cap blast radius for delegated access.

## Contents

| File | What it deploys |
|---|---|
| [`enable-access-analyzer.yaml`](./enable-access-analyzer.yaml) | CloudFormation enabling IAM Access Analyzer at organization scope; finding type `EXTERNAL_ACCESS` enabled by default |
| [`account-password-policy.yaml`](./account-password-policy.yaml) | CloudFormation setting the IAM password policy — 14-char minimum, MFA required, 90-day rotation, 24-password history (matches CIS AWS v3 §1.5–1.11) |
| [`root-credential-alarm.yaml`](./root-credential-alarm.yaml) | CloudWatch alarm on root credential usage via CloudTrail metric filter, alerts to SNS topic (matches CIS AWS v3 §1.13, 4.3) |
| [`permissions-boundary-developer.json`](./permissions-boundary-developer.json) | Sample permissions boundary for a developer self-service role — full app-service access, denies all IAM mutation outside the boundary scope |
| [`permissions-boundary-data-engineer.json`](./permissions-boundary-data-engineer.json) | Sample permissions boundary for a data-engineer self-service role — Glue / Athena / Lake Formation / S3 data-lake scope, no IAM mutation |
| [`permissions-boundary-readonly.json`](./permissions-boundary-readonly.json) | Read-only baseline boundary for analyst personas |

## Operating principles

1. **No long-lived IAM users.** Force IAM Identity Center (formerly AWS SSO) or external-IdP federation. Enforced by SCP `07-deny-iam-user-creation` in [`../scp-policies/`](../scp-policies).
2. **Permissions boundaries are the developer-self-service contract.** Developers can create roles, but only within the boundary. Boundary defines the maximum, not the minimum.
3. **Access Analyzer continuously checks for unintended external access.** Findings flow into Security Hub. Tier-0 finding: a resource policy granting access to an account outside the org.
4. **Root credentials = break-glass only.** SCP `03-deny-root-user-actions` denies all root actions. Root MFA enabled, root access keys absent (CIS 1.4, IAM Config Rule).
5. **Password policy enforced at the account, not at the IdP.** Even with federation, account-level password policy applies to any remaining IAM users.

## References

- AWS IAM User Guide — Permissions Boundaries
- AWS IAM Access Analyzer documentation
- CIS AWS Foundations Benchmark v3.0 §1 (Identity and Access Management)
- NIST CSF v2 PR.AC family (Identity, Authentication, and Access Control)
