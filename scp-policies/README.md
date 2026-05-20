# Service Control Policies — preventive guardrails at AWS Organizations scope

SCPs are the strongest preventive control AWS offers. They deny API calls at the AWS Organizations layer regardless of the IAM policy granted in the member account. An IAM permission only takes effect if BOTH the IAM policy allows AND the applicable SCPs allow.

Use SCPs for the unconditional denies — the things you never want any IAM principal in the org to do, including root.

## Policies in this set

| File | Sid | What it prevents | CIS AWS v3 | NIST CSF v2 |
|---|---|---|---|---|
| [`01-deny-leave-organization.json`](./01-deny-leave-organization.json) | DenyLeaveOrg | Member accounts removing themselves from the organization | — | GV.RR-02 |
| [`02-deny-disable-security-services.json`](./02-deny-disable-security-services.json) | DenyDisableSecurityServices | Disabling GuardDuty, Security Hub, AWS Config, CloudTrail, Macie, Detective, Inspector | 3.x, 4.x | PR.PT-01, DE.CM-01 |
| [`03-deny-root-user-actions.json`](./03-deny-root-user-actions.json) | DenyRootUser | Any action initiated by the root user account (except global billing operations) | 1.13, 1.14 | PR.AC-01, PR.AC-04 |
| [`04-deny-region-restriction.json`](./04-deny-region-restriction.json) | DenyOutsideAllowedRegions | API calls in any region outside the approved list (data-residency control) | — | PR.DS-04, GV.OC-03 |
| [`05-require-imdsv2-ec2.json`](./05-require-imdsv2-ec2.json) | DenyIMDSv1Instances | EC2 RunInstances without IMDSv2 enforcement (HttpTokens=required) | 5.x | PR.AC-04, PR.IR-01 |
| [`06-deny-public-s3.json`](./06-deny-public-s3.json) | DenyPublicS3 | Setting S3 bucket policies / ACLs / public-access-block configurations that allow public access | 2.1.x | PR.DS-05, PR.AC-05 |
| [`07-deny-iam-user-creation.json`](./07-deny-iam-user-creation.json) | DenyIAMUsers | Creating long-lived IAM users (force IAM Identity Center / federated access) | 1.x | PR.AC-01 |
| [`08-deny-cloudtrail-modification.json`](./08-deny-cloudtrail-modification.json) | DenyCloudTrailModify | Stopping logging, deleting trails, or modifying trail configuration | 3.1, 3.2 | DE.CM-01, PR.PT-01 |
| [`09-deny-kms-key-destruction.json`](./09-deny-kms-key-destruction.json) | DenyKMSDestruction | Scheduling key deletion, disabling keys, deleting aliases (data-availability protection) | 3.8 | PR.DS-01, PR.DS-11 |

## Deployment

SCPs attach to AWS Organizations roots, OUs, or individual accounts. Recommended pattern:

```bash
# Create the policy
aws organizations create-policy \
  --type SERVICE_CONTROL_POLICY \
  --name "DenyDisableSecurityServices" \
  --description "Prevents disabling GuardDuty / SecurityHub / Config / CloudTrail / Macie / Detective / Inspector" \
  --content file://02-deny-disable-security-services.json

# Attach to an OU (or root)
aws organizations attach-policy \
  --policy-id p-xxxxxxxx \
  --target-id ou-xxxx-xxxxxxxx
```

For Terraform, use `aws_organizations_policy` + `aws_organizations_policy_attachment`. For CloudFormation, use `AWS::Organizations::Policy`.

## Sequencing

Do not attach all policies at once on day one. Sequence by risk and validate at each step:

1. **Day 1 — observability** — attach `01-deny-leave-organization`, `08-deny-cloudtrail-modification`. These don't break workloads; they protect the security telemetry.
2. **Day 7 — security service protection** — attach `02-deny-disable-security-services` after validating GuardDuty, Security Hub, Config, CloudTrail are properly enabled across all accounts.
3. **Day 14 — root and IMDS** — attach `03-deny-root-user-actions` and `05-require-imdsv2-ec2`. Communicate to teams before enforcement.
4. **Day 21 — data-plane denies** — attach `06-deny-public-s3` and `09-deny-kms-key-destruction` after auditing for legitimate public S3 use cases (most have CloudFront-fronted alternatives).
5. **Day 30 — IAM user elimination and region restriction** — attach `04-deny-region-restriction` and `07-deny-iam-user-creation` once IAM Identity Center is the established sign-in path.

## Testing

Test SCPs against a non-production OU first. The IAM Access Analyzer policy validator can validate JSON syntax but not semantic effect — semantic validation requires attaching to a test OU and exercising the actions.

`aws-vault` or assume-role from a developer workstation against a test account in the target OU is the practical validation loop.

## References

- AWS Organizations User Guide — Service Control Policies
- AWS Service Authorization Reference — for exact action strings
- CIS AWS Foundations Benchmark v3.0
- AWS Security Reference Architecture (SRA)
- NIST CSF v2 (NIST CSWP 29, February 2024)
