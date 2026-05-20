# AWS Config Rules — detective controls as a conformance pack

AWS Config Rules are the detective layer. Where SCPs prevent at the API call, Config evaluates resource configuration on a recurring or change-driven basis and flags non-compliance. Findings flow into Security Hub for unified posture reporting.

This chapter is a conformance pack — a curated set of Config Rules deployed together as one CloudFormation stack across an organization, scoped to the controls that matter for a regulated-industry baseline.

## Contents

- [`conformance-pack-zerotrust-baseline.yaml`](./conformance-pack-zerotrust-baseline.yaml) — single deploy-once CloudFormation template covering 20 managed Config Rules across S3, EC2, RDS, EBS, IAM, CloudTrail, VPC, EKS, and security-service enablement
- [`rules-mapping.md`](./rules-mapping.md) — control-mapping table per rule

## Deployment

Single-account:

```bash
aws configservice put-conformance-pack \
  --conformance-pack-name "zerotrust-baseline" \
  --template-body file://conformance-pack-zerotrust-baseline.yaml \
  --delivery-s3-bucket <conformance-pack-delivery-bucket>
```

Organization-wide (delegate Config to a security-tooling account first):

```bash
aws configservice put-organization-conformance-pack \
  --organization-conformance-pack-name "zerotrust-baseline" \
  --template-body file://conformance-pack-zerotrust-baseline.yaml \
  --delivery-s3-bucket <conformance-pack-delivery-bucket>
```

## Operating principles

1. **Detective is not a substitute for preventive.** Config tells you a public S3 bucket exists. An SCP prevents the public bucket from being created. Run both.
2. **Findings flow into Security Hub, not into Slack.** Security Hub is the aggregator. Slack and JSM are the downstream of Security Hub — see [`../guardduty-jsm/`](../guardduty-jsm) for the pattern that surfaces these to teams.
3. **Remediation, not noise.** Every Config Rule should map to an owned remediation path. The [AWS Systems Manager Automation document library](https://docs.aws.amazon.com/systems-manager-automation-runbooks/latest/userguide/automation-runbook-reference.html) provides remediation runbooks for most managed rules — wire them up via Config Remediation Actions where the rule is auto-remediable.

## References

- AWS Config Managed Rules reference
- AWS Config Conformance Packs sample-templates repository
- CIS AWS Foundations Benchmark v3.0
- NIST SP 800-53 Rev 5 — operational and protective control families
