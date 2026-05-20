# AWS Security Hub — enablement template + custom insights

Security Hub is the aggregator. It pulls findings from GuardDuty, Inspector, Macie, IAM Access Analyzer, AWS Health, Firewall Manager, third-party partner integrations, and the regulatory-compliance standards. This chapter is the enablement layer and the tier-0 custom insights I deploy on top.

## Contents

- [`enable-securityhub.yaml`](./enable-securityhub.yaml) — CloudFormation template enabling Security Hub with AWS Foundational Security Best Practices, CIS AWS Foundations Benchmark v3, and NIST 800-53 Rev 5 standards. Configures finding aggregation across regions.
- [`custom-insights/`](./custom-insights) — JSON definitions for Security Hub custom insights surfacing the highest-priority exposure patterns (public resources, root credential usage, IAM access keys older than 90 days, EC2 instances missing IMDSv2)

## Deployment

```bash
aws cloudformation deploy \
  --template-file enable-securityhub.yaml \
  --stack-name securityhub-enable \
  --capabilities CAPABILITY_IAM
```

In the organization-delegated admin account, repeat for each member account or use AWS Organizations integration to onboard all accounts in one operation.

## Custom insights

Custom insights are saved finding queries that surface the patterns I want pinned at the top of the Security Hub dashboard. Each is a JSON file with finding filter criteria.

| Insight | Filter | Why pinned |
|---|---|---|
| Public-exposed resources | `ResourceType in [AwsS3Bucket, AwsRdsDbInstance, AwsElbLoadBalancer] AND Tag.PublicExposure = true` | Highest data-exfiltration-blast-radius finding category |
| Root credential usage in last 24h | `Title contains "root" AND CreatedAt > now-24h` | CIS 1.13 — root usage requires immediate review |
| IAM access keys older than 90 days | `Title contains "access key" AND ComplianceStatus = FAILED` | Long-lived static credentials are the highest-impact identity finding |
| EC2 instances without IMDSv2 | `ResourceType = AwsEc2Instance AND ComplianceStatus = FAILED AND GeneratorId contains "imdsv2"` | SSRF + credential-theft path |

## References

- AWS Security Hub User Guide
- AWS Foundational Security Best Practices v1.0.0
- CIS AWS Foundations Benchmark v3.0
- NIST SP 800-53 Rev 5 security controls
