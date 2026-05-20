# aws-security

Practitioner-led reference patterns for securing AWS environments — preventive guardrails via Service Control Policies, detective controls via AWS Config and Security Hub, IAM hardening, KMS key-policy baselines, target-state landing-zone references, and production integrations that turn AWS security findings into actionable JSM tickets.

Patterns are pulled from real client engagements (Fortune 500, financial services, healthcare, life sciences) and refactored for public reference. Each chapter is independently usable.

## Preventive & Detective Guardrails

| Chapter | What it covers |
|---|---|
| [`scp-policies/`](./scp-policies) | Service Control Policies for AWS Organizations — preventive controls at OU and account level (deny region drift, deny root credential use, deny disabling security services, deny public S3, deny IMDSv1, deny leave-org) |
| [`config-rules/`](./config-rules) | AWS Config Rules — detective controls authored as a CloudFormation conformance pack covering S3, EC2, RDS, EBS, IAM, CloudTrail, GuardDuty, Security Hub, EKS |
| [`security-hub/`](./security-hub) | Security Hub enablement template covering AWS Foundational Security Best Practices + CIS AWS Foundations Benchmark + NIST 800-53 standards; custom insights for tier-0 exposure |
| [`iam-guardrails/`](./iam-guardrails) | IAM Access Analyzer enablement, permissions boundaries for developer / data-engineer / read-only personas, account password policy, root-credential alarms |
| [`kms-baseline/`](./kms-baseline) | Customer-managed key (CMK) policy patterns — service-specific key policies with least-privilege grants and explicit deny for unauthorized principals |
| [`reference-architectures/`](./reference-architectures) | Target-state architectures — AWS landing zone aligned to Security Reference Architecture (SRA) and the Well-Architected Security Pillar |

## AWS Security → JSM Integrations

Production-grade integrations that turn AWS security findings into actionable Jira Service Management (JSM) tickets.

| Integration | Source | Destination |
|---|---|---|
| [GuardDuty → JSM](./guardduty-jsm/) | AWS GuardDuty | JSM Ticket |
| [Inspector → JSM](./inspector-jsm/) | AWS Inspector v2 | JSM Ticket |
| [Failed Account Login Alert](./failed-account-login-alert/) | CloudTrail / CloudWatch | Slack + Email |
| [BreakGlass Account Alert](./breakglass-account-alert/) | CloudTrail / CloudWatch | Slack + Email |

**Integration architecture:**

```
AWS Security Finding (GuardDuty / Inspector)
        ↓ ~5 min
Amazon EventBridge Rule
        ↓ instant
AWS Lambda Function
        ↓ instant
Jira Service Management Ticket ✅

CloudTrail → CloudWatch Logs
        ↓ instant
AWS Lambda Function
        ↓ instant
Slack + Email Alert ✅
```

**Ticket contents:** severity (CRITICAL / HIGH / MEDIUM / LOW), affected resource, team ownership (via `team_owner` and `team_group_email` resource tags), smart labels (`AWS-GuardDuty` / `AWS-Inspector` + severity + team), and a direct console link.

**Prerequisites:** GuardDuty and/or Inspector v2 enabled, JSM project, Atlassian API token in AWS Secrets Manager.

**Tagging convention** — for team-ownership routing:

```
team_owner        = platform-team
team_group_email  = platform@yourcompany.com
```

Supported resources: EC2, S3, EKS, ECS, Lambda, ECR.

## Operating principles

These are the rules I hold to in delivery. They show up in every artifact in this repo.

1. **Preventive at the boundary, detective inside.** SCPs are the strongest preventive control AWS offers — they block the API call regardless of IAM permissions. Use them for the unconditional denies. Reserve Config and Security Hub for the conditional and the contextual.
2. **Risk in dollars, not posture scores.** A Security Hub compliance score is a process metric. A loss exceedance curve is a risk metric. CISOs and CFOs allocate capital against the second.
3. **Identity is the control plane.** AWS IAM is the front door for every AWS service. Eliminate IAM users in favor of IAM Identity Center / federated access. Permissions boundaries cap blast radius for developer-self-service patterns.
4. **Encryption posture is non-optional in regulated workloads.** S3, EBS, RDS, EFS, FSx — encryption at rest with CMK is the floor. Cross-account access via key grants, not key sharing.
5. **Findings end in tickets, tickets end in remediation.** A GuardDuty finding that doesn't open a ticket is noise. A ticket that doesn't close with remediation evidence is theater. The JSM integrations in this repo are the bridge.

## Frameworks referenced

NIST CSF v2 · NIST SP 800-53 Rev 5 · NIST SP 800-207 (Zero Trust) · NIST AI RMF · ISO/IEC 27001 · CSA Cloud Controls Matrix · CIS AWS Foundations Benchmark v3.0 · AWS Foundational Security Best Practices · AWS Security Reference Architecture (SRA) · AWS Well-Architected Framework — Security Pillar · HIPAA · HITRUST · PCI DSS · FedRAMP · CMMC · GDPR

## License

MIT — see [`LICENSE`](./LICENSE). Use freely. Attribution appreciated but not required.

## Contact

AK | Cloud Security and Cybersecurity Advisory
GitHub: [@IamTheRealAK](https://github.com/IamTheRealAK)
