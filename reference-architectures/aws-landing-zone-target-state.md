# AWS Landing Zone — Zero Trust target-state architecture

## Scope, assumptions, in-and-out

**Scope.** A new or in-flight AWS landing zone for an enterprise migrating workloads to AWS under regulated-industry constraints. AWS Organizations as the foundation; AWS Control Tower or custom CDK-based landing zone build.

**Named actors.**
- *Workload owner* — application team deploying into a workload account
- *Platform team* — owns Organizations, OUs, networking, shared services, security tooling
- *SecOps* — owns Security Hub, GuardDuty, Macie, Inspector, IAM Access Analyzer, incident response
- *Cloud governance* — owns SCPs, Config conformance packs, compliance reporting
- *External users* — federated identities, B2B partners, customer-facing applications
- *Threat actor* — initial access via credential compromise, supply-chain compromise, public-S3 exposure

**Named assets.**
- Management account — Organizations root, billing, IAM Identity Center
- Security tooling account — Security Hub admin, GuardDuty admin, Config admin, Access Analyzer admin
- Log archive account — centralized CloudTrail, Config, VPC Flow Logs, ELB access logs
- Audit account — read-only access for audit and compliance review
- Production workload accounts — Prod OU, regulated-data resident
- Non-production workload accounts — Dev/Test/Staging OUs, no regulated data
- Network account — Transit Gateway, Direct Connect, central egress

**Threat assumptions.**
- Credential compromise is the highest-frequency initial access vector
- Public S3 bucket exposure is the highest-impact data-exfiltration vector
- IAM privilege escalation via misconfigured trust policies is the highest-impact lateral-movement vector
- Region drift (workloads spinning up outside approved regions) is the highest-frequency data-residency violation
- IMDSv1 + SSRF + IAM role on EC2 is a documented credential-theft chain

**Out of scope.** Endpoint controls on developer workstations, application-layer security testing (SAST/DAST), data classification tooling beyond Macie (e.g., third-party DLP platforms).

## Organization structure

```
Root
├── Security OU
│   ├── log-archive-account
│   ├── security-tooling-account
│   └── audit-account
├── Infrastructure OU
│   └── network-account
├── Workloads OU
│   ├── Prod OU
│   │   ├── prod-workload-1
│   │   └── prod-workload-2
│   └── Non-prod OU
│       ├── dev-workload-1
│       └── stage-workload-1
└── Sandbox OU
    └── sandbox-developer-N
```

SCPs from [`../scp-policies/`](../scp-policies) attach at OU level. Workloads OU gets the full preventive set; Sandbox OU gets a relaxed set scoped to a single non-regulated region.

## Architecture layers

### Identity layer — the control plane

- **No IAM users.** All human access via IAM Identity Center federated to corporate IdP (Entra ID, Okta).
- **Permission sets** define maximum permissions at the Identity Center layer.
- **Permissions boundaries** ([`../iam-guardrails/`](../iam-guardrails)) cap developer-self-service role creation.
- **IAM Access Analyzer** at org level continuously checks for external access. Findings flow to Security Hub.
- **Root credentials** locked down — MFA enabled, access keys absent, all root actions denied via SCP except billing.
- **Account password policy** enforced per [`../iam-guardrails/account-password-policy.yaml`](../iam-guardrails/account-password-policy.yaml) for any residual IAM users.

**Verification.** IAM Access Analyzer report shows zero EXTERNAL_ACCESS findings or all findings have documented business justification. Root-credential CloudWatch alarm triggers within 5 minutes of root API use.

### Network layer — segmentation and exposure control

- **Transit Gateway** in the network account routes between workload VPCs and shared services.
- **Central egress** via TGW to a security-inspection VPC running AWS Network Firewall.
- **No public IPs** on workload subnets except via ALB / NLB / CloudFront with WAF.
- **VPC endpoints** (Interface and Gateway) for AWS service traffic — S3, DynamoDB, KMS, Secrets Manager, ECR, CloudWatch Logs.
- **NSGs (Security Groups)** scoped to specific source security groups or PrefixLists, never `0.0.0.0/0` on management ports (enforced via Config Rule `vpc-sg-open-only-to-authorized-ports`).
- **VPC Flow Logs** to centralized log archive account at full-mode (`ALL`).

**Verification.** Config conformance pack reports `vpc-sg-open-only-to-authorized-ports` 100% compliant. No public ALB / NLB without WAF attached.

### Workload layer — secure deployment

- **All deployment via IaC.** Manual console changes restricted by SCP for production OU.
- **CI/CD via OIDC** federation to GitHub Actions or GitLab — short-lived role credentials, no long-lived deployment user.
- **Image scanning** via Inspector v2 for ECR, Lambda, EC2.
- **GuardDuty** enabled in every account with EKS Protection, S3 Protection, Malware Protection, RDS Protection plans.
- **Security Hub** standards enabled per [`../security-hub/enable-securityhub.yaml`](../security-hub/enable-securityhub.yaml).

**Verification.** Security Hub compliance score trajectory monitored monthly. >80% AWS Foundational Security Best Practices compliance required before workload promotion to production.

### Data layer — classification and encryption

- **S3 default encryption** with CMK (not SSE-S3) for regulated workloads.
- **EBS default encryption** with account-level CMK (enforced by Config Rule + SCP).
- **RDS encryption at rest** enforced (Config Rule `rds-storage-encrypted`).
- **CMK policies** follow patterns in [`../kms-baseline/`](../kms-baseline) — separated Key Admins and Key Users, explicit-deny on cross-account.
- **Macie** enabled in production accounts for sensitive-data discovery on S3.
- **DynamoDB encryption** with CMK for tables holding PII/PHI.

**Verification.** No findings of unencrypted EBS / RDS / S3. Macie sensitive-data findings reviewed weekly.

### Detection and response layer

- **GuardDuty** in every account, delegated admin in the security-tooling account.
- **Security Hub** aggregating from all member accounts to a single delegated admin.
- **Findings → JSM tickets** via the EventBridge → Lambda → JSM pattern in [`../guardduty-jsm/`](../guardduty-jsm) and [`../inspector-jsm/`](../inspector-jsm).
- **Tier-0 alarms** (root usage, break-glass usage) wired to Slack + email + on-call rotation.
- **Threat hunting** on a quarterly cadence using Athena against centralized CloudTrail logs in the log archive account.
- **Incident response playbook** tabletop-exercised twice yearly.

**Verification.** MTTD < 10 minutes for high-severity GuardDuty findings via the JSM integration. MTTR < 4 hours for credential-compromise patterns.

## Residual risk and compensating controls

- **Supply chain compromise of CI/CD pipelines.** Compensating: OIDC federation, branch protection, mandatory code review, dependency scanning.
- **Insider threat.** Compensating: CloudTrail centralized in a separate account that workload accounts cannot modify; quarterly access reviews; privileged session recording for tier-0 IAM Identity Center actions.
- **Zero-day exploits in AWS services.** Compensating: AWS Health Dashboard subscribed; bug-bounty signal monitoring; defense-in-depth via multiple control layers.
- **Cyber supply chain (third-party SaaS connected via cross-account roles).** Compensating: External ID required on every cross-account trust relationship; per-vendor role with least-privilege; quarterly access review of cross-account trust policies.

## References

- AWS Security Reference Architecture (SRA)
- AWS Well-Architected Framework — Security Pillar
- AWS Multi-Account Strategy whitepaper
- CIS AWS Foundations Benchmark v3.0
- NIST SP 800-207 — Zero Trust Architecture
