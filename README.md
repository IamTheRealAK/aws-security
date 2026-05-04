# AWS Security → Jira Service Management

Automatically create Jira Service Management (JSM) tickets and send alerts from AWS security findings.

## Integrations

| Integration | Source | Destination |
|-------------|--------|-------------|
| [GuardDuty → JSM](./guardduty-jsm/) | AWS GuardDuty | JSM Ticket |
| [Inspector → JSM](./inspector-jsm/) | AWS Inspector v2 | JSM Ticket |
| [Failed Account Login Alert](./failed-account-login-alert/) | CloudTrail / CloudWatch | Slack + Email |
| [BreakGlass Account Alert](./breakglass-account-alert/) | CloudTrail / CloudWatch | Slack + Email |

## Architecture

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

## What Each Ticket Includes

- **Severity** — CRITICAL / HIGH / MEDIUM / LOW
- **Affected Resource** — EC2 instance ID, S3 bucket name, ECR image, Lambda, etc.
- **Team Ownership** — reads `team_owner` and `team_group_email` tags from the affected resource
- **Smart Labels** — `AWS-GuardDuty` or `AWS-Inspector`, severity level, team name
- **Direct AWS Console link** — jump straight to the finding

## Prerequisites

- AWS GuardDuty and/or AWS Inspector v2 enabled
- Jira Service Management project
- Atlassian API token stored in AWS Secrets Manager

## Setup

See individual integration READMEs:
- [GuardDuty → JSM Setup](./guardduty-jsm/README.md)
- [Inspector → JSM Setup](./inspector-jsm/README.md)
- [Failed Account Login Alert Setup](./failed-account-login-alert/README.md)
- [BreakGlass Account Alert Setup](./breakglass-account-alert/README.md)

## Tagging Convention

For full team ownership visibility, tag your AWS resources:

```
team_owner        = platform-team
team_group_email  = platform@yourcompany.com
```

Supported resources: EC2, S3, EKS, ECS, Lambda, ECR
