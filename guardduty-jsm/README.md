# AWS GuardDuty → Jira Service Management

Automatically creates JSM tickets when GuardDuty detects security threats.

## Architecture

```
GuardDuty Finding (any severity)
        ↓ ~5 min
EventBridge Rule (source: aws.guardduty)
        ↓ instant
Lambda Function
        ↓ instant
JSM Ticket ✅
```

## Ticket Contents

```
Severity:          8.0 (HIGH)
Finding Type:      Backdoor:EC2/C&CActivity.B
Description:       EC2 instance communicating with known C&C server.
AWS Account:       123456789012
Region:            us-east-1
Finding ID:        abc-123

── Affected Resource ──
Resource Type:     EC2 Instance
Resource Name:     prod-web-server-01
Resource ID/ARN:   i-0abc123def456
Instance Type:     t3.large
AMI ID:            ami-0abc123

── Team Ownership ──
Team Owner:        platform-team
Team Group Email:  platform@yourcompany.com

AWS Console:       https://...guardduty link...
```

## Supported Resource Types

| GuardDuty Resource | Fields Extracted |
|-------------------|-----------------|
| EC2 Instance | Instance ID, Name tag, Instance type, AMI |
| S3 Bucket | Bucket name, ARN, bucket type |
| EKS Cluster | Cluster name, ARN |
| ECS Cluster | Cluster name, ARN |
| Lambda Function | Function name, ARN |
| IAM / Access Key | Username, Access Key ID |

## Severity Mapping

| GuardDuty Score | Label | JSM Priority |
|-----------------|-------|-------------|
| 9.0 – 10.0 | CRITICAL | Highest |
| 7.0 – 8.9 | HIGH | High |
| 4.0 – 6.9 | MEDIUM | Medium |
| 0.1 – 3.9 | LOW | Low |

## Setup

### 1. Store Atlassian API token in Secrets Manager
```bash
aws secretsmanager create-secret \
  --name guardduty/jsm-api-token \
  --secret-string "YOUR_ATLASSIAN_API_TOKEN"
```

### 2. Set Lambda environment variables

| Variable | Description |
|----------|-------------|
| `JSM_BASE_URL` | `https://yourorg.atlassian.net` |
| `JSM_PROJECT_KEY` | JSM project key e.g. `OPS` |
| `JSM_ISSUE_TYPE` | Issue type e.g. `[System] Incident` |
| `JSM_USER_EMAIL` | Atlassian account email |
| `JSM_SECRET_ID` | Secrets Manager secret name |

### 3. Deploy
```bash
bash deploy-cli.sh
```

### 4. Test
```bash
aws guardduty create-sample-findings \
  --detector-id $(aws guardduty list-detectors --region us-east-1 --query 'DetectorIds[0]' --output text) \
  --finding-types "Backdoor:EC2/C&CActivity.B" \
  --region us-east-1
```

Wait ~5 minutes and check your JSM project for a new ticket.
