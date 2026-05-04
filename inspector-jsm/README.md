# AWS Inspector → Jira Service Management

Automatically creates JSM tickets when AWS Inspector v2 detects vulnerabilities.

## Architecture

```
Inspector Finding (any severity)
        ↓ ~5 min
EventBridge Rule (source: aws.inspector2)
        ↓ instant
Lambda Function
        ↓ instant
JSM Ticket ✅
```

## Ticket Contents

```
Severity:          HIGH
Finding Type:      PACKAGE_VULNERABILITY
Description:       Remote code execution in openssl < 3.0.13
AWS Account:       123456789012
Region:            us-east-1
Inspector Score:   8.5

── Vulnerability Details ──
CVE ID:            CVE-2024-1234
CVSS Score:        8.5
Source:            NVD
Vulnerable Pkgs:   openssl 3.0.12

── Affected Resource ──
Resource Type:     EC2 Instance
Resource Name:     prod-api-server
Resource ID/ARN:   i-0abc123def456
Instance Type:     t3.large

── Team Ownership ──
Team Owner:        platform-team
Team Group Email:  platform@yourcompany.com

AWS Console:       https://...inspector link...
```

## Supported Resource Types

| Inspector Resource | Fields Extracted |
|-------------------|-----------------|
| EC2 Instance | Instance ID, Name tag, Instance type, AMI, Platform |
| ECR Container Image | Repository name, image tags, digest |
| Lambda Function | Function name, ARN, runtime, version |

## Severity Mapping

| Inspector Severity | JSM Priority |
|-------------------|-------------|
| CRITICAL | Highest |
| HIGH | High |
| MEDIUM | Medium |
| LOW | Low |
| INFORMATIONAL | Lowest |

## Setup

### 1. Store Atlassian API token in Secrets Manager

> If you already set this up for GuardDuty, skip this step — the same secret is reused.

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
aws lambda invoke \
  --function-name inspector-to-jsm \
  --region us-east-1 \
  --payload '{"detail":{"severity":"HIGH","title":"CVE-2024-1234 - RCE in openssl","type":"PACKAGE_VULNERABILITY","awsAccountId":"123456789012","region":"us-east-1","findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/test-001","status":"ACTIVE","firstObservedAt":"2026-01-01T00:00:00Z","inspectorScore":8.5,"packageVulnerabilityDetails":{"vulnerabilityId":"CVE-2024-1234","cvss":[{"baseScore":8.5}],"vulnerablePackages":[{"name":"openssl","version":"3.0.12"}]},"resources":[{"id":"i-0abc123def456","type":"AWS_EC2_INSTANCE","tags":{"Name":"prod-api-server","team_owner":"platform-team","team_group_email":"platform@yourcompany.com"},"details":{"awsEc2Instance":{"type":"t3.large","imageId":"ami-0abc123","platform":"AMAZON_LINUX_2"}}}]}}' \
  --cli-binary-format raw-in-base64-out \
  response.json && cat response.json
```
