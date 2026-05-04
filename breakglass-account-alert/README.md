# BreakGlass Account Alert

Detects when a breakglass IAM user logs into the AWS Console via CloudTrail and immediately sends alerts to **Slack** and **Email (SES)**.

Breakglass accounts are emergency access accounts (prefixed with `breakglass_`) that should only be used in critical situations. Any login triggers an immediate high-priority alert.

## Architecture

```
CloudTrail → CloudWatch Logs → Lambda → Slack + Email Alert ✅
```

## Alert Contains

- Username (breakglass account name)
- Full IAM ARN
- IP Address
- Action & Service
- Time of login
- Event ID
- AWS Region

## Lambda Environment Variables

| Variable | Description |
|----------|-------------|
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL |
| `SES_SOURCE_EMAIL` | Verified SES sender email e.g. `noreply@yourcompany.com` |
| `SES_DESTINATION_EMAIL` | Alert recipient e.g. `security@yourcompany.com` |

## Setup

### 1. Name your breakglass IAM users with the prefix
```
breakglass_admin
breakglass_readonly
```

### 2. Create CloudWatch Log subscription filter
Point your CloudTrail CloudWatch log group to this Lambda function.

### 3. Set Lambda environment variables
```bash
aws lambda update-function-configuration \
  --function-name BreakGlassFilter \
  --environment "Variables={
    SLACK_WEBHOOK_URL=https://hooks.slack.com/services/xxx/yyy/zzz,
    SES_SOURCE_EMAIL=noreply@yourcompany.com,
    SES_DESTINATION_EMAIL=security@yourcompany.com
  }"
```

### 4. Verify SES email addresses
Both source and destination emails must be verified in AWS SES.
