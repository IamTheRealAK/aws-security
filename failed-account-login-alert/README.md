# Failed Account Login Alert

Detects AWS Console failed login attempts via CloudTrail and sends alerts to **Slack** and **Email (SES)**.

## Architecture

```
CloudTrail → CloudWatch Logs → Lambda → Slack + Email Alert ✅
```

## Alert Contains

- Username that failed to login
- IP Address
- Action & Service
- Time of attempt
- Event ID
- AWS Region

## Lambda Environment Variables

| Variable | Description |
|----------|-------------|
| `SLACK_WEBHOOK_URL` | Slack incoming webhook URL |
| `SES_SOURCE_EMAIL` | Verified SES sender email e.g. `noreply@yourcompany.com` |
| `SES_DESTINATION_EMAIL` | Alert recipient e.g. `security@yourcompany.com` |

## Setup

### 1. Create CloudWatch Log subscription filter
Point your CloudTrail CloudWatch log group to this Lambda function.

### 2. Set Lambda environment variables
```bash
aws lambda update-function-configuration \
  --function-name failedLoginFunction \
  --environment "Variables={
    SLACK_WEBHOOK_URL=https://hooks.slack.com/services/xxx/yyy/zzz,
    SES_SOURCE_EMAIL=noreply@yourcompany.com,
    SES_DESTINATION_EMAIL=security@yourcompany.com
  }"
```

### 3. Verify SES email addresses
Both source and destination emails must be verified in AWS SES.
