#!/bin/bash
# ============================================================
# GuardDuty → JSM Lambda: Full CLI Deploy Script
# Run: bash deploy-cli.sh
# ============================================================
set -euo pipefail

# ── Set your values here ─────────────────────────────────────
AWS_REGION="us-east-1"                     # Change to your AWS region
ACCOUNT_ID="YOUR_AWS_ACCOUNT_ID"           # Change to your AWS account ID
LAMBDA_NAME="guardduty-to-jsm"
ROLE_NAME="guardduty-jsm-lambda-role"
RULE_NAME="guardduty-high-critical-findings"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "==> AWS Account: $ACCOUNT_ID | Region: $AWS_REGION"

# ── Step 1: Create IAM Role ───────────────────────────────────
echo ""
echo "==> Step 1: Creating IAM Role..."
aws iam create-role \
  --role-name $ROLE_NAME \
  --assume-role-policy-document '{
    "Version": "2012-10-17",
    "Statement": [{
      "Effect": "Allow",
      "Principal": { "Service": "lambda.amazonaws.com" },
      "Action": "sts:AssumeRole"
    }]
  }' \
  --region $AWS_REGION

# ── Step 2: Attach basic Lambda execution policy ──────────────
echo ""
echo "==> Step 2: Attaching Lambda execution policy..."
aws iam attach-role-policy \
  --role-name $ROLE_NAME \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole

# ── Step 3: Add Secrets Manager permission ────────────────────
echo ""
echo "==> Step 3: Adding Secrets Manager permissions..."
aws iam put-role-policy \
  --role-name $ROLE_NAME \
  --policy-name AllowSecretsManagerAccess \
  --policy-document "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [{
      \"Effect\": \"Allow\",
      \"Action\": [\"secretsmanager:GetSecretValue\"],
      \"Resource\": \"arn:aws:secretsmanager:${AWS_REGION}:${ACCOUNT_ID}:secret:guardduty/jsm-api-token*\"
    }]
  }"

# Wait for role to propagate
echo "==> Waiting 10s for IAM role to propagate..."
sleep 10

# ── Step 4: Package Lambda ────────────────────────────────────
echo ""
echo "==> Step 4: Packaging Lambda..."
cd "$SCRIPT_DIR"
zip -j lambda.zip lambda_function.py

# ── Step 5: Create Lambda Function ───────────────────────────
echo ""
echo "==> Step 5: Creating Lambda function..."
aws lambda create-function \
  --function-name $LAMBDA_NAME \
  --zip-file fileb://lambda.zip \
  --handler lambda_function.lambda_handler \
  --runtime python3.12 \
  --role arn:aws:iam::${ACCOUNT_ID}:role/${ROLE_NAME} \
  --timeout 30 \
  --memory-size 128 \
  --region $AWS_REGION

# ── Step 6: Create EventBridge Rule (catches ALL severities) ─────────────
# NOTE: No severity filter — catches LOW, MEDIUM, HIGH, and CRITICAL
echo ""
echo "==> Step 6: Creating EventBridge rule (all severities)..."
aws events put-rule \
  --name $RULE_NAME \
  --description "All GuardDuty findings - LOW, MEDIUM, HIGH, CRITICAL" \
  --event-pattern '{
    "source": ["aws.guardduty"],
    "detail-type": ["GuardDuty Finding"]
  }' \
  --state ENABLED \
  --region $AWS_REGION

# ── Step 7: Allow EventBridge to invoke Lambda ────────────────
echo ""
echo "==> Step 7: Granting EventBridge permission to invoke Lambda..."
aws lambda add-permission \
  --function-name $LAMBDA_NAME \
  --statement-id AllowEventBridgeInvoke \
  --action lambda:InvokeFunction \
  --principal events.amazonaws.com \
  --source-arn arn:aws:events:${AWS_REGION}:${ACCOUNT_ID}:rule/${RULE_NAME} \
  --region $AWS_REGION

# ── Step 8: Add Lambda as EventBridge target ──────────────────
echo ""
echo "==> Step 8: Adding Lambda as EventBridge target..."
aws events put-targets \
  --rule $RULE_NAME \
  --targets "Id=GuardDutyToJSM,Arn=arn:aws:lambda:${AWS_REGION}:${ACCOUNT_ID}:function:${LAMBDA_NAME}" \
  --region $AWS_REGION

# ── Done ──────────────────────────────────────────────────────
echo ""
echo "=============================================="
echo "✅ Deployment complete!"
echo "Lambda:      $LAMBDA_NAME"
echo "EventBridge: $RULE_NAME"
echo "Region:      $AWS_REGION"
echo "Account:     $ACCOUNT_ID"
echo "=============================================="
