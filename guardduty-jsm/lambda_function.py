import json
import urllib.request
import urllib.error
import base64
import boto3
from datetime import datetime

# ── Config (set these as Lambda environment variables) ────────────────────────
JSM_BASE_URL    = os.environ["JSM_BASE_URL"]      # e.g. https://yourorg.atlassian.net
JSM_PROJECT_KEY = os.environ["JSM_PROJECT_KEY"]   # e.g. AWS
JSM_ISSUE_TYPE  = os.environ.get("JSM_ISSUE_TYPE", "[System] Incident")
JSM_USER_EMAIL  = os.environ["JSM_USER_EMAIL"]    # Atlassian account email
SECRET_ID       = os.environ.get("JSM_SECRET_ID", "guardduty/jsm-api-token")

import os

# Fetch API token once per Lambda container (cached across warm invocations)
_sm = boto3.client("secretsmanager")
JSM_API_TOKEN = _sm.get_secret_value(SecretId=SECRET_ID)["SecretString"]

# ── Severity helpers ──────────────────────────────────────────────────────────
def get_severity_label(score: float) -> str:
    """Human-readable severity label from GuardDuty numeric score."""
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    else:
        return "LOW"

def get_jsm_priority(score: float) -> str:
    """Map GuardDuty severity to standard JSM priority names."""
    if score >= 9.0:
        return "Highest"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    else:
        return "Low"

# ── Resource details extraction ───────────────────────────────────────────────
def extract_resource_details(finding: dict) -> dict:
    """
    Extract affected resource identifiers and tags from a GuardDuty finding.
    Supports: EC2, S3, EKS, ECS, Lambda, IAM.
    """
    resource      = finding.get("resource", {})
    resource_type = resource.get("resourceType", "Unknown")
    raw_tags      = []
    details       = {}

    # EC2 Instance
    instance = resource.get("instanceDetails", {})
    if instance:
        name_tag = next(
            (t.get("value") for t in instance.get("tags", []) if t.get("key") == "Name"), "N/A"
        )
        details = {
            "resource_type": "EC2 Instance",
            "resource_id":   instance.get("instanceId", "N/A"),
            "resource_name": name_tag,
            "instance_type": instance.get("instanceType", "N/A"),
            "image_id":      instance.get("imageId", "N/A"),
        }
        raw_tags.extend(instance.get("tags", []))

    # S3 Bucket
    s3_buckets = resource.get("s3BucketDetails", [])
    if s3_buckets:
        bucket = s3_buckets[0]
        details = {
            "resource_type": "S3 Bucket",
            "resource_id":   bucket.get("arn", "N/A"),
            "resource_name": bucket.get("name", "N/A"),
            "bucket_type":   bucket.get("type", "N/A"),
        }
        for b in s3_buckets:
            raw_tags.extend(b.get("tags", []))

    # EKS Cluster
    eks = resource.get("eksClusterDetails", {})
    if eks:
        details = {
            "resource_type": "EKS Cluster",
            "resource_id":   eks.get("arn", "N/A"),
            "resource_name": eks.get("name", "N/A"),
        }
        raw_tags.extend(eks.get("tags", []))

    # ECS Cluster
    ecs = resource.get("ecsClusterDetails", {})
    if ecs:
        details = {
            "resource_type": "ECS Cluster",
            "resource_id":   ecs.get("arn", "N/A"),
            "resource_name": ecs.get("name", "N/A"),
        }
        raw_tags.extend(ecs.get("tags", []))

    # Lambda Function
    lmb = resource.get("lambdaDetails", {})
    if lmb:
        details = {
            "resource_type": "Lambda Function",
            "resource_id":   lmb.get("functionArn", "N/A"),
            "resource_name": lmb.get("functionName", "N/A"),
        }
        raw_tags.extend(lmb.get("tags", []))

    # IAM Access Key / User
    access_key = resource.get("accessKeyDetails", {})
    if access_key:
        details = {
            "resource_type": "IAM User / Access Key",
            "resource_id":   access_key.get("accessKeyId", "N/A"),
            "resource_name": access_key.get("userName", "N/A"),
        }

    details["tags"] = {t.get("key", ""): t.get("value", "") for t in raw_tags if t.get("key")}

    if not details:
        details = {
            "resource_type": resource_type,
            "resource_id":   "N/A",
            "resource_name": "N/A",
            "tags":          {},
        }

    return details

def sanitize_label(value: str) -> str:
    """Jira labels cannot contain spaces — replace with hyphens."""
    return value.strip().replace(" ", "-").replace("@", "-at-").replace("/", "-")

def build_labels(severity_score: float, tags: dict) -> list:
    labels = ["AWS-GuardDuty", get_severity_label(severity_score)]

    team_owner = tags.get("team_owner", "")
    if team_owner:
        labels.append(sanitize_label(team_owner))

    team_email = tags.get("team_group_email", "")
    if team_email:
        labels.append(sanitize_label(team_email))

    return labels

# ── Atlassian Document Format (ADF) builder ───────────────────────────────────
def adf_text(text: str) -> dict:
    return {"type": "text", "text": str(text)}

def adf_bold(text: str) -> dict:
    return {"type": "text", "text": str(text), "marks": [{"type": "strong"}]}

def adf_paragraph(*nodes) -> dict:
    return {"type": "paragraph", "content": list(nodes)}

def build_adf_description(finding: dict, severity_label: str, aws_console_url: str, resource: dict) -> dict:
    severity_num  = finding.get("severity", 0)
    finding_type  = finding.get("type", "N/A")
    region        = finding.get("region", "N/A")
    account_id    = finding.get("accountId", "N/A")
    finding_id    = finding.get("id", "N/A")
    description   = finding.get("description", "No description provided.")
    updated_at    = finding.get("updatedAt", datetime.utcnow().isoformat())
    tags          = resource.get("tags", {})
    team_owner    = tags.get("team_owner", "N/A")
    team_email    = tags.get("team_group_email", "N/A")
    resource_type = resource.get("resource_type", "N/A")
    resource_id   = resource.get("resource_id", "N/A")
    resource_name = resource.get("resource_name", "N/A")

    content = [
        adf_paragraph(adf_bold("Severity: "),          adf_text(f"{severity_num} ({severity_label})")),
        adf_paragraph(adf_bold("Finding Type: "),      adf_text(finding_type)),
        adf_paragraph(adf_bold("Description: "),       adf_text(description)),
        adf_paragraph(adf_bold("AWS Account: "),       adf_text(account_id)),
        adf_paragraph(adf_bold("Region: "),            adf_text(region)),
        adf_paragraph(adf_bold("Finding ID: "),        adf_text(finding_id)),
        adf_paragraph(adf_bold("Updated At: "),        adf_text(updated_at)),
        adf_paragraph(adf_bold("── Affected Resource ──")),
        adf_paragraph(adf_bold("Resource Type: "),     adf_text(resource_type)),
        adf_paragraph(adf_bold("Resource Name: "),     adf_text(resource_name)),
        adf_paragraph(adf_bold("Resource ID / ARN: "), adf_text(resource_id)),
    ]

    if resource.get("instance_type"):
        content.append(adf_paragraph(adf_bold("Instance Type: "), adf_text(resource["instance_type"])))
    if resource.get("image_id"):
        content.append(adf_paragraph(adf_bold("AMI ID: "),        adf_text(resource["image_id"])))
    if resource.get("bucket_type"):
        content.append(adf_paragraph(adf_bold("Bucket Type: "),   adf_text(resource["bucket_type"])))

    content += [
        adf_paragraph(adf_bold("── Team Ownership ──")),
        adf_paragraph(adf_bold("Team Owner: "),        adf_text(team_owner)),
        adf_paragraph(adf_bold("Team Group Email: "),  adf_text(team_email)),
        adf_paragraph(adf_bold("AWS Console: "),       adf_text(aws_console_url)),
    ]

    return {"type": "doc", "version": 1, "content": content}

# ── Build JSM ticket payload ──────────────────────────────────────────────────
def build_jsm_payload(finding: dict) -> dict:
    severity_num   = finding.get("severity", 0)
    severity_label = get_severity_label(severity_num)
    title          = finding.get("title", "Unknown GuardDuty Finding")
    region         = finding.get("region", "N/A")
    account_id     = finding.get("accountId", "N/A")
    finding_id     = finding.get("id", "N/A")

    aws_console_url = (
        f"https://{region}.console.aws.amazon.com/guardduty/home"
        f"?region={region}#/findings?macros=current&fId={finding_id}"
    )

    resource = extract_resource_details(finding)
    tags     = resource.get("tags", {})
    labels   = build_labels(severity_num, tags)

    resource_name = resource.get("resource_name", "")
    resource_type = resource.get("resource_type", "")
    resource_info = f" | {resource_type}: {resource_name}" if resource_name not in ("N/A", "") else ""
    summary = f"[GuardDuty {severity_label}] {title} | {account_id} | {region}{resource_info}"

    return {
        "fields": {
            "project":     {"key": JSM_PROJECT_KEY},
            "summary":     summary[:255],
            "description": build_adf_description(finding, severity_label, aws_console_url, resource),
            "issuetype":   {"name": JSM_ISSUE_TYPE},
            "priority":    {"name": get_jsm_priority(severity_num)},
            "labels":      labels,
        }
    }

# ── Call JSM REST API ─────────────────────────────────────────────────────────
def create_jsm_ticket(payload: dict) -> dict:
    url = f"{JSM_BASE_URL}/rest/api/3/issue"
    credentials = base64.b64encode(
        f"{JSM_USER_EMAIL}:{JSM_API_TOKEN}".encode()
    ).decode()

    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={
            "Authorization": f"Basic {credentials}",
            "Content-Type":  "application/json",
            "Accept":        "application/json",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        error_body = e.read().decode("utf-8")
        print(f"JSM API error {e.code}: {error_body}")
        raise

# ── Lambda handler ────────────────────────────────────────────────────────────
def lambda_handler(event, context):
    print(f"Received event: {json.dumps(event)}")

    finding = event.get("detail", {})

    if not finding:
        print("No finding detail found in event, skipping.")
        return {"statusCode": 200, "body": "No finding detail, skipped."}

    payload    = build_jsm_payload(finding)
    result     = create_jsm_ticket(payload)
    ticket_key = result.get("key", "unknown")

    print(f"Created JSM ticket: {ticket_key}")
    return {"statusCode": 200, "body": f"Created ticket {ticket_key}"}
