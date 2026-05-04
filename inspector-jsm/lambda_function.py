import json
import os
import urllib.request
import urllib.error
import base64
import boto3
from datetime import datetime

# ── Config (set these as Lambda environment variables) ────────────────────────
JSM_BASE_URL    = os.environ["JSM_BASE_URL"]                        # e.g. https://yourorg.atlassian.net
JSM_PROJECT_KEY = os.environ["JSM_PROJECT_KEY"]                     # e.g. AWS
JSM_ISSUE_TYPE  = os.environ.get("JSM_ISSUE_TYPE", "[System] Incident")
JSM_USER_EMAIL  = os.environ["JSM_USER_EMAIL"]                      # Atlassian account email
SECRET_ID       = os.environ.get("JSM_SECRET_ID", "guardduty/jsm-api-token")

# Fetch API token once per Lambda container (cached across warm invocations)
_sm = boto3.client("secretsmanager")
JSM_API_TOKEN = _sm.get_secret_value(SecretId=SECRET_ID)["SecretString"]

# ── Severity helpers (Inspector uses string severities) ───────────────────────
# Inspector severity values: INFORMATIONAL, LOW, MEDIUM, HIGH, CRITICAL, UNTRIAGED
def get_severity_label(severity: str) -> str:
    """Return uppercase severity label for Jira labels."""
    s = (severity or "").upper()
    if s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"):
        return s
    return "UNTRIAGED"

def get_jsm_priority(severity: str) -> str:
    """Map Inspector severity to standard JSM priority names."""
    mapping = {
        "CRITICAL":      "Highest",
        "HIGH":          "High",
        "MEDIUM":        "Medium",
        "LOW":           "Low",
        "INFORMATIONAL": "Lowest",
    }
    return mapping.get((severity or "").upper(), "Medium")

# ── Resource details extraction ───────────────────────────────────────────────
def extract_resource_details(finding: dict) -> dict:
    """
    Extract affected resource identifiers and tags from an Inspector finding.
    Inspector findings have a `resources` array — typically one resource per finding.

    Inspector resource types:
      - AWS_EC2_INSTANCE        → details.awsEc2Instance
      - AWS_ECR_CONTAINER_IMAGE → details.awsEcrContainerImage
      - AWS_LAMBDA_FUNCTION     → details.awsLambdaFunction
    """
    resources = finding.get("resources", [])
    if not resources:
        return {
            "resource_type": "Unknown",
            "resource_id":   "N/A",
            "resource_name": "N/A",
            "tags":          {},
        }

    res          = resources[0]   # take the primary affected resource
    res_type_raw = res.get("type", "Unknown")
    res_id       = res.get("id", "N/A")
    # Inspector tags are a dict (NOT an array like GuardDuty)
    raw_tags     = res.get("tags", {}) or {}
    details      = {"tags": raw_tags}

    # ── EC2 Instance ──────────────────────────────────────────
    if res_type_raw == "AWS_EC2_INSTANCE":
        ec2 = res.get("details", {}).get("awsEc2Instance", {})
        # Look for Name tag for friendly name
        name_tag = raw_tags.get("Name", "N/A")
        details.update({
            "resource_type": "EC2 Instance",
            "resource_id":   res_id,
            "resource_name": name_tag,
            "instance_type": ec2.get("type", "N/A"),
            "image_id":      ec2.get("imageId", "N/A"),
            "platform":      ec2.get("platform", "N/A"),
        })

    # ── ECR Container Image ───────────────────────────────────
    elif res_type_raw == "AWS_ECR_CONTAINER_IMAGE":
        ecr = res.get("details", {}).get("awsEcrContainerImage", {})
        repo = ecr.get("repositoryName", "N/A")
        tags = ecr.get("imageTags", [])
        image_tag = tags[0] if tags else "untagged"
        details.update({
            "resource_type": "ECR Container Image",
            "resource_id":   res_id,
            "resource_name": f"{repo}:{image_tag}",
            "repository":    repo,
            "image_tags":    ", ".join(tags) if tags else "untagged",
            "image_digest":  ecr.get("imageHash", "N/A"),
        })

    # ── Lambda Function ───────────────────────────────────────
    elif res_type_raw == "AWS_LAMBDA_FUNCTION":
        lmb = res.get("details", {}).get("awsLambdaFunction", {})
        details.update({
            "resource_type": "Lambda Function",
            "resource_id":   res_id,
            "resource_name": lmb.get("functionName", raw_tags.get("Name", "N/A")),
            "runtime":       lmb.get("runtime", "N/A"),
            "version":       lmb.get("version", "N/A"),
        })

    # ── Fallback ──────────────────────────────────────────────
    else:
        details.update({
            "resource_type": res_type_raw,
            "resource_id":   res_id,
            "resource_name": raw_tags.get("Name", "N/A"),
        })

    return details

# ── Label helpers ─────────────────────────────────────────────────────────────
def sanitize_label(value: str) -> str:
    """Jira labels cannot contain spaces — replace with hyphens, strip bad chars."""
    return value.strip().replace(" ", "-").replace("@", "-at-").replace("/", "-")

def build_labels(severity: str, tags: dict) -> list:
    """
    Build the full Jira label list:
      - AWS-Inspector             (source identifier)
      - CRITICAL/HIGH/MEDIUM/LOW  (derived from severity)
      - team_owner value          (from resource tag, if present)
      - team_group_email value    (from resource tag, if present)
    """
    labels = [
        "AWS-Inspector",
        get_severity_label(severity),
    ]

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
    finding_type   = finding.get("type", "N/A")
    region         = finding.get("region", "N/A")
    account_id     = finding.get("awsAccountId", "N/A")
    finding_arn    = finding.get("findingArn", "N/A")
    description    = finding.get("description", "No description provided.")
    first_observed = finding.get("firstObservedAt", "N/A")
    last_observed  = finding.get("lastObservedAt", finding.get("updatedAt", datetime.utcnow().isoformat()))
    status         = finding.get("status", "N/A")
    inspector_score = finding.get("inspectorScore", "N/A")

    tags          = resource.get("tags", {})
    team_owner    = tags.get("team_owner", "N/A")
    team_email    = tags.get("team_group_email", "N/A")
    resource_type = resource.get("resource_type", "N/A")
    resource_id   = resource.get("resource_id", "N/A")
    resource_name = resource.get("resource_name", "N/A")

    # ── Vulnerability details (CVE info for package vulnerability findings) ──
    pkg_vuln = finding.get("packageVulnerabilityDetails", {})
    cve_id           = pkg_vuln.get("vulnerabilityId", None)
    source           = pkg_vuln.get("source", None)
    source_url       = pkg_vuln.get("sourceUrl", None)
    cvss_scores      = pkg_vuln.get("cvss", [])
    cvss_score       = cvss_scores[0].get("baseScore") if cvss_scores else None
    vulnerable_pkgs  = pkg_vuln.get("vulnerablePackages", [])

    content = [
        # ── Finding details ──────────────────────────────────
        adf_paragraph(adf_bold("Severity: "),     adf_text(severity_label)),
        adf_paragraph(adf_bold("Finding Type: "), adf_text(finding_type)),
        adf_paragraph(adf_bold("Description: "),  adf_text(description)),
        adf_paragraph(adf_bold("AWS Account: "),  adf_text(account_id)),
        adf_paragraph(adf_bold("Region: "),       adf_text(region)),
        adf_paragraph(adf_bold("Status: "),       adf_text(status)),
        adf_paragraph(adf_bold("Finding ARN: "),  adf_text(finding_arn)),
        adf_paragraph(adf_bold("First Observed: "), adf_text(first_observed)),
        adf_paragraph(adf_bold("Last Observed: "),  adf_text(last_observed)),
    ]

    if inspector_score != "N/A":
        content.append(adf_paragraph(adf_bold("Inspector Score: "), adf_text(inspector_score)))

    # ── Vulnerability section (if package vulnerability finding) ──────────
    if cve_id:
        content.append(adf_paragraph(adf_bold("── Vulnerability Details ──")))
        content.append(adf_paragraph(adf_bold("CVE ID: "),     adf_text(cve_id)))
        if cvss_score is not None:
            content.append(adf_paragraph(adf_bold("CVSS Score: "), adf_text(cvss_score)))
        if source:
            content.append(adf_paragraph(adf_bold("Source: "),     adf_text(source)))
        if source_url:
            content.append(adf_paragraph(adf_bold("Source URL: "), adf_text(source_url)))
        if vulnerable_pkgs:
            pkg_summary = ", ".join(
                f"{p.get('name', '?')} {p.get('version', '?')}"
                for p in vulnerable_pkgs[:5]
            )
            content.append(adf_paragraph(adf_bold("Vulnerable Packages: "), adf_text(pkg_summary)))

    # ── Affected resource ────────────────────────────────────────────────
    content.append(adf_paragraph(adf_bold("── Affected Resource ──")))
    content.append(adf_paragraph(adf_bold("Resource Type: "),     adf_text(resource_type)))
    content.append(adf_paragraph(adf_bold("Resource Name: "),     adf_text(resource_name)))
    content.append(adf_paragraph(adf_bold("Resource ID / ARN: "), adf_text(resource_id)))

    # Resource-type-specific extras
    for label, key in [
        ("Instance Type", "instance_type"),
        ("AMI ID",        "image_id"),
        ("Platform",      "platform"),
        ("Repository",    "repository"),
        ("Image Tags",    "image_tags"),
        ("Image Digest",  "image_digest"),
        ("Runtime",       "runtime"),
        ("Version",       "version"),
    ]:
        if resource.get(key):
            content.append(adf_paragraph(adf_bold(f"{label}: "), adf_text(resource[key])))

    # ── Team ownership ───────────────────────────────────────────────────
    content += [
        adf_paragraph(adf_bold("── Team Ownership ──")),
        adf_paragraph(adf_bold("Team Owner: "),       adf_text(team_owner)),
        adf_paragraph(adf_bold("Team Group Email: "), adf_text(team_email)),
        adf_paragraph(adf_bold("AWS Console: "),      adf_text(aws_console_url)),
    ]

    return {"type": "doc", "version": 1, "content": content}

# ── Build JSM ticket payload ──────────────────────────────────────────────────
def build_jsm_payload(finding: dict) -> dict:
    severity       = finding.get("severity", "UNTRIAGED")
    severity_label = get_severity_label(severity)
    title          = finding.get("title", "Unknown Inspector Finding")
    region         = finding.get("region", "N/A")
    account_id     = finding.get("awsAccountId", "N/A")

    # Inspector console URL — drops user into Inspector findings list filtered by region
    aws_console_url = (
        f"https://{region}.console.aws.amazon.com/inspector/v2/home"
        f"?region={region}#/findings/all"
    )

    resource = extract_resource_details(finding)
    tags     = resource.get("tags", {})
    labels   = build_labels(severity, tags)

    # Include affected resource in summary
    resource_name = resource.get("resource_name", "")
    resource_type = resource.get("resource_type", "")
    resource_info = f" | {resource_type}: {resource_name}" if resource_name not in ("N/A", "") else ""
    summary = f"[Inspector {severity_label}] {title} | {account_id} | {region}{resource_info}"

    return {
        "fields": {
            "project":     {"key": JSM_PROJECT_KEY},
            "summary":     summary[:255],
            "description": build_adf_description(finding, severity_label, aws_console_url, resource),
            "issuetype":   {"name": JSM_ISSUE_TYPE},
            "priority":    {"name": get_jsm_priority(severity)},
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

    # EventBridge wraps Inspector finding under "detail"
    finding = event.get("detail", {})

    if not finding:
        print("No finding detail found in event, skipping.")
        return {"statusCode": 200, "body": "No finding detail, skipped."}

    payload    = build_jsm_payload(finding)
    result     = create_jsm_ticket(payload)
    ticket_key = result.get("key", "unknown")

    print(f"Created JSM ticket: {ticket_key}")
    return {"statusCode": 200, "body": f"Created ticket {ticket_key}"}
