"""CloudTrail checks: audit logging coverage and integrity."""
from ..models import Finding

def check_cloudtrail(session, region=None):
    ct = session.client("cloudtrail", region_name=region)
    r = region or "default"
    trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    if not trails:
        return [Finding("CT-001", "CloudTrail is not enabled", "high", "CloudTrail", "account",
            "No trail exists, so API activity is not recorded for investigation or compliance.",
            "Create a multi-region trail that logs management events to a protected S3 bucket.", r)]
    findings = []
    if not any(t.get("IsMultiRegionTrail") for t in trails):
        findings.append(Finding("CT-002", "No multi-region trail", "medium", "CloudTrail", "account",
            "Activity in other regions would go unrecorded.", "Enable multi-region logging on at least one trail.", r))
    for t in trails:
        name = t.get("Name", "trail")
        if not t.get("LogFileValidationEnabled"):
            findings.append(Finding("CT-003", "Log file validation disabled", "medium", "CloudTrail", name,
                "Log tampering would not be detectable.", "Enable log file validation on the trail.", r))
        try:
            if not ct.get_trail_status(Name=t.get("TrailARN", name)).get("IsLogging"):
                findings.append(Finding("CT-004", "Trail is not logging", "high", "CloudTrail", name,
                    "The trail exists but logging is stopped.", "Start logging on the trail.", r))
        except Exception:
            pass  # status of shadow trails from other regions may be inaccessible
    return findings
