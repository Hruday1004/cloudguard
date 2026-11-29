import boto3
from .checks import REGISTRY
from .models import ScanResult

def run_scan(session=None, regions=None, only=None):
    """Run all (or selected) checks. A failing check is recorded in result.errors
    (e.g. AccessDenied) instead of aborting the scan."""
    session = session or boto3.Session()
    regions = regions or [session.region_name or "us-east-1"]
    res = ScanResult(regions=list(regions))
    try:
        res.account = session.client("sts").get_caller_identity()["Account"]
    except Exception as e:
        res.errors.append({"check": "sts", "error": str(e)})
    for name, fn, scope in REGISTRY:
        if only and name not in only:
            continue
        targets = [None] if scope == "global" else regions
        for region in targets:
            try:
                res.findings.extend(fn(session, region))
            except Exception as e:
                res.errors.append({"check": name if region is None else f"{name}:{region}", "error": f"{type(e).__name__}: {e}"})
    return res
