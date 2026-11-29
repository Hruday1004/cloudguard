import argparse, sys
import boto3
from . import __version__
from .models import SEV_RANK
from .scanner import run_scan
from . import report

def _emit(res, fmt, output):
    text = {"json": report.to_json, "markdown": report.to_markdown, "console": report.to_console}[fmt](res)
    if output:
        open(output, "w", encoding="utf-8").write(text)
        print(f"Report written to {output}")
    else:
        print(text)

def _exit_code(res, fail_on):
    if not fail_on:
        return 0
    return 2 if any(SEV_RANK[f.severity] <= SEV_RANK[fail_on] for f in res.findings) else 0

def main(argv=None):
    p = argparse.ArgumentParser(prog="cloudguard", description="Read-only AWS security posture scanner")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", choices=["console", "json", "markdown"], default="console")
    common.add_argument("--output", help="write the report to a file")
    common.add_argument("--fail-on", choices=["critical", "high", "medium", "low"],
                        help="exit with code 2 if a finding at or above this severity exists (for CI)")
    s = sub.add_parser("scan", parents=[common], help="scan your AWS account (uses your normal AWS credentials)")
    s.add_argument("--profile"); s.add_argument("--regions", default=None, help="comma-separated, default: session region")
    s.add_argument("--only", help="comma-separated checks: s3,iam,ec2,cloudtrail")
    sub.add_parser("demo", parents=[common], help="scan a deliberately insecure MOCK environment (no AWS account needed)")
    a = p.parse_args(argv)

    if a.cmd == "demo":
        from .demo import run_demo
        res = run_demo()
    else:
        session = boto3.Session(profile_name=a.profile)
        regions = a.regions.split(",") if a.regions else None
        res = run_scan(session, regions, a.only.split(",") if a.only else None)
    _emit(res, a.format, a.output)
    return _exit_code(res, a.fail_on)

if __name__ == "__main__":
    sys.exit(main())
