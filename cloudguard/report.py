import json
from .models import SEVERITIES

def to_json(res):
    return json.dumps(res.to_dict(), indent=2, default=str)

def to_markdown(res):
    c = res.counts()
    out = ["# CloudGuard Security Report", "",
           f"- **Account:** {res.account}", f"- **Regions:** {', '.join(res.regions)}", f"- **Scanned:** {res.started_at}", "",
           "## Summary", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {s.title()} | {c[s]} |" for s in SEVERITIES]
    out += ["", "## Findings", ""]
    if not res.findings:
        out.append("No findings.")
    for f in res.sorted_findings():
        out += [f"### [{f.severity.upper()}] {f.id}: {f.title}", f"- **Resource:** `{f.resource}` ({f.region})",
                f"- **Issue:** {f.description}", f"- **Fix:** {f.remediation}", ""]
    if res.errors:
        out += ["## Checks that could not run", ""] + [f"- `{e['check']}`: {e['error']}" for e in res.errors]
    return "\n".join(out) + "\n"

def to_console(res):
    c = res.counts()
    lines = [f"CloudGuard scan | account {res.account} | regions {', '.join(res.regions)}",
             "Summary: " + "  ".join(f"{s}={c[s]}" for s in SEVERITIES), "-" * 100]
    for f in res.sorted_findings():
        lines.append(f"[{f.severity.upper():8}] {f.id:8} {f.title}")
        lines.append(f"           resource: {f.resource}")
        lines.append(f"           fix: {f.remediation}")
    if not res.findings:
        lines.append("No findings.")
    for e in res.errors:
        lines.append(f"[ERROR   ] {e['check']}: {e['error']}")
    return "\n".join(lines)
