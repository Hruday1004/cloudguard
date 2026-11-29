from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone

SEVERITIES = ["critical", "high", "medium", "low"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}  # lower = more severe

@dataclass
class Finding:
    id: str            # e.g. S3-001
    title: str
    severity: str      # critical | high | medium | low
    service: str       # S3 | IAM | EC2 | CloudTrail
    resource: str
    description: str
    remediation: str
    region: str = "global"

    def to_dict(self):
        return asdict(self)

@dataclass
class ScanResult:
    account: str = "unknown"
    regions: list = field(default_factory=list)
    findings: list = field(default_factory=list)
    errors: list = field(default_factory=list)   # checks that could not run (e.g. AccessDenied)
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds"))

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: (SEV_RANK[f.severity], f.id, f.resource))

    def counts(self):
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def to_dict(self):
        return {"account": self.account, "regions": self.regions, "started_at": self.started_at,
                "summary": self.counts(), "findings": [f.to_dict() for f in self.sorted_findings()],
                "errors": self.errors}
