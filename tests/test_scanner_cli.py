import json
from cloudguard import demo, checks, report
from cloudguard.scanner import run_scan
from cloudguard.cli import main

def test_full_scan_and_summary(session):
    demo.build_environment(session)
    res = run_scan(session, ["us-east-1"])
    assert res.account == "123456789012"
    c = res.counts()
    assert c["critical"] >= 2 and c["high"] >= 5 and not res.errors

def test_failing_check_is_recorded_not_fatal(session, monkeypatch):
    def boom(s, r): raise RuntimeError("AccessDenied simulated")
    monkeypatch.setattr(checks, "REGISTRY", [("s3", boom, "global"), *[x for x in checks.REGISTRY if x[0] == "iam"]])
    import cloudguard.scanner as sc; monkeypatch.setattr(sc, "REGISTRY", checks.REGISTRY)
    res = run_scan(session, ["us-east-1"])
    assert res.errors and res.errors[0]["check"] == "s3" and res.findings  # IAM still ran

def test_only_filter(session):
    demo.build_environment(session)
    res = run_scan(session, ["us-east-1"], only=["ec2"])
    assert {f.service for f in res.findings} == {"EC2"}

def test_reports(session):
    demo.build_environment(session)
    res = run_scan(session, ["us-east-1"])
    j = json.loads(report.to_json(res))
    assert j["summary"]["critical"] >= 2 and j["findings"][0]["severity"] == "critical"
    assert "# CloudGuard Security Report" in report.to_markdown(res)
    assert "IAM-001" in report.to_console(res)

def test_cli_demo_exit_codes(capsys):
    assert main(["demo"]) == 0
    assert main(["demo", "--fail-on", "high"]) == 2
    assert main(["demo", "--format", "json"]) == 0
    assert '"summary"' in capsys.readouterr().out

def test_cli_writes_file(tmp_path):
    out = tmp_path / "r.md"
    main(["demo", "--format", "markdown", "--output", str(out)])
    assert out.read_text().startswith("# CloudGuard")
