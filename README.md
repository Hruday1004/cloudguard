<div align="center">

<img src="docs/images/hero-banner.svg" alt="CloudGuard — AWS Security Posture Scanner" width="100%" />

<br/><br/>

![Python](https://img.shields.io/badge/Python-0F172A?style=for-the-badge&logo=python&logoColor=38BDF8)
![AWS](https://img.shields.io/badge/AWS%20%2F%20boto3-0F172A?style=for-the-badge)
![Moto](https://img.shields.io/badge/Moto%20Offline%20Demo-0F172A?style=for-the-badge)
![Pytest](https://img.shields.io/badge/21%20Tests-0F172A?style=for-the-badge&logo=pytest&logoColor=4ADE80)
![Docker](https://img.shields.io/badge/Docker-0F172A?style=for-the-badge&logo=docker&logoColor=38BDF8)

</div>

---
A **read-only** Python CLI that audits an AWS account for common security misconfigurations (S3, IAM, EC2/VPC, CloudTrail), rates each finding by severity and explains how to fix it. It can fail a CI pipeline when serious issues are found.

> **Try it without an AWS account:** `python -m cloudguard demo` scans a deliberately insecure *mock* AWS environment (built with [moto](https://github.com/getmoto/moto)). See [`reports/sample-demo-report.md`](reports/sample-demo-report.md).

## What it checks

| ID | Service | Check | Severity |
|---|---|---|---|
| S3-001 | S3 | Block Public Access not fully enabled | High |
| S3-002 | S3 | Bucket ACL grants access to everyone / any AWS user | Critical |
| S3-003 | S3 | Bucket policy allows Principal `*` with no condition | Critical |
| S3-004 | S3 | HTTPS-only (`aws:SecureTransport`) not enforced | Medium |
| S3-005/006 | S3 | No default encryption / SSE-S3 instead of KMS | Medium / Low |
| S3-007 | S3 | Versioning disabled | Low |
| IAM-001/002 | IAM | Root account without MFA / with access keys | Critical |
| IAM-003/004 | IAM | No password policy / minimum length < 14 | Medium / Low |
| IAM-005 | IAM | Console user without MFA | High |
| IAM-006 | IAM | Active access key older than 90 days | Medium |
| IAM-007 | IAM | Attached policy with `Action: *` on `Resource: *` | High |
| EC2-001 | EC2 | Security group allows all traffic from the internet | Critical |
| EC2-002 | EC2 | SSH, RDP, MySQL, PostgreSQL, SQL Server, MongoDB, Redis or Elasticsearch open to the internet | High |
| EC2-003 | EC2 | Unencrypted EBS volume | Medium |
| CT-001..004 | CloudTrail | No trail / no multi-region trail / log validation off / logging stopped | High-Medium |

## Architecture

<img src="docs/images/architecture.svg" alt="CloudGuard Scan and CI Gate Architecture" width="100%" />


```mermaid
flowchart LR
CLI["cli.py<br/>scan / demo"] --> SC["scanner.py<br/>run_scan"] 
SC -->|"boto3 session"| CK["checks/<br/>s3, iam, ec2, cloudtrail"]
CK -->|"Finding objects"| SC
SC -->|"ScanResult + errors"| RP["report.py<br/>console / JSON / Markdown"]
RP --> OUT["stdout or file"]
CLI -->|"--fail-on high"| EXIT["exit code 2 for CI"]
DEMO["demo.py<br/>moto mock AWS"] -.-> SC
```

Design choices:
- **Read-only and least-privilege.** The scanner only calls `Get*/List*/Describe*` APIs. [`policy/cloudguard-readonly-policy.json`](policy/cloudguard-readonly-policy.json) lists exactly the permissions it needs; attach only that to the scanning identity.
- **Resilient.** If a check fails (e.g. `AccessDenied`), the error is recorded in the report and the other checks still run.
- **CI-friendly.** `--fail-on high` returns exit code 2 when a finding at or above that severity exists.
- **Every finding includes remediation**, not just detection.

## Usage
```bash
pip install -r requirements-dev.txt

python -m cloudguard demo                              # mock environment, no AWS needed
python -m cloudguard scan --profile myprofile          # real account (read-only)
python -m cloudguard scan --regions us-east-1,ap-south-1 --only s3,ec2
python -m cloudguard scan --format markdown --output report.md
python -m cloudguard scan --fail-on high               # exit code 2 if High/Critical found
```
Docker: `docker build -t cloudguard . && docker run --rm cloudguard` (runs the demo).

## Tests
```bash
python -m pytest -q    # 21 tests using moto: every check, secure resources produce no false positives, CLI exit codes, reports
```
Tests cover both insecure and hardened resources, e.g. a bucket with Block Public Access, KMS encryption, versioning and a TLS-only policy produces zero findings, and a public-principal policy with a `aws:SourceVpce` condition is not flagged as public.

## Limitations
- Tested against the moto AWS mock and a mocked environment, not a production account. Run with a read-only identity first.
- Point-in-time scan of a subset of controls; it is not a full CIS Benchmark or compliance tool.
- Does not check resource-level S3 object ACLs, SCPs, or cross-account trust policies.

## Possible extensions
AWS Config / Security Hub integration, Terraform plan scanning, Azure/GCP support, HTML report, scheduled scans with SNS alerts.

