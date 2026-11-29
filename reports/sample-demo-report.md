# CloudGuard Security Report

- **Account:** 123456789012
- **Regions:** us-east-1
- **Scanned:** 2026-11-29T16:44:17+00:00

## Summary

| Severity | Count |
|---|---|
| Critical | 2 |
| High | 6 |
| Medium | 4 |
| Low | 1 |

## Findings

### [CRITICAL] IAM-001: Root account has no MFA
- **Resource:** `root` (global)
- **Issue:** The root user can do anything in the account and MFA is not enabled.
- **Fix:** Enable a hardware or virtual MFA device on the root user and avoid using root for daily work.

### [CRITICAL] S3-002: Bucket ACL grants access to the public
- **Resource:** `arn:aws:s3:::demo-public-bucket` (global)
- **Issue:** The ACL grants READ to AllUsers.
- **Fix:** Remove the public grant, set the bucket ACL to private, and enable Block Public Access.

### [HIGH] CT-001: CloudTrail is not enabled
- **Resource:** `account` (us-east-1)
- **Issue:** No trail exists, so API activity is not recorded for investigation or compliance.
- **Fix:** Create a multi-region trail that logs management events to a protected S3 bucket.

### [HIGH] EC2-002: SSH (port 22) open to the internet
- **Resource:** `sg-6d37f4448936d37eb (web-open)` (us-east-1)
- **Issue:** Inbound rule exposes port 22 to 0.0.0.0/0 or ::/0.
- **Fix:** Restrict the source to a trusted IP range, use a VPN/bastion or AWS Systems Manager Session Manager instead.

### [HIGH] EC2-002: MySQL (port 3306) open to the internet
- **Resource:** `sg-6d37f4448936d37eb (web-open)` (us-east-1)
- **Issue:** Inbound rule exposes port 3306 to 0.0.0.0/0 or ::/0.
- **Fix:** Restrict the source to a trusted IP range, use a VPN/bastion or AWS Systems Manager Session Manager instead.

### [HIGH] IAM-005: Console user without MFA
- **Resource:** `user/alice` (global)
- **Issue:** The user can sign in to the console with a password only.
- **Fix:** Require MFA for all console users (and enforce it with an IAM policy condition aws:MultiFactorAuthPresent).

### [HIGH] IAM-007: Policy grants full admin access (Action * on Resource *)
- **Resource:** `arn:aws:iam::123456789012:policy/AllowEverything` (global)
- **Issue:** The attached policy allows every action on every resource, violating least privilege.
- **Fix:** Replace the wildcards with the specific actions and resources needed; use IAM Access Analyzer to generate a policy from usage.

### [HIGH] S3-001: S3 Block Public Access not fully enabled
- **Resource:** `arn:aws:s3:::demo-public-bucket` (global)
- **Issue:** These Block Public Access settings are off: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. A single ACL or policy mistake could expose data.
- **Fix:** Enable all four Block Public Access settings on the bucket (and at account level) unless public hosting is intended.

### [MEDIUM] EC2-003: EBS volume is not encrypted
- **Resource:** `vol-775242d3a489359f4` (us-east-1)
- **Issue:** Data at rest on this volume (and its snapshots) is not encrypted.
- **Fix:** Create an encrypted copy of the volume and enable EBS encryption by default for the region.

### [MEDIUM] IAM-003: No account password policy set
- **Resource:** `account-password-policy` (global)
- **Issue:** The account uses the default password policy.
- **Fix:** Define a password policy (length >= 14, complexity, rotation or breach checks).

### [MEDIUM] S3-004: Bucket does not enforce HTTPS-only access
- **Resource:** `arn:aws:s3:::demo-public-bucket` (global)
- **Issue:** No policy statement denies requests when aws:SecureTransport is false, so data may be accessed over plain HTTP.
- **Fix:** Add a Deny statement for all principals with Condition Bool aws:SecureTransport = false.

### [MEDIUM] S3-006: Bucket has no default encryption
- **Resource:** `arn:aws:s3:::demo-public-bucket` (global)
- **Issue:** No default server-side encryption is configured.
- **Fix:** Enable default encryption (SSE-KMS recommended).

### [LOW] S3-007: Bucket versioning is disabled
- **Resource:** `arn:aws:s3:::demo-public-bucket` (global)
- **Issue:** Without versioning, overwritten or deleted objects (including by ransomware or mistakes) cannot be recovered.
- **Fix:** Enable versioning, ideally with MFA Delete and lifecycle rules.

