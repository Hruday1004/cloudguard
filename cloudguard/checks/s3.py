"""S3 checks: public exposure, transport security, encryption, versioning."""
import json
from botocore.exceptions import ClientError
from ..models import Finding

PAB_KEYS = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"]
PUBLIC_URIS = ("http://acs.amazonaws.com/groups/global/AllUsers",
               "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")

def _code(e):
    return e.response.get("Error", {}).get("Code", "")

def _is_public_principal(p):
    return p == "*" or (isinstance(p, dict) and "*" in (p.get("AWS") if isinstance(p.get("AWS"), list) else [p.get("AWS")]))

def _as_list(x):
    return x if isinstance(x, list) else [x]

def check_s3(session, region=None):
    s3 = session.client("s3")
    findings = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        arn = f"arn:aws:s3:::{name}"

        # 1. Block Public Access
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            missing = [k for k in PAB_KEYS if not cfg.get(k)]
        except ClientError as e:
            if _code(e) != "NoSuchPublicAccessBlockConfiguration":
                raise
            missing = PAB_KEYS
        if missing:
            findings.append(Finding("S3-001", "S3 Block Public Access not fully enabled", "high", "S3", arn,
                f"These Block Public Access settings are off: {', '.join(missing)}. A single ACL or policy mistake could expose data.",
                "Enable all four Block Public Access settings on the bucket (and at account level) unless public hosting is intended."))

        # 2. Public ACL grants
        acl = s3.get_bucket_acl(Bucket=name)
        for g in acl.get("Grants", []):
            if g.get("Grantee", {}).get("URI") in PUBLIC_URIS:
                findings.append(Finding("S3-002", "Bucket ACL grants access to the public", "critical", "S3", arn,
                    f"The ACL grants {g.get('Permission')} to {g['Grantee']['URI'].rsplit('/', 1)[-1]}.",
                    "Remove the public grant, set the bucket ACL to private, and enable Block Public Access."))
                break

        # 3. Bucket policy: public principal + TLS enforcement
        enforces_tls, public_stmt = False, False
        try:
            doc = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
            for st in _as_list(doc.get("Statement", [])):
                cond = json.dumps(st.get("Condition", {})).lower()
                if st.get("Effect") == "Deny" and "securetransport" in cond and "false" in cond:
                    enforces_tls = True
                if st.get("Effect") == "Allow" and _is_public_principal(st.get("Principal")) and not st.get("Condition"):
                    public_stmt = True
        except ClientError as e:
            if _code(e) != "NoSuchBucketPolicy":
                raise
        if public_stmt:
            findings.append(Finding("S3-003", "Bucket policy allows access to any principal (*)", "critical", "S3", arn,
                "An Allow statement uses Principal '*' with no condition, making the bucket publicly accessible.",
                "Restrict the Principal to specific accounts/roles or add conditions such as aws:SourceVpce or aws:PrincipalOrgID."))
        if not enforces_tls:
            findings.append(Finding("S3-004", "Bucket does not enforce HTTPS-only access", "medium", "S3", arn,
                "No policy statement denies requests when aws:SecureTransport is false, so data may be accessed over plain HTTP.",
                "Add a Deny statement for all principals with Condition Bool aws:SecureTransport = false."))

        # 4. Default encryption
        try:
            rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
            algos = {r["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] for r in rules}
            if "aws:kms" not in algos and "aws:kms:dsse" not in algos:
                findings.append(Finding("S3-005", "Bucket uses SSE-S3 instead of KMS keys", "low", "S3", arn,
                    "Objects are encrypted with S3-managed keys. This is acceptable but gives no key-level access control or audit trail.",
                    "Use SSE-KMS with a customer managed key for sensitive data."))
        except ClientError as e:
            if _code(e) != "ServerSideEncryptionConfigurationNotFoundError":
                raise
            findings.append(Finding("S3-006", "Bucket has no default encryption", "medium", "S3", arn,
                "No default server-side encryption is configured.",
                "Enable default encryption (SSE-KMS recommended)."))

        # 5. Versioning
        if s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
            findings.append(Finding("S3-007", "Bucket versioning is disabled", "low", "S3", arn,
                "Without versioning, overwritten or deleted objects (including by ransomware or mistakes) cannot be recovered.",
                "Enable versioning, ideally with MFA Delete and lifecycle rules."))
    return findings
