"""IAM checks: root account, MFA, password policy, stale keys, over-permissive policies."""
import json
from datetime import datetime, timezone
from botocore.exceptions import ClientError
from ..models import Finding

KEY_MAX_AGE_DAYS = 90
_now = lambda: datetime.now(timezone.utc)   # patched in tests

def _as_list(x):
    return x if isinstance(x, list) else [x]

def check_iam(session, region=None):
    iam = session.client("iam")
    findings = []

    # Root account
    summary = iam.get_account_summary()["SummaryMap"]
    if not summary.get("AccountMFAEnabled"):
        findings.append(Finding("IAM-001", "Root account has no MFA", "critical", "IAM", "root",
            "The root user can do anything in the account and MFA is not enabled.",
            "Enable a hardware or virtual MFA device on the root user and avoid using root for daily work."))
    if summary.get("AccountAccessKeysPresent"):
        findings.append(Finding("IAM-002", "Root account has access keys", "critical", "IAM", "root",
            "Programmatic root credentials exist. If leaked they grant full account takeover.",
            "Delete root access keys and use IAM roles or IAM Identity Center instead."))

    # Password policy
    try:
        pp = iam.get_account_password_policy()["PasswordPolicy"]
        if pp.get("MinimumPasswordLength", 0) < 14:
            findings.append(Finding("IAM-004", "Weak password policy (minimum length < 14)", "low", "IAM", "account-password-policy",
                f"Minimum length is {pp.get('MinimumPasswordLength')}.",
                "Set a minimum password length of at least 14 characters."))
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise
        findings.append(Finding("IAM-003", "No account password policy set", "medium", "IAM", "account-password-policy",
            "The account uses the default password policy.",
            "Define a password policy (length >= 14, complexity, rotation or breach checks)."))

    # Users: MFA for console users, old access keys
    for page in iam.get_paginator("list_users").paginate():
        for u in page["Users"]:
            name = u["UserName"]
            try:
                iam.get_login_profile(UserName=name)
                console = True
            except ClientError as e:
                if e.response["Error"]["Code"] != "NoSuchEntity":
                    raise
                console = False
            if console and not iam.list_mfa_devices(UserName=name)["MFADevices"]:
                findings.append(Finding("IAM-005", "Console user without MFA", "high", "IAM", f"user/{name}",
                    "The user can sign in to the console with a password only.",
                    "Require MFA for all console users (and enforce it with an IAM policy condition aws:MultiFactorAuthPresent)."))
            for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]:
                age = (_now() - k["CreateDate"]).days
                if k["Status"] == "Active" and age > KEY_MAX_AGE_DAYS:
                    findings.append(Finding("IAM-006", f"Access key older than {KEY_MAX_AGE_DAYS} days", "medium", "IAM",
                        f"user/{name}/{k['AccessKeyId']}", f"The active key is {age} days old.",
                        "Rotate the key, then deactivate and delete the old one. Prefer short-lived role credentials."))

    # Customer-managed policies that are attached and grant *:*
    for page in iam.get_paginator("list_policies").paginate(Scope="Local", OnlyAttached=True):
        for p in page["Policies"]:
            doc = iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
            if isinstance(doc, str):
                doc = json.loads(doc)
            for st in _as_list(doc.get("Statement", [])):
                if st.get("Effect") == "Allow" and "*" in _as_list(st.get("Action", [])) and "*" in _as_list(st.get("Resource", [])):
                    findings.append(Finding("IAM-007", "Policy grants full admin access (Action * on Resource *)", "high", "IAM", p["Arn"],
                        "The attached policy allows every action on every resource, violating least privilege.",
                        "Replace the wildcards with the specific actions and resources needed; use IAM Access Analyzer to generate a policy from usage."))
                    break
    return findings
