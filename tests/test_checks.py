import json
from datetime import datetime, timedelta, timezone
from cloudguard import demo
from cloudguard.checks import s3 as s3c, iam as iamc, ec2 as ec2c, cloudtrail as ctc
from cloudguard import checks

def ids(findings): return {f.id for f in findings}

# ---------- S3 ----------
def test_s3_insecure_bucket_flags_everything(session):
    c = session.client("s3")
    c.create_bucket(Bucket="bad"); c.put_bucket_acl(Bucket="bad", ACL="public-read")
    got = ids(s3c.check_s3(session))
    assert {"S3-001", "S3-002", "S3-004", "S3-007"} <= got

def test_s3_hardened_bucket_is_clean(session):
    demo.build_environment(session)
    f = [x for x in s3c.check_s3(session) if x.resource.endswith("demo-secure-bucket")]
    assert f == []

def test_s3_public_policy_principal_star(session):
    c = session.client("s3"); c.create_bucket(Bucket="pub")
    c.put_bucket_policy(Bucket="pub", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::pub/*"}]}))
    assert "S3-003" in ids(s3c.check_s3(session))

def test_s3_conditioned_policy_not_flagged_public(session):
    c = session.client("s3"); c.create_bucket(Bucket="cond")
    c.put_bucket_policy(Bucket="cond", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::cond/*",
        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-123"}}}]}))
    assert "S3-003" not in ids(s3c.check_s3(session))

# ---------- IAM ----------
def test_iam_root_and_password_policy(session):
    got = ids(iamc.check_iam(session))
    assert {"IAM-001", "IAM-003"} <= got

def test_iam_console_user_without_mfa_and_admin_policy(session):
    demo.build_environment(session)
    got = ids(iamc.check_iam(session))
    assert {"IAM-005", "IAM-007"} <= got

def test_iam_user_without_console_not_flagged_for_mfa(session):
    session.client("iam").create_user(UserName="svc")
    assert "IAM-005" not in ids(iamc.check_iam(session))

def test_iam_old_access_key(session, monkeypatch):
    iam = session.client("iam"); iam.create_user(UserName="bob"); iam.create_access_key(UserName="bob")
    monkeypatch.setattr(iamc, "_now", lambda: datetime.now(timezone.utc) + timedelta(days=120))
    assert "IAM-006" in ids(iamc.check_iam(session))

def test_iam_fresh_key_not_flagged(session):
    iam = session.client("iam"); iam.create_user(UserName="bob"); iam.create_access_key(UserName="bob")
    assert "IAM-006" not in ids(iamc.check_iam(session))

def test_iam_scoped_policy_not_flagged(session):
    iam = session.client("iam"); iam.create_user(UserName="carol")
    p = iam.create_policy(PolicyName="ReadOnlyS3", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::x/*"}]}))
    iam.attach_user_policy(UserName="carol", PolicyArn=p["Policy"]["Arn"])
    assert "IAM-007" not in ids(iamc.check_iam(session))

# ---------- EC2 ----------
def test_ec2_open_ports_and_unencrypted_volume(session):
    demo.build_environment(session)
    f = ec2c.check_ec2(session, "us-east-1")
    titles = " ".join(x.title for x in f)
    assert "SSH" in titles and "MySQL" in titles and "EC2-003" in ids(f)

def test_ec2_all_traffic_rule_is_critical(session):
    ec2 = session.client("ec2"); vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="all", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    f = [x for x in ec2c.check_ec2(session, "us-east-1") if x.id == "EC2-001"]
    assert f and f[0].severity == "critical"

def test_ec2_restricted_source_not_flagged(session):
    ec2 = session.client("ec2"); vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="ok", Description="x", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.0/24"}]}])
    assert "EC2-002" not in ids(ec2c.check_ec2(session, "us-east-1"))

# ---------- CloudTrail ----------
def test_cloudtrail_missing(session):
    assert ids(ctc.check_cloudtrail(session, "us-east-1")) == {"CT-001"}

def test_cloudtrail_present_but_weak(session):
    session.client("s3").create_bucket(Bucket="trail-logs")
    session.client("cloudtrail", region_name="us-east-1").create_trail(Name="audit-trail", S3BucketName="trail-logs")
    got = ids(ctc.check_cloudtrail(session, "us-east-1"))
    assert "CT-001" not in got and {"CT-002", "CT-003"} <= got
