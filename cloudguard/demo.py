"""Demo: builds a deliberately insecure environment inside moto (a local AWS mock) and scans it.
No AWS account or network access needed. Requires: pip install -r requirements-dev.txt"""
import json, os

def build_environment(session):
    """Create insecure AND hardened resources so the report shows both."""
    s3, iam, ec2 = session.client("s3"), session.client("iam"), session.client("ec2")
    # --- S3: one bad bucket, one good bucket
    s3.create_bucket(Bucket="demo-public-bucket")
    s3.put_bucket_acl(Bucket="demo-public-bucket", ACL="public-read")
    s3.create_bucket(Bucket="demo-secure-bucket")
    s3.put_public_access_block(Bucket="demo-secure-bucket", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_encryption(Bucket="demo-secure-bucket", ServerSideEncryptionConfiguration={
        "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]})
    s3.put_bucket_versioning(Bucket="demo-secure-bucket", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket="demo-secure-bucket", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "TLSOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": ["arn:aws:s3:::demo-secure-bucket", "arn:aws:s3:::demo-secure-bucket/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    # --- IAM: console user with no MFA + admin wildcard policy
    iam.create_user(UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Sup3rS3cret!Pass", PasswordResetRequired=False)
    pol = iam.create_policy(PolicyName="AllowEverything", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    iam.attach_user_policy(UserName="alice", PolicyArn=pol["Policy"]["Arn"])
    # --- EC2: SSH + all-traffic open to the world, unencrypted volume
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="web-open", Description="demo", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
        {"IpProtocol": "tcp", "FromPort": 3306, "ToPort": 3306, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    ec2.create_volume(AvailabilityZone="us-east-1a", Size=8, Encrypted=False)
    # (no CloudTrail on purpose)

def run_demo():
    try:
        from moto import mock_aws
    except ImportError:
        raise SystemExit("Demo mode needs moto: pip install -r requirements-dev.txt")
    import boto3
    from .scanner import run_scan
    for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_DEFAULT_REGION": "us-east-1"}.items():
        os.environ[k] = v
    with mock_aws():
        session = boto3.Session(region_name="us-east-1")
        build_environment(session)
        return run_scan(session, ["us-east-1"])
