"""EC2/VPC checks: internet-exposed ports and unencrypted EBS volumes."""
from ..models import Finding

SENSITIVE = {22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 1433: "SQL Server",
             27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch"}

def _open_to_world(perm):
    return any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or \
           any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))

def check_ec2(session, region=None):
    ec2 = session.client("ec2", region_name=region)
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for sg in page["SecurityGroups"]:
            res = f"{sg['GroupId']} ({sg.get('GroupName', '')})"
            for perm in sg.get("IpPermissions", []):
                if not _open_to_world(perm):
                    continue
                if perm.get("IpProtocol") == "-1":
                    findings.append(Finding("EC2-001", "Security group allows all traffic from the internet", "critical", "EC2", res,
                        "An inbound rule allows all protocols and ports from 0.0.0.0/0 or ::/0.",
                        "Delete the rule. Allow only required ports from specific CIDRs or security groups.", region or "default"))
                    continue
                lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                for port, svc in SENSITIVE.items():
                    if lo <= port <= hi:
                        findings.append(Finding("EC2-002", f"{svc} (port {port}) open to the internet", "high", "EC2", res,
                            f"Inbound rule exposes port {port} to 0.0.0.0/0 or ::/0.",
                            "Restrict the source to a trusted IP range, use a VPN/bastion or AWS Systems Manager Session Manager instead.", region or "default"))
    for page in ec2.get_paginator("describe_volumes").paginate():
        for v in page["Volumes"]:
            if not v.get("Encrypted"):
                findings.append(Finding("EC2-003", "EBS volume is not encrypted", "medium", "EC2", v["VolumeId"],
                    "Data at rest on this volume (and its snapshots) is not encrypted.",
                    "Create an encrypted copy of the volume and enable EBS encryption by default for the region.", region or "default"))
    return findings
