from .s3 import check_s3
from .iam import check_iam
from .ec2 import check_ec2
from .cloudtrail import check_cloudtrail

# (name, function, scope). "global" checks run once; "regional" run per region.
REGISTRY = [
    ("s3", check_s3, "global"),
    ("iam", check_iam, "global"),
    ("ec2", check_ec2, "regional"),
    ("cloudtrail", check_cloudtrail, "regional"),
]
