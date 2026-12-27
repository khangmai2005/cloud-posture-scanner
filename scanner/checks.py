"""Security checks. Each takes a boto3 session and yields Findings.

Every AWS call here is read-only (Get*, List*, Describe*).
"""
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from .models import Finding

MAX_KEY_AGE_DAYS = 90
SENSITIVE_PORTS = {
    22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL",
    6379: "Redis", 27017: "MongoDB",
}
PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}
BLOCK_SETTINGS = (
    "BlockPublicAcls", "IgnorePublicAcls",
    "BlockPublicPolicy", "RestrictPublicBuckets",
)


def _pages(client, operation, key, **kwargs):
    for page in client.get_paginator(operation).paginate(**kwargs):
        yield from page[key]


def _as_list(value):
    return value if isinstance(value, list) else [value]


def check_s3_public_access(session):
    """S3-01: buckets that don't have all four public access blocks on."""
    s3 = session.client("s3")
    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        try:
            config = s3.get_public_access_block(Bucket=name)[
                "PublicAccessBlockConfiguration"]
        except ClientError as err:
            # "Not configured" is a finding. Anything else is a real error.
            if err.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                raise
            config = {}
        missing = [s for s in BLOCK_SETTINGS if not config.get(s)]
        if missing:
            yield Finding(
                "S3-01", "HIGH", f"s3://{name}",
                "Bucket-level public access block is off for: " + ", ".join(missing),
                "Turn on all four Block Public Access settings for the bucket.",
            )


def check_root_mfa(session):
    """IAM-01: root user without MFA."""
    summary = session.client("iam").get_account_summary()["SummaryMap"]
    if not summary.get("AccountMFAEnabled"):
        yield Finding(
            "IAM-01", "CRITICAL", "root account",
            "The root user has no MFA device",
            "Add an MFA device to the root user and stop using root day to day.",
        )


def check_user_mfa(session):
    """IAM-02: users who can sign in to the console without MFA."""
    iam = session.client("iam")
    for user in _pages(iam, "list_users", "Users"):
        name = user["UserName"]
        try:
            iam.get_login_profile(UserName=name)
        except ClientError as err:
            if err.response["Error"]["Code"] == "NoSuchEntity":
                continue  # no console password, so console MFA doesn't apply
            raise
        if not iam.list_mfa_devices(UserName=name)["MFADevices"]:
            yield Finding(
                "IAM-02", "HIGH", f"iam-user/{name}",
                "User has a console password but no MFA",
                "Assign an MFA device to the user, or remove console access.",
            )


def check_access_key_age(session, now=None):
    """IAM-03: active access keys older than 90 days."""
    iam = session.client("iam")
    now = now or datetime.now(timezone.utc)
    for user in _pages(iam, "list_users", "Users"):
        name = user["UserName"]
        for key in _pages(iam, "list_access_keys", "AccessKeyMetadata", UserName=name):
            age = (now - key["CreateDate"]).days
            if key["Status"] == "Active" and age > MAX_KEY_AGE_DAYS:
                yield Finding(
                    "IAM-03", "MEDIUM",
                    f"iam-user/{name}/key-{key['AccessKeyId'][-4:]}",
                    f"Active access key is {age} days old",
                    "Rotate the key, or replace it with short-lived role credentials.",
                )


def check_wildcard_policies(session):
    """IAM-04: customer-managed policies that allow every action on everything."""
    iam = session.client("iam")
    for policy in _pages(iam, "list_policies", "Policies", Scope="Local"):
        document = iam.get_policy_version(
            PolicyArn=policy["Arn"], VersionId=policy["DefaultVersionId"],
        )["PolicyVersion"]["Document"]
        for statement in _as_list(document["Statement"]):
            if (statement["Effect"] == "Allow"
                    and "*" in _as_list(statement.get("Action", []))
                    and "*" in _as_list(statement.get("Resource", []))):
                yield Finding(
                    "IAM-04", "HIGH", f"iam-policy/{policy['PolicyName']}",
                    "Policy allows all actions on all resources",
                    "Limit the policy to the actions and resources it needs.",
                )
                break


def check_open_security_groups(session):
    """EC2-01: sensitive ports open to the whole internet."""
    ec2 = session.client("ec2")
    for group in _pages(ec2, "describe_security_groups", "SecurityGroups"):
        for rule in group["IpPermissions"]:
            cidrs = {r["CidrIp"] for r in rule.get("IpRanges", [])}
            cidrs |= {r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])}
            if not cidrs & PUBLIC_CIDRS:
                continue
            resource = f"{group['GroupId']} ({group['GroupName']})"
            fix = "Restrict the rule to known IPs, or use a VPN or SSM Session Manager."
            if rule["IpProtocol"] == "-1":
                yield Finding("EC2-01", "CRITICAL", resource,
                              "All ports are open to the internet", fix)
            elif rule["IpProtocol"] == "tcp":
                for port, service in SENSITIVE_PORTS.items():
                    if rule["FromPort"] <= port <= rule["ToPort"]:
                        yield Finding("EC2-01", "HIGH", resource,
                                      f"{service} (port {port}) is open to the internet",
                                      fix)


def check_ebs_encryption(session):
    """EC2-02: default encryption off for new EBS volumes."""
    ec2 = session.client("ec2")
    if not ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]:
        yield Finding(
            "EC2-02", "LOW", f"region/{session.region_name}",
            "New EBS volumes are not encrypted by default",
            "Turn on EBS encryption by default in this region.",
        )


def check_cloudtrail(session):
    """LOG-01: no multi-region CloudTrail that is actively logging."""
    client = session.client("cloudtrail")
    for trail in client.describe_trails()["trailList"]:
        if (trail.get("IsMultiRegionTrail")
                and client.get_trail_status(Name=trail["TrailARN"])["IsLogging"]):
            return
    yield Finding(
        "LOG-01", "HIGH", "cloudtrail",
        "No multi-region CloudTrail is logging",
        "Create a multi-region trail so account activity can be investigated.",
    )


ALL_CHECKS = [
    check_s3_public_access, check_root_mfa, check_user_mfa,
    check_access_key_age, check_wildcard_policies,
    check_open_security_groups, check_ebs_encryption, check_cloudtrail,
]
