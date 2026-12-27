"""Each check is tested both ways: it fires on bad config and stays quiet on good."""
import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.exceptions import ClientError

from scanner import checks
from scanner.__main__ import main
from scanner.demo import demo_session, fake_aws
from scanner.engine import run_scan
from scanner.models import Finding
from scanner.report import to_json, to_markdown, to_text

LOCATION = {"LocationConstraint": "us-west-2"}


@pytest.fixture
def aws():
    with fake_aws() as session:
        yield session


def test_s3_flags_bucket_until_all_blocks_are_on(aws):
    s3 = aws.client("s3")
    s3.create_bucket(Bucket="test-data-bucket", CreateBucketConfiguration=LOCATION)
    assert len(list(checks.check_s3_public_access(aws))) == 1
    config = dict.fromkeys(checks.BLOCK_SETTINGS, True)
    s3.put_public_access_block(
        Bucket="test-data-bucket", PublicAccessBlockConfiguration={**config, "BlockPublicPolicy": False})
    assert "BlockPublicPolicy" in list(checks.check_s3_public_access(aws))[0].issue
    s3.put_public_access_block(Bucket="test-data-bucket", PublicAccessBlockConfiguration=config)
    assert list(checks.check_s3_public_access(aws)) == []


@pytest.mark.parametrize("enabled,expected", [(0, 1), (1, 0)])
def test_root_mfa(aws, monkeypatch, enabled, expected):
    class FakeIam:
        def get_account_summary(self):
            return {"SummaryMap": {"AccountMFAEnabled": enabled}}
    monkeypatch.setattr(aws, "client", lambda name: FakeIam())
    assert len(list(checks.check_root_mfa(aws))) == expected


def test_user_mfa(aws):
    iam = aws.client("iam")
    iam.create_user(UserName="api-only")
    assert list(checks.check_user_mfa(aws)) == []
    iam.create_user(UserName="human")
    iam.create_login_profile(UserName="human", Password="Not-a-real-1!")
    assert [f.resource for f in checks.check_user_mfa(aws)] == ["iam-user/human"]
    device = iam.create_virtual_mfa_device(VirtualMFADeviceName="d")["VirtualMFADevice"]
    iam.enable_mfa_device(UserName="human", SerialNumber=device["SerialNumber"],
                          AuthenticationCode1="123456", AuthenticationCode2="654321")
    assert list(checks.check_user_mfa(aws)) == []


def test_access_key_age(aws):
    iam = aws.client("iam")
    iam.create_user(UserName="u")
    key = iam.create_access_key(UserName="u")["AccessKey"]
    later = datetime.now(timezone.utc) + timedelta(days=120)
    assert list(checks.check_access_key_age(aws)) == []
    assert len(list(checks.check_access_key_age(aws, now=later))) == 1
    iam.update_access_key(UserName="u", AccessKeyId=key["AccessKeyId"], Status="Inactive")
    assert list(checks.check_access_key_age(aws, now=later)) == []


@pytest.mark.parametrize("action,resource,expected", [
    ("*", "*", 1), (["*"], ["*"], 1), ("s3:GetObject", "*", 0),
])
def test_wildcard_policy(aws, action, resource, expected):
    aws.client("iam").create_policy(PolicyName="p", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": {"Effect": "Allow", "Action": action, "Resource": resource}}))
    assert len(list(checks.check_wildcard_policies(aws))) == expected


@pytest.mark.parametrize("protocol,low,high,cidr,expected", [
    ("tcp", 22, 22, "0.0.0.0/0", 1),
    ("tcp", 20, 25, "0.0.0.0/0", 1),
    ("tcp", 443, 443, "0.0.0.0/0", 0),
    ("tcp", 22, 22, "10.0.0.0/8", 0),
    ("-1", -1, -1, "0.0.0.0/0", 1),
])
def test_security_groups(aws, protocol, low, high, cidr, expected):
    ec2 = aws.client("ec2")
    group = ec2.create_security_group(GroupName="g", Description="g")["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group, IpProtocol=protocol, FromPort=low, ToPort=high, CidrIp=cidr)
    hits = [f for f in checks.check_open_security_groups(aws) if group in f.resource]
    assert len(hits) == expected


def test_ebs_encryption(aws):
    assert len(list(checks.check_ebs_encryption(aws))) == 1
    aws.client("ec2").enable_ebs_encryption_by_default()
    assert list(checks.check_ebs_encryption(aws)) == []


def test_cloudtrail_must_exist_and_be_logging(aws):
    aws.client("s3").create_bucket(Bucket="test-trail-bucket", CreateBucketConfiguration=LOCATION)
    trail = aws.client("cloudtrail")
    trail.create_trail(Name="test-trail", S3BucketName="test-trail-bucket", IsMultiRegionTrail=True)
    assert len(list(checks.check_cloudtrail(aws))) == 1
    trail.start_logging(Name="test-trail")
    assert list(checks.check_cloudtrail(aws)) == []


def test_failed_check_is_reported_and_scan_continues():
    def denied(session):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListUsers")

    def works(session):
        yield Finding("X", "LOW", "r", "i", "f")

    findings, errors = run_scan(None, [denied, works])
    assert len(findings) == 1 and errors[0]["check"] == "denied"
    assert "NOT CHECKED" in to_text(findings, errors)
    assert "Not checked" in to_markdown(findings, errors)


def test_findings_sorted_and_json_valid():
    with demo_session() as session:
        findings, errors = run_scan(session)
    assert errors == []
    assert findings[0].severity == "CRITICAL" and findings[-1].severity == "LOW"
    assert len(json.loads(to_json(findings, errors))["findings"]) == len(findings)


@pytest.mark.parametrize("region", ["us-west-2", "us-east-1"])
def test_cli_demo_exits_1_on_serious_findings(capsys, region):
    assert main(["--demo", "--region", region]) == 1
    assert "demo-customer-exports" in capsys.readouterr().out
