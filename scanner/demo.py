"""A fake AWS account, built in memory with moto, full of common mistakes."""
import json
import os
from contextlib import contextmanager
from unittest.mock import patch

import boto3

FAKE_CREDENTIALS = {
    "AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing",
    "AWS_SESSION_TOKEN": "testing",
}


@contextmanager
def fake_aws(region="us-west-2"):
    """Yield a session for an empty simulated account."""
    from moto import mock_aws
    with patch.dict(os.environ, FAKE_CREDENTIALS), mock_aws():
        os.environ.pop("AWS_PROFILE", None)
        yield boto3.Session(region_name=region)


@contextmanager
def demo_session(region="us-west-2"):
    with fake_aws(region) as session:
        s3, iam, ec2 = (session.client(n) for n in ("s3", "iam", "ec2"))
        # us-east-1 is the one region that rejects a LocationConstraint
        extra = {} if region == "us-east-1" else {
            "CreateBucketConfiguration": {"LocationConstraint": region}}
        s3.create_bucket(Bucket="demo-customer-exports", **extra)
        iam.create_user(UserName="demo-intern")
        iam.create_login_profile(UserName="demo-intern", Password="Not-a-real-1!")
        iam.create_policy(PolicyName="demo-do-everything", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
        group = ec2.create_security_group(GroupName="demo-web", Description="demo")
        ec2.authorize_security_group_ingress(
            GroupId=group["GroupId"], IpProtocol="tcp",
            FromPort=22, ToPort=22, CidrIp="0.0.0.0/0")
        yield session
