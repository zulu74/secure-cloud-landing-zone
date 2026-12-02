"""
Unit tests for scripts/posture_check.py. moto fakes AWS in-process, so these need no
LocalStack, no network and no credentials.

Each "bad config" test builds the misconfiguration the check is supposed to catch and
asserts it is reported; each has a control that must NOT be reported, so a check that
simply flags everything cannot pass.
"""
import json
from unittest import mock

import boto3
import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from moto import mock_aws

import posture_check as pc

TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def doc(*statements):
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def allow(action, resource="*"):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


@pytest.fixture
def aws():
    with mock_aws():
        yield


def ids(findings):
    return sorted(f.check_id for f in findings)


def hardened_bucket(name="good-bucket"):
    s3 = boto3.client("s3", region_name="eu-west-1")
    s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=dict(
        BlockPublicAcls=True, BlockPublicPolicy=True, IgnorePublicAcls=True, RestrictPublicBuckets=True))
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]})
    return s3


# --- clean account -------------------------------------------------------------------

def test_hardened_account_has_no_findings(aws):
    hardened_bucket()
    iam = boto3.client("iam")
    role = iam.create_role(RoleName="app", AssumeRolePolicyDocument=TRUST)["Role"]["RoleName"]
    iam.put_role_policy(RoleName=role, PolicyName="scoped", PolicyDocument=doc(
        allow(["s3:GetObject", "s3:PutObject"], "arn:aws:s3:::good-bucket/*")))
    assert pc.run_all_checks() == []


# --- S3 ----------------------------------------------------------------------------

def test_bucket_without_public_access_block_is_critical(aws):
    s3 = boto3.client("s3", region_name="eu-west-1")
    s3.create_bucket(Bucket="open", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    found = [f for f in pc.check_public_s3_buckets() if f.check_id == "S3-001"]
    assert len(found) == 1 and found[0].severity == pc.Severity.CRITICAL


def test_partially_blocked_bucket_is_still_flagged(aws):
    s3 = hardened_bucket("partial")
    s3.put_public_access_block(Bucket="partial", PublicAccessBlockConfiguration=dict(
        BlockPublicAcls=True, BlockPublicPolicy=True, IgnorePublicAcls=True, RestrictPublicBuckets=False))
    assert "S3-001" in ids(pc.check_public_s3_buckets())


def test_bucket_without_encryption_is_high(aws):
    s3 = boto3.client("s3", region_name="eu-west-1")
    s3.create_bucket(Bucket="plain", CreateBucketConfiguration={"LocationConstraint": "eu-west-1"})
    s3.put_public_access_block(Bucket="plain", PublicAccessBlockConfiguration=dict(
        BlockPublicAcls=True, BlockPublicPolicy=True, IgnorePublicAcls=True, RestrictPublicBuckets=True))
    s3.delete_bucket_encryption(Bucket="plain")
    found = [f for f in pc.check_public_s3_buckets() if f.check_id == "S3-002"]
    assert len(found) == 1 and found[0].severity == pc.Severity.HIGH


def test_hardened_bucket_is_not_flagged(aws):
    hardened_bucket()
    assert pc.check_public_s3_buckets() == []


# --- IAM ---------------------------------------------------------------------------

def test_customer_policy_allow_star_star_is_critical(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="admin", PolicyDocument=doc(allow("*")))
    assert ids(pc.check_iam_wildcard_policies()) == ["IAM-001"]


def test_inline_role_policy_allow_star_star_is_critical(aws):
    """The bug this suite exists for: inline admin never appears in list_policies."""
    iam = boto3.client("iam")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=TRUST)
    iam.put_role_policy(RoleName="r", PolicyName="inline-admin", PolicyDocument=doc(allow("*")))
    found = pc.check_iam_wildcard_policies()
    assert ids(found) == ["IAM-001"]
    assert "inline policy inline-admin" in found[0].resource


def test_inline_user_and_group_policies_are_checked(aws):
    iam = boto3.client("iam")
    iam.create_user(UserName="u")
    iam.put_user_policy(UserName="u", PolicyName="p", PolicyDocument=doc(allow("*")))
    iam.create_group(GroupName="g")
    iam.put_group_policy(GroupName="g", PolicyName="p", PolicyDocument=doc(allow("*")))
    assert ids(pc.check_iam_wildcard_policies()) == ["IAM-001", "IAM-001"]


def test_service_wide_wildcard_on_all_resources_is_high(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="iam-all", PolicyDocument=doc(allow(["iam:*", "s3:GetObject"])))
    found = pc.check_iam_wildcard_policies()
    assert ids(found) == ["IAM-003"]
    assert found[0].severity == pc.Severity.HIGH and "iam:*" in found[0].description


def test_service_wildcard_on_a_specific_resource_is_fine(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="one-bucket", PolicyDocument=doc(allow("s3:*", "arn:aws:s3:::b/*")))
    assert pc.check_iam_wildcard_policies() == []


def test_service_wide_action_on_arn_wildcard_is_high(aws):
    """arn:aws:s3:::* is every bucket, so it counts as a wildcard resource."""
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="all-buckets", PolicyDocument=doc(allow("s3:*", "arn:aws:s3:::*")))
    assert ids(pc.check_iam_wildcard_policies()) == ["IAM-003"]


def test_allow_notaction_on_all_resources_is_critical(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="everything-but", PolicyDocument=doc(
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))
    assert ids(pc.check_iam_wildcard_policies()) == ["IAM-004"]


def test_allow_notaction_on_a_specific_resource_is_not_flagged(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="scoped", PolicyDocument=doc(
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": "arn:aws:s3:::b/*"}))
    assert pc.check_iam_wildcard_policies() == []


def test_deny_notaction_is_not_flagged(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="deny", PolicyDocument=doc(
        {"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"}))
    assert pc.check_iam_wildcard_policies() == []


def test_deny_star_star_is_not_flagged(aws):
    """The incident-response deny-all policy must never trip the check."""
    iam = boto3.client("iam")
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=TRUST)
    iam.put_role_policy(RoleName="r", PolicyName="DenyAllPending", PolicyDocument=doc(
        {"Effect": "Deny", "Action": "*", "Resource": "*"}))
    assert pc.check_iam_wildcard_policies() == []


def test_single_statement_dict_and_string_action_are_handled(aws):
    iam = boto3.client("iam")
    iam.create_policy(PolicyName="p", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": allow("*")}))
    assert ids(pc.check_iam_wildcard_policies()) == ["IAM-001"]


def test_findings_beyond_the_first_page_are_found(aws):
    """list_policies returns ~100 items per page; the bad one is deliberately last."""
    iam = boto3.client("iam")
    for i in range(105):
        iam.create_policy(PolicyName=f"a-benign-{i:03d}", PolicyDocument=doc(allow("s3:GetObject", "arn:aws:s3:::b/*")))
    iam.create_policy(PolicyName="z-admin", PolicyDocument=doc(allow("*")))
    found = pc.check_iam_wildcard_policies()
    assert ids(found) == ["IAM-001"] and "z-admin" in found[0].resource


def test_administrator_access_attached_to_role_user_and_group(aws):
    iam = boto3.client("iam")
    arn = pc.ADMIN_POLICY_ARN
    iam.create_role(RoleName="r", AssumeRolePolicyDocument=TRUST)
    iam.attach_role_policy(RoleName="r", PolicyArn=arn)
    iam.create_user(UserName="u")
    iam.attach_user_policy(UserName="u", PolicyArn=arn)
    iam.create_group(GroupName="g")
    iam.attach_group_policy(GroupName="g", PolicyArn=arn)
    found = pc.check_admin_access_attached()
    assert ids(found) == ["IAM-002"] * 3
    assert {f.resource for f in found} == {"role/r", "user/u", "group/g"}
    assert all(f.severity == pc.Severity.CRITICAL for f in found)


def test_no_admin_attachment_means_no_finding(aws):
    boto3.client("iam").create_role(RoleName="r", AssumeRolePolicyDocument=TRUST)
    assert pc.check_admin_access_attached() == []


def test_missing_managed_policy_is_treated_as_nothing_attached():
    """Some emulators do not ship AWS-managed policies; that must not break the check."""
    err = ClientError({"Error": {"Code": "NoSuchEntity", "Message": "no"}}, "ListEntitiesForPolicy")
    with mock.patch.object(pc, "_pages", side_effect=err), mock.patch.object(pc, "_client"):
        assert pc.check_admin_access_attached() == []


# --- security groups ---------------------------------------------------------------

def _sg(ec2, **permission):
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="t", Description="t", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[permission])
    return sg


def test_sg_open_to_ipv4_world_is_high(aws):
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    sg = _sg(ec2, IpProtocol="tcp", FromPort=22, ToPort=22, IpRanges=[{"CidrIp": "0.0.0.0/0"}])
    found = pc.check_security_groups_open_to_world()
    assert [f.resource for f in found] == [sg] and "22-22" in found[0].description


def test_sg_open_to_ipv6_world_is_high(aws):
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    sg = _sg(ec2, IpProtocol="-1", Ipv6Ranges=[{"CidrIpv6": "::/0"}])
    found = pc.check_security_groups_open_to_world()
    assert [f.resource for f in found] == [sg] and "::/0" in found[0].description


def test_sg_open_to_a_private_cidr_is_fine(aws):
    ec2 = boto3.client("ec2", region_name="eu-west-1")
    _sg(ec2, IpProtocol="tcp", FromPort=22, ToPort=22, IpRanges=[{"CidrIp": "10.0.0.0/8"}])
    assert pc.check_security_groups_open_to_world() == []


# --- "could not look" must never read as "all clear" -----------------------------------

DENIED = ClientError({"Error": {"Code": "AccessDenied", "Message": "nope"}}, "Op")


@pytest.fixture
def everything_denied():
    client = mock.MagicMock()
    client.list_buckets.side_effect = DENIED
    with mock.patch.object(pc, "_client", return_value=client), \
         mock.patch.object(pc, "_pages", side_effect=DENIED):
        yield


def test_access_denied_is_reported_as_a_check_error(everything_denied):
    findings = pc.run_all_checks()
    assert findings and all(f.is_check_error for f in findings)
    assert all("UNKNOWN" in f.description for f in findings)
    assert {f.check_id for f in findings} == {"S3-000", "IAM-000", "SG-000"}


def test_unrunnable_checks_fail_the_build(everything_denied, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["posture_check", "--fail-on-critical"])
    assert pc.main() == 1
    assert "could not run" in capsys.readouterr().err


def test_unrunnable_checks_do_not_fail_without_the_flag(everything_denied, monkeypatch):
    monkeypatch.setattr("sys.argv", ["posture_check"])
    assert pc.main() == 0


def test_unreachable_endpoint_is_a_finding_not_a_traceback():
    boom = EndpointConnectionError(endpoint_url="http://localhost:4566")
    with mock.patch.object(pc, "_client", side_effect=boom):
        findings = pc.run_all_checks()
    assert findings and all(f.check_id == "CHECK-000" for f in findings)
    assert pc.should_fail(findings)


def test_an_unreadable_bucket_is_not_misreported_as_unencrypted(aws):
    hardened_bucket()
    real = boto3.client("s3", region_name="eu-west-1")
    wrapped = mock.MagicMock(wraps=real)
    wrapped.get_bucket_encryption.side_effect = DENIED
    with mock.patch.object(pc, "_client", return_value=wrapped):
        found = pc.check_public_s3_buckets()
    assert ids(found) == ["S3-000"]


# --- exit codes and output ---------------------------------------------------------

def test_high_findings_alone_do_not_fail_the_build():
    high = pc.Finding("SG-001", pc.Severity.HIGH, "sg-1", "d", "r")
    assert not pc.should_fail([high])
    assert pc.should_fail([pc.Finding("S3-001", pc.Severity.CRITICAL, "b", "d", "r")])


def test_critical_finding_fails_with_flag_and_passes_without(aws, monkeypatch):
    boto3.client("iam").create_policy(PolicyName="admin", PolicyDocument=doc(allow("*")))
    monkeypatch.setattr("sys.argv", ["posture_check", "--fail-on-critical"])
    assert pc.main() == 1
    monkeypatch.setattr("sys.argv", ["posture_check"])
    assert pc.main() == 0


def test_clean_account_exits_zero_and_says_so(aws, monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["posture_check", "--fail-on-critical"])
    assert pc.main() == 0
    assert "Posture check passed" in capsys.readouterr().out


def test_json_output_round_trips(aws, monkeypatch, tmp_path):
    boto3.client("iam").create_policy(PolicyName="admin", PolicyDocument=doc(allow("*")))
    out = tmp_path / "findings.json"
    monkeypatch.setattr("sys.argv", ["posture_check", "--json", str(out)])
    pc.main()
    data = json.loads(out.read_text())
    assert data[0]["check_id"] == "IAM-001" and data[0]["severity"] == "CRITICAL"
