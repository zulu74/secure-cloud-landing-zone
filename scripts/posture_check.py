#!/usr/bin/env python3
"""
posture_check.py — continuous cloud security posture baseline.

Runs a small set of checks against a live AWS (or LocalStack) account
and reports findings, loosely modeled on CIS AWS Foundations Benchmark
controls. This is the "detect drift after deploy" half of DevSecOps —
the IaC scanners in the CI pipeline catch bad config before it ships;
this catches bad config that shows up afterwards (manual console
changes, a policy edited outside Terraform, etc.).

Checks
    S3-001  CRITICAL  bucket does not fully block public access
    S3-002  HIGH      bucket has no default encryption
    IAM-001 CRITICAL  Allow Action:* on Resource:* (customer-managed OR inline
                      policy on a role, user or group)
    IAM-002 CRITICAL  the AWS-managed AdministratorAccess policy is attached
    IAM-004 CRITICAL  Allow with NotAction on a wildcard resource (everything except a few actions)
    IAM-003 HIGH      Allow service-wide wildcard (e.g. iam:*, s3:*) on Resource:*
    SG-001  HIGH      security group allows ingress from 0.0.0.0/0 or ::/0

A check that cannot run (AccessDenied, throttling, endpoint down) is reported
as a "-000" finding. "I could not look" is not the same as "I looked and it is
fine", so --fail-on-critical treats an unrunnable check as a failure too.

Usage:
    python scripts/posture_check.py                 # print findings, exit 0
    python scripts/posture_check.py --fail-on-critical
    python scripts/posture_check.py --json out.json

Not implemented yet: filing findings as GitHub Issues (see the README's
"Next steps").
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from enum import Enum
from typing import Any, Iterator

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"
CHECK_ERROR_SUFFIX = "-000"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


@dataclasses.dataclass
class Finding:
    check_id: str
    severity: Severity
    resource: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        d = dataclasses.asdict(self)
        d["severity"] = self.severity.value
        return d

    @property
    def is_check_error(self) -> bool:
        return self.check_id.endswith(CHECK_ERROR_SUFFIX)


def _client(service: str):
    endpoint = os.environ.get("AWS_ENDPOINT_URL")
    return boto3.client(
        service,
        endpoint_url=endpoint,
        config=Config(retries={"max_attempts": 3, "mode": "standard"}),
    )


def _check_error(prefix: str, resource: str, action: str, exc: Exception) -> Finding:
    return Finding(
        f"{prefix}{CHECK_ERROR_SUFFIX}",
        Severity.HIGH,
        resource,
        f"Could not {action}: {exc}. The result for this check is UNKNOWN, not clean.",
        "Verify the credentials, permissions and endpoint used by the posture-check role.",
    )


def _pages(client, operation: str, **kwargs) -> Iterator[dict]:
    """Yield every page of a paginated API call (list_* calls return at most ~100 items)."""
    yield from client.get_paginator(operation).paginate(**kwargs)


def _as_list(value) -> list:
    if value is None:
        return []
    return [value] if isinstance(value, str) else list(value)


# ---------------------------------------------------------------------------
# Checks — each returns a list[Finding]; add new checks here and register
# them in CHECKS at the bottom. Keeping each check a pure function makes
# them trivial to unit test in isolation.
# ---------------------------------------------------------------------------


def check_public_s3_buckets() -> list[Finding]:
    """CIS 2.1.x-ish: S3 buckets must block public access and be encrypted."""
    s3 = _client("s3")
    findings: list[Finding] = []

    try:
        buckets = s3.list_buckets().get("Buckets", [])
    except ClientError as exc:
        return [_check_error("S3", "s3", "list buckets", exc)]

    for bucket in buckets:
        name = bucket["Name"]
        resource = f"s3://{name}"

        blocked: bool | None
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            blocked = all(
                pab.get(k, False)
                for k in (
                    "BlockPublicAcls",
                    "BlockPublicPolicy",
                    "IgnorePublicAcls",
                    "RestrictPublicBuckets",
                )
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                blocked = False
            else:
                blocked = None
                findings.append(_check_error("S3", resource, "read the public access block", exc))

        if blocked is False:
            findings.append(
                Finding(
                    "S3-001",
                    Severity.CRITICAL,
                    resource,
                    "Bucket does not fully block public access.",
                    "Attach an aws_s3_bucket_public_access_block resource "
                    "with all four settings enabled.",
                )
            )

        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            rules = enc["ServerSideEncryptionConfiguration"]["Rules"]
            encrypted = bool(rules)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                encrypted = False
            else:
                encrypted = True  # unknown, reported below; do not also claim "unencrypted"
                findings.append(_check_error("S3", resource, "read the bucket encryption", exc))

        if not encrypted:
            findings.append(
                Finding(
                    "S3-002",
                    Severity.HIGH,
                    resource,
                    "Bucket has no default server-side encryption configured.",
                    "Attach aws_s3_bucket_server_side_encryption_configuration.",
                )
            )

    return findings


def _is_broad_resource(resource: str) -> bool:
    """True for "*" and for ARNs whose resource part is only wildcards.

    "arn:aws:s3:::*" covers every bucket and object, so it is as broad as "*"
    for that service. An account-scoped ARN or a named resource is not flagged.
    """
    if resource == "*":
        return True
    parts = resource.split(":")
    return resource.startswith("arn:") and len(parts) >= 6 and all(
        part in ("", "*") for part in parts[3:]
    )


def _policy_findings(doc: dict, resource: str) -> list[Finding]:
    """Flag over-broad Allow statements in one policy document."""
    findings: list[Finding] = []
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        actions = _as_list(stmt.get("Action"))
        resources = _as_list(stmt.get("Resource"))
        if not any(_is_broad_resource(r) for r in resources):
            continue

        if "NotAction" in stmt:
            # Allow + NotAction means "everything except these": effectively
            # admin minus a few actions, and easy to miss in review.
            findings.append(
                Finding(
                    "IAM-004",
                    Severity.CRITICAL,
                    resource,
                    "Policy uses Allow with NotAction on a wildcard resource "
                    "(grants every action except the ones listed).",
                    "Replace NotAction with an explicit Action list and scope the resource.",
                )
            )
        elif "*" in actions:
            findings.append(
                Finding(
                    "IAM-001",
                    Severity.CRITICAL,
                    resource,
                    "Policy grants Action:* on Resource:* (full admin).",
                    "Scope the policy to specific actions and resource ARNs.",
                )
            )
        else:
            wide = sorted(a for a in actions if a.endswith(":*"))
            if wide:
                findings.append(
                    Finding(
                        "IAM-003",
                        Severity.HIGH,
                        resource,
                        f"Policy grants service-wide {', '.join(wide)} on Resource:*.",
                        "Scope the actions to what the workload needs and the resource to specific ARNs.",
                    )
                )
    return findings


def check_iam_wildcard_policies() -> list[Finding]:
    """CIS 1.16-ish: no policy, managed or inline, may grant broad access on every resource."""
    iam = _client("iam")
    findings: list[Finding] = []

    # Customer-managed policies.
    try:
        for page in _pages(iam, "list_policies", Scope="Local"):
            for policy in page["Policies"]:
                arn = policy["Arn"]
                try:
                    doc = iam.get_policy_version(
                        PolicyArn=arn, VersionId=policy["DefaultVersionId"]
                    )["PolicyVersion"]["Document"]
                except ClientError as exc:
                    findings.append(_check_error("IAM", arn, "read the policy", exc))
                    continue
                findings.extend(_policy_findings(doc, arn))
    except ClientError as exc:
        findings.append(_check_error("IAM", "iam", "list policies", exc))

    # Inline policies on roles, users and groups: a role can carry full admin
    # in an inline policy that never shows up in list_policies.
    kinds = (
        ("role", "list_roles", "Roles", "RoleName", "list_role_policies", "get_role_policy"),
        ("user", "list_users", "Users", "UserName", "list_user_policies", "get_user_policy"),
        ("group", "list_groups", "Groups", "GroupName", "list_group_policies", "get_group_policy"),
    )
    for kind, lister, key, name_key, list_inline, get_inline in kinds:
        try:
            entities = [e for page in _pages(iam, lister) for e in page[key]]
        except ClientError as exc:
            findings.append(_check_error("IAM", "iam", f"list {kind}s", exc))
            continue

        for entity in entities:
            name = entity[name_key]
            try:
                policy_names = [
                    n for page in _pages(iam, list_inline, **{name_key: name}) for n in page["PolicyNames"]
                ]
                for policy_name in policy_names:
                    doc = getattr(iam, get_inline)(**{name_key: name, "PolicyName": policy_name})[
                        "PolicyDocument"
                    ]
                    findings.extend(
                        _policy_findings(doc, f"{entity['Arn']} (inline policy {policy_name})")
                    )
            except ClientError as exc:
                findings.append(
                    _check_error("IAM", entity["Arn"], f"read inline policies of {kind} {name}", exc)
                )

    return findings


def check_admin_access_attached() -> list[Finding]:
    """CIS 1.16: the AWS-managed AdministratorAccess policy should not be attached to anything."""
    iam = _client("iam")
    findings: list[Finding] = []

    try:
        for page in _pages(iam, "list_entities_for_policy", PolicyArn=ADMIN_POLICY_ARN):
            for kind, key, name_key in (
                ("role", "PolicyRoles", "RoleName"),
                ("user", "PolicyUsers", "UserName"),
                ("group", "PolicyGroups", "GroupName"),
            ):
                for entity in page.get(key, []):
                    findings.append(
                        Finding(
                            "IAM-002",
                            Severity.CRITICAL,
                            f"{kind}/{entity[name_key]}",
                            "AWS-managed AdministratorAccess policy is attached.",
                            "Detach it and grant only the specific permissions this identity needs.",
                        )
                    )
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return []  # the managed policy is not present in this account/emulator: nothing attached
        return [_check_error("IAM", ADMIN_POLICY_ARN, "list entities with AdministratorAccess", exc)]

    return findings


def check_security_groups_open_to_world() -> list[Finding]:
    """CIS 5.2/5.3: no security group should allow ingress from the whole internet (IPv4 or IPv6)."""
    ec2 = _client("ec2")
    findings: list[Finding] = []

    try:
        sgs = [sg for page in _pages(ec2, "describe_security_groups") for sg in page["SecurityGroups"]]
    except ClientError as exc:
        return [_check_error("SG", "ec2", "describe security groups", exc)]

    for sg in sgs:
        for perm in sg.get("IpPermissions", []):
            open_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
            open_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
            if open_v4 or open_v6:
                source = "0.0.0.0/0" if open_v4 else "::/0"
                findings.append(
                    Finding(
                        "SG-001",
                        Severity.HIGH,
                        sg.get("GroupId", "unknown"),
                        f"Security group '{sg.get('GroupName')}' allows ingress "
                        f"from {source} on port range "
                        f"{perm.get('FromPort', 'all')}-{perm.get('ToPort', 'all')}.",
                        "Restrict ingress to specific CIDRs or security groups; "
                        "never the whole internet except for a fronting load balancer on 443.",
                    )
                )

    return findings


CHECKS = [
    check_public_s3_buckets,
    check_iam_wildcard_policies,
    check_admin_access_attached,
    check_security_groups_open_to_world,
]


def run_all_checks() -> list[Finding]:
    findings: list[Finding] = []
    for check in CHECKS:
        try:
            findings.extend(check())
        except (BotoCoreError, ClientError) as exc:
            # e.g. endpoint unreachable. Report it instead of crashing with a traceback
            # that a pipeline might treat differently from a finding.
            findings.append(_check_error("CHECK", check.__name__, "run this check", exc))
    return findings


def print_report(findings: list[Finding]) -> None:
    if not findings:
        print("✅ Posture check passed — no findings.")
        return

    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3}
    for f in sorted(findings, key=lambda f: order[f.severity]):
        print(f"[{f.severity.value}] {f.check_id} — {f.resource}")
        print(f"    {f.description}")
        print(f"    → {f.remediation}\n")

    counts = {s: sum(1 for f in findings if f.severity == s) for s in Severity}
    print("Summary:", ", ".join(f"{s.value}={counts[s]}" for s in Severity if counts[s]))


def should_fail(findings: list[Finding]) -> bool:
    """True if the build must fail: a CRITICAL finding, or a check that could not run."""
    return any(f.severity == Severity.CRITICAL or f.is_check_error for f in findings)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--fail-on-critical", action="store_true",
                        help="Exit non-zero if any CRITICAL finding is present, or if any "
                             "check could not run (an unknown result is not a pass).")
    parser.add_argument("--json", metavar="PATH",
                        help="Also write findings as JSON to this path.")
    args = parser.parse_args()

    findings = run_all_checks()
    print_report(findings)

    if args.json:
        with open(args.json, "w") as fh:
            json.dump([f.to_dict() for f in findings], fh, indent=2)

    if args.fail_on_critical and should_fail(findings):
        print("\n❌ Failing build: a CRITICAL finding, or a check that could not run.", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
