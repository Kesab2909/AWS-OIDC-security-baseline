#!/usr/bin/env python3
"""Account-wide read-only AWS IAM OIDC blast-radius scanner."""

import argparse
import datetime
import json
import pathlib
import shutil
import subprocess
import sys
import urllib.parse

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_oidc_trust import audit_trust_policy  # noqa: E402

GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"

REMEDIATION_PRIORITY = {
    "CRITICAL": "P0 — Immediate (Block org-wide/confused-deputy exposure)",
    "HIGH": "P1 — Urgent (Pin immutable @<id> / repository_id)",
    "MEDIUM": "P2 — Hardening (Enforce RoleSessionName)",
    "PASS": "OK — Compliant",
}

SEVERITY_ORDER = {
    "CRITICAL": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "PASS": 3,
}


def _load_json_file(path: pathlib.Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _build_demo_roles() -> list[dict]:
    legacy_policy = _load_json_file(
        REPO_ROOT / "01-vulnerable-pipeline" / "trust-policy-legacy-mutable.json"
    )
    hardened_policy = _load_json_file(
        REPO_ROOT / "02-hardened-production" / "trust-policy-hardened.json"
    )

    billing_mutable_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "MutableGitHubNameOidcTrust",
                "Effect": "Allow",
                "Principal": {
                    "Federated": (
                        "arn:aws:iam::123456789012:oidc-provider/"
                        "token.actions.githubusercontent.com"
                    )
                },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
                        "token.actions.githubusercontent.com:sub": (
                            "repo:acme-corp/billing-service:ref:refs/heads/main"
                        ),
                    },
                    "StringLike": {
                        "sts:RoleSessionName": "gh-billing-*",
                    },
                },
            }
        ],
    }

    staging_no_aud_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ImmutableSubWithoutAudienceOrSession",
                "Effect": "Allow",
                "Principal": {
                    "Federated": (
                        "arn:aws:iam::123456789012:oidc-provider/"
                        "token.actions.githubusercontent.com"
                    )
                },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        "token.actions.githubusercontent.com:sub": (
                            "repo:acme-corp@1048576/checkout-web@4411223:"
                            "ref:refs/heads/staging"
                        ),
                    }
                },
            }
        ],
    }

    return [
        {
            "RoleName": "gh-actions-legacy-org-admin",
            "Arn": "arn:aws:iam::123456789012:role/gh-actions-legacy-org-admin",
            "AssumeRolePolicyDocument": legacy_policy,
        },
        {
            "RoleName": "gh-actions-billing-mutable",
            "Arn": "arn:aws:iam::123456789012:role/gh-actions-billing-mutable",
            "AssumeRolePolicyDocument": billing_mutable_policy,
        },
        {
            "RoleName": "gh-actions-staging-no-aud",
            "Arn": "arn:aws:iam::123456789012:role/gh-actions-staging-no-aud",
            "AssumeRolePolicyDocument": staging_no_aud_policy,
        },
        {
            "RoleName": "gh-actions-payments-api-prod",
            "Arn": "arn:aws:iam::123456789012:role/gh-actions-payments-api-prod",
            "AssumeRolePolicyDocument": hardened_policy,
        },
    ]


def _decode_policy_document(raw_doc: object):
    if isinstance(raw_doc, dict):
        return raw_doc
    if isinstance(raw_doc, str):
        text = raw_doc.strip()
        if not text:
            return None
        try:
            parsed = json.loads(text)
            return parsed if isinstance(parsed, dict) else None
        except json.JSONDecodeError:
            decoded = urllib.parse.unquote(text)
            try:
                parsed = json.loads(decoded)
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def _references_github_oidc(policy_doc: dict) -> bool:
    return GITHUB_OIDC_HOST in json.dumps(policy_doc).lower()


def _run_aws_json(args: list[str], profile: str = None) -> tuple[int, object, str]:
    cmd = ["aws", *args]
    if profile:
        cmd.extend(["--profile", profile])
    cmd.extend(["--output", "json"])
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return proc.returncode, None, proc.stderr.strip() or proc.stdout.strip()
    try:
        data = json.loads(proc.stdout)
        return 0, data if isinstance(data, dict) else None, ""
    except json.JSONDecodeError as exc:
        return 1, None, f"Failed to parse AWS CLI JSON output: {exc}"


def _fetch_live_aws_roles(profile: str = None) -> tuple[str, list[dict]]:
    if not shutil.which("aws"):
        print(
            "[ERROR] AWS CLI ('aws') was not found on PATH. "
            "Install AWS CLI and run 'aws configure', or use '--demo' for offline verification.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    account_id = "unknown"
    sts_rc, sts_data, _ = _run_aws_json(["sts", "get-caller-identity"], profile)
    if sts_rc == 0 and sts_data and isinstance(sts_data.get("Account"), str):
        account_id = sts_data["Account"]

    iam_rc, iam_data, iam_err = _run_aws_json(["iam", "list-roles"], profile)
    if iam_rc != 0 or iam_data is None:
        print(
            f"[ERROR] Failed to list IAM roles via AWS CLI: {iam_err or 'unknown error'}. "
            "Verify credentials with 'aws configure' or pass '--demo' for offline verification.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    roles = iam_data.get("Roles", [])
    if not isinstance(roles, list):
        roles = []
    return account_id, [role for role in roles if isinstance(role, dict)]


def evaluate_roles(roles: list[dict], account_id: str, mode: str, profile: str = None) -> dict:
    findings = []
    for role in roles:
        role_name = role.get("RoleName") or "<unknown-role>"
        role_arn = role.get("Arn") or ""
        policy_doc = _decode_policy_document(role.get("AssumeRolePolicyDocument"))
        if policy_doc is None or not _references_github_oidc(policy_doc):
            continue
        audit_result = audit_trust_policy(policy_doc, role_name=role_name)
        findings.append(
            {
                "role_name": role_name,
                "role_arn": role_arn,
                "passed": audit_result["passed"],
                "severity": audit_result["severity"],
                "failed_rules": audit_result["failed_rules"],
                "remediation_priority": REMEDIATION_PRIORITY[audit_result["severity"]],
                "checks": audit_result["checks"],
            }
        )

    findings.sort(key=lambda item: (SEVERITY_ORDER.get(item["severity"], 99), item["role_name"]))

    severity_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "PASS": 0}
    for item in findings:
        sev = item["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    vulnerable_count = sum(1 for item in findings if not item["passed"])
    compliant_count = sum(1 for item in findings if item["passed"])

    return {
        "account_id": account_id,
        "mode": mode,
        "profile": profile,
        "scanned_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_iam_roles_inspected": len(roles),
        "oidc_role_count": len(findings),
        "vulnerable_count": vulnerable_count,
        "compliant_count": compliant_count,
        "severity_counts": severity_counts,
        "findings": findings,
    }


def _format_blast_radius_report(report: dict) -> str:
    lines = [
        f"Account-Wide OIDC Blast-Radius Summary (Account: {report['account_id']}, Mode: {report['mode']})",
        "",
    ]

    rows = []
    for finding in report["findings"]:
        failed = ", ".join(finding["failed_rules"]) if finding["failed_rules"] else "-"
        rows.append(
            (
                finding["role_name"],
                finding["severity"],
                failed,
                finding["remediation_priority"],
            )
        )

    headers = ("Role Name", "Severity", "Failed Rules", "Remediation Priority")
    widths = [
        max([len(headers[i])] + [len(row[i]) for row in rows])
        for i in range(4)
    ]

    def fmt_row(cols: tuple[str, str, str, str]) -> str:
        return " | ".join(cols[i].ljust(widths[i]) for i in range(4))

    header_line = fmt_row(headers)
    separator_line = "-+-".join("-" * w for w in widths)
    lines.append(header_line)
    lines.append(separator_line)
    if rows:
        for row in rows:
            lines.append(fmt_row(row))
    else:
        lines.append("(No IAM roles referencing token.actions.githubusercontent.com found)")

    lines.append("")
    lines.append(
        f"Scanned {report['oidc_role_count']} OIDC-federated roles: "
        f"{report['vulnerable_count']} vulnerable, {report['compliant_count']} compliant"
    )
    return "\n".join(lines)


def _demo_baseline_matches(report: dict) -> bool:
    expected = {
        "gh-actions-legacy-org-admin": ("CRITICAL", 6),
        "gh-actions-billing-mutable": ("HIGH", 1),
        "gh-actions-staging-no-aud": ("CRITICAL", 2),
        "gh-actions-payments-api-prod": ("PASS", 0),
    }
    if report["oidc_role_count"] != len(expected):
        return False
    for finding in report["findings"]:
        exp = expected.get(finding["role_name"])
        if exp is None:
            return False
        if finding["severity"] != exp[0] or len(finding["failed_rules"]) != exp[1]:
            return False
    return True


def main(argv: list[str] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only AWS IAM account-wide GitHub OIDC blast-radius scanner."
    )
    parser.add_argument(
        "--profile",
        default=None,
        help="Optional AWS CLI profile name for read-only IAM enumeration.",
    )
    parser.add_argument(
        "--json-out",
        type=pathlib.Path,
        default=None,
        help="Optional output path to write structured JSON scan report.",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run offline against 4 synthetic IAM roles in synthetic account 123456789012.",
    )
    args = parser.parse_args(argv)

    if args.demo:
        account_id = "123456789012"
        roles = _build_demo_roles()
        mode = "demo"
    else:
        account_id, roles = _fetch_live_aws_roles(args.profile)
        mode = "aws-live"

    report = evaluate_roles(roles, account_id=account_id, mode=mode, profile=args.profile)
    print(_format_blast_radius_report(report))

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.demo:
        return 0 if _demo_baseline_matches(report) else 1
    return 0 if report["vulnerable_count"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
