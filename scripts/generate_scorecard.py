#!/usr/bin/env python3
"""Deterministic SOC 2 security scorecard generator."""

import json
import pathlib
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from check_oidc_trust import audit_trust_policy  # noqa: E402
from simulate_oidc_sts import run_simulation_suite  # noqa: E402

VERIFICATION_ENGINE_LABEL = "AWS-CICD-Security-Baseline v1.0.0 (Deterministic Gate)"

CONTROL_MATRIX = [
    {
        "num": 1,
        "control": "Ambient `GITHUB_TOKEN` Scope",
        "red": "`permissions: write-all`",
        "green": "`permissions: {}` + job-level `id-token: write, contents: read`",
        "soc2": "SOC 2 CC6.1, CC6.6",
        "vanta_drata": "GitHub Actions Least-Privilege Token Permissions / CI-CD Access Control",
    },
    {
        "num": 2,
        "control": "Cloud Authentication",
        "red": "`AWS_ACCESS_KEY_ID` static secrets",
        "green": "Short-lived OIDC federation via `sts:AssumeRoleWithWebIdentity`",
        "soc2": "SOC 2 CC6.1, CC6.6",
        "vanta_drata": "No Long-Lived IAM Access Keys in CI/CD Secrets",
    },
    {
        "num": 3,
        "control": "Third-Party Action Integrity",
        "red": "Mutable `@v4` tags",
        "green": "Immutable 40-char commit SHAs",
        "soc2": "SOC 2 CC6.6, CC7.1",
        "vanta_drata": "Supply-Chain Dependency Pinning / Change Management Integrity",
    },
    {
        "num": 4,
        "control": "Git Credential Hygiene",
        "red": "Default persisted token",
        "green": "`persist-credentials: false`",
        "soc2": "SOC 2 CC6.1",
        "vanta_drata": "Ephemeral Credential Lifecycle / Workspace Token Isolation",
    },
    {
        "num": 5,
        "control": "Untrusted Input Handling",
        "red": "Direct `${{ github.event.pull_request.title }}` in `run:`",
        "green": "`env:` indirection",
        "soc2": "SOC 2 CC6.6, CC7.1",
        "vanta_drata": "CI/CD Code Injection Prevention / Secure Build Pipeline",
    },
    {
        "num": 6,
        "control": "OIDC Audience & Wildcard Lock",
        "red": "Missing `aud` + `repo:acme-corp/*`",
        "green": "`StringEquals` on `aud = sts.amazonaws.com` & exact `sub`",
        "soc2": "SOC 2 CC6.1",
        "vanta_drata": "Federated Trust Boundary & Confused-Deputy Prevention",
    },
    {
        "num": 7,
        "control": "July 2026 Immutable Identity Pinning",
        "red": "Mutable repo names",
        "green": "`repo:org@<org_id>/repo@<repo_id>` (+ optional `repository_id` / `repository_owner_id` with AWS custom OIDC claim mapping)",
        "soc2": "SOC 2 CC6.1, CC6.6",
        "vanta_drata": "Immutable Workload Identity Pinning (Anti-Rename/Transfer Hijack)",
    },
    {
        "num": 8,
        "control": "CloudTrail Session Attribution & IAM Least Privilege",
        "red": "Unconstrained session + broad access",
        "green": "`sts:RoleSessionName = gh-payments-api-*` + explicit S3/ECS/PassRole ARNs",
        "soc2": "SOC 2 CC6.1, CC7.2",
        "vanta_drata": "Audit Trail Attribution & Least-Privilege IAM Resource Scoping",
    },
]


def _load_policy(relative_path: str) -> dict:
    path = REPO_ROOT / relative_path
    return json.loads(path.read_text(encoding="utf-8"))


def _escape_md(text: str) -> str:
    return text.replace("|", "\\|").replace("\n", " ")


def build_scorecard_markdown() -> str:
    """Evaluate baseline artifacts and render deterministic SCORECARD.md."""
    legacy_rel = "01-vulnerable-pipeline/trust-policy-legacy-mutable.json"
    hardened_rel = "02-hardened-production/trust-policy-hardened.json"

    legacy_policy = _load_policy(legacy_rel)
    hardened_policy = _load_policy(hardened_rel)

    legacy_audit = audit_trust_policy(
        legacy_policy, role_name="trust-policy-legacy-mutable.json"
    )
    hardened_audit = audit_trust_policy(
        hardened_policy, role_name="trust-policy-hardened.json"
    )
    sim_result = run_simulation_suite()

    legacy_total = len(legacy_audit["checks"])
    legacy_failed = len(legacy_audit["failed_rules"])
    hardened_total = len(hardened_audit["checks"])
    hardened_passed = sum(
        1 for chk in hardened_audit["checks"] if chk["status"] == "PASS"
    )

    lines = [
        "# AWS CI/CD OIDC Security & Compliance Scorecard",
        "",
        f"> **Verification Engine:** `{VERIFICATION_ENGINE_LABEL}`  ",
        "> **Scope:** GitHub Actions OIDC Federation (`token.actions.githubusercontent.com`) -> AWS IAM (`sts:AssumeRoleWithWebIdentity`)",
        "",
        "## Executive Verification Summary",
        "",
        "| Verification Gate | Target Artifact | Result | Severity / Score | Summary |",
        "| :--- | :--- | :--- | :--- | :--- |",
        (
            f"| Legacy Trust Policy Audit | `{legacy_rel}` | "
            f"{'PASS' if legacy_audit['passed'] else 'FAIL'} | "
            f"`{legacy_audit['severity']}` | "
            f"{legacy_failed}/{legacy_total} OIDC rules failed ({', '.join(legacy_audit['failed_rules'])}) |"
        ),
        (
            f"| Hardened Trust Policy Audit | `{hardened_rel}` | "
            f"{'PASS' if hardened_audit['passed'] else 'FAIL'} | "
            f"`{hardened_audit['severity']}` | "
            f"{hardened_passed}/{hardened_total} OIDC rules passed |"
        ),
        (
            "| Offline STS Policy Simulation | `scripts/simulate_oidc_sts.py` | "
            f"{'PASS' if sim_result['passed'] else 'FAIL'} | "
            f"`{sim_result['passed_count']}/{sim_result['total']}` | "
            f"{sim_result['passed_count']}/{sim_result['total']} security assertions matched |"
        ),
        "",
        "## Red-to-Green Control Matrix (SOC 2 & Vanta / Drata Mapping)",
        "",
        "| # | Control Area | Red (Vulnerable Baseline) | Green (Hardened Production) | SOC 2 Criteria | Vanta / Drata Automated Check |",
        "| :---: | :--- | :--- | :--- | :--- | :--- |",
    ]

    for row in CONTROL_MATRIX:
        lines.append(
            f"| {row['num']} | {row['control']} | {row['red']} | {row['green']} | "
            f"`{row['soc2']}` | {row['vanta_drata']} |"
        )

    lines.extend(
        [
            "",
            "## Live OIDC Trust Rule Audit (`OIDC-001` through `OIDC-006`)",
            "",
            "| Rule ID | Severity | Control Name | Legacy Policy | Hardened Policy | Hardened Detail |",
            "| :--- | :--- | :--- | :---: | :---: | :--- |",
        ]
    )

    legacy_by_id = {c["rule_id"]: c for c in legacy_audit["checks"]}
    for h_check in hardened_audit["checks"]:
        rid = h_check["rule_id"]
        l_check = legacy_by_id.get(rid, {"status": "N/A"})
        lines.append(
            f"| `{rid}` | `{h_check['severity']}` | {_escape_md(h_check['name'])} | "
            f"**{l_check['status']}** | **{h_check['status']}** | "
            f"{_escape_md(h_check['detail'])} |"
        )

    lines.extend(
        [
            "",
            "## Offline STS Simulation Results (`SCN-01` through `SCN-06`)",
            "",
            "> Simulated offline IAM condition evaluation (`0` AWS API calls executed, validated against `scripts/fixtures/sts_golden.json`). For real sandbox captures, see `03-real-sandbox-proof/` (Sanitized Reference Artifacts).",
            "",
            "| ID | Scenario | Legacy Policy | Hardened Policy | Expected (Legacy/Hardened) | Assertion | Security Note |",
            "| :--- | :--- | :---: | :---: | :---: | :---: | :--- |",
        ]
    )

    for scn in sim_result["scenarios"]:
        legacy_label = (
            f"{scn['legacy_actual']} (Breach)"
            if scn["legacy_actual"] == "ALLOW" and scn["hardened_actual"] != "ALLOW"
            else scn["legacy_actual"]
        )
        lines.append(
            f"| `{scn['id']}` | {_escape_md(scn['name'])} | "
            f"{legacy_label} | {scn['hardened_actual']} | "
            f"`{scn['legacy_expected']} / {scn['hardened_expected']}` | "
            f"**{'PASS' if scn['passed'] else 'FAIL'}** | "
            f"{_escape_md(scn.get('note', ''))} |"
        )

    lines.append("")
    return "\n".join(lines)


def main() -> int:
    markdown = build_scorecard_markdown()
    out_path = REPO_ROOT / "SCORECARD.md"
    out_path.write_bytes(markdown.encode("utf-8"))
    print(f"[PASS] Generated {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
