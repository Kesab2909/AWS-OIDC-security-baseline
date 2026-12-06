#!/usr/bin/env python3
"""Custom-template-aware GitHub Actions OIDC trust policy auditor."""

import argparse
import json
import pathlib
import re
import sys

GITHUB_OIDC_HOST = "token.actions.githubusercontent.com"
ALLOWED_AUDIENCE = "sts.amazonaws.com"

RULE_METADATA = {
    "OIDC-001": {
        "name": "Audience Validation (aud)",
        "severity": "CRITICAL",
        "remediation": (
            "Add StringEquals condition enforcing "
            "'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com'."
        ),
    },
    "OIDC-002": {
        "name": "Org-Wide / Unbounded Wildcard Subject Ban",
        "severity": "CRITICAL",
        "remediation": (
            "Replace org-wide or unbounded StringLike subject wildcards "
            "('*', 'repo:*', 'repo:<org>/*', 'repo:<org>/<repo>:*') with "
            "explicit repository and branch/environment claims."
        ),
    },
    "OIDC-003": {
        "name": "Immutable Numeric Identity Pinning",
        "severity": "HIGH",
        "remediation": (
            "Pin sub claims to GitHub July 2026 immutable '@<id>' format "
            "('repo:<org>@<org_id>/<repo>@<repo_id>:...') or enforce StringEquals "
            "with purely numeric 'repository_owner_id' and 'repository_id' claims."
        ),
    },
    "OIDC-004": {
        "name": "Exact Condition Operator Enforcement (StringEquals)",
        "severity": "HIGH",
        "remediation": (
            "Use 'StringEquals' instead of 'StringLike' for "
            "'token.actions.githubusercontent.com:sub', 'repository_id', and "
            "'repository_owner_id'."
        ),
    },
    "OIDC-005": {
        "name": "Environment / Ref Scope Restriction",
        "severity": "HIGH",
        "remediation": (
            "Scope trust to an explicit ':ref:refs/heads/<branch>', "
            "':ref:refs/tags/<tag>', ':environment:<env>' in sub, or enforce "
            "'token.actions.githubusercontent.com:environment' / ':ref' via StringEquals."
        ),
    },
    "OIDC-006": {
        "name": "CloudTrail Session Traceability (sts:RoleSessionName)",
        "severity": "MEDIUM",
        "remediation": (
            "Constrain 'sts:RoleSessionName' via StringLike or StringEquals to a "
            "structured prefix (e.g., 'gh-<repo>-*'), never bare '*'."
        ),
    },
}

SEVERITY_RANK = {
    "PASS": 0,
    "MEDIUM": 1,
    "HIGH": 2,
    "CRITICAL": 3,
}

IMMUTABLE_SUB_RE = re.compile(
    r"^repo:[A-Za-z0-9_.-]+@[0-9]+/[A-Za-z0-9_.-]+@[0-9]+:.+$"
)
NUMERIC_ID_RE = re.compile(r"^[0-9]+$")
EXPLICIT_SUB_SCOPE_RE = re.compile(
    r"(?:^|:)(?:ref:refs/(?:heads|tags)/[^*?\s]+|environment:[^*?\s:]+)$"
)
CONCRETE_REF_RE = re.compile(r"^refs/(?:heads|tags)/[^*?\s]+$")
CONCRETE_ENV_RE = re.compile(r"^[^*?\s:]+$")
STRUCTURED_SESSION_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.:/@-]{1,}[A-Za-z0-9_.:/@*-]*$"
)


def _as_str_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _has_github_oidc_principal(principal: object) -> bool:
    if not isinstance(principal, dict):
        return False
    federated = _as_str_list(principal.get("Federated"))
    return any(GITHUB_OIDC_HOST in entry.lower() for entry in federated)


def _has_web_identity_action(action: object) -> bool:
    actions = [item.lower() for item in _as_str_list(action)]
    return any(
        item in ("sts:assumerolewithwebidentity", "sts:*", "*")
        for item in actions
    )


def _extract_github_statements(policy_doc: dict) -> list[dict]:
    if not isinstance(policy_doc, dict):
        return []
    raw_statements = policy_doc.get("Statement", [])
    if isinstance(raw_statements, dict):
        statements = [raw_statements]
    elif isinstance(raw_statements, list):
        statements = [stmt for stmt in raw_statements if isinstance(stmt, dict)]
    else:
        return []

    matched = []
    for stmt in statements:
        if (
            stmt.get("Effect") == "Allow"
            and _has_github_oidc_principal(stmt.get("Principal"))
            and _has_web_identity_action(stmt.get("Action"))
        ):
            matched.append(stmt)
    return matched


def _get_condition_entries(
    condition: dict, key: str
) -> list[tuple[str, list[str]]]:
    if not isinstance(condition, dict):
        return []
    target = key.lower()
    entries = []
    for operator, mapping in condition.items():
        if not isinstance(mapping, dict):
            continue
        for cond_key, cond_val in mapping.items():
            if isinstance(cond_key, str) and cond_key.lower() == target:
                entries.append((operator, _as_str_list(cond_val)))
    return entries


def _is_string_like_operator(operator: str) -> bool:
    return "stringlike" in operator.lower()


def _has_wildcard_chars(value: str) -> bool:
    return "*" in value or "?" in value


def _is_unbounded_sub(value: str) -> bool:
    if not value or value in ("*", "repo:*"):
        return True
    if not value.startswith("repo:"):
        return _has_wildcard_chars(value)
    remainder = value[len("repo:") :]
    parts = remainder.split(":", 1)
    repo_part = parts[0]
    if "/" not in repo_part or _has_wildcard_chars(repo_part):
        return True
    if len(parts) < 2 or not parts[1] or parts[1] in ("*", "ref:*", "environment:*") or parts[1].startswith("*"):
        return True
    return False


def _has_unbounded_scope_in_sub(value: str) -> bool:
    lowered = value.lower()
    if (
        lowered == "*"
        or lowered.endswith(":*")
        or ":ref:*" in lowered
        or ":environment:*" in lowered
    ):
        return True
    if ":ref:" in value:
        ref_part = value.split(":ref:", 1)[1]
        if _has_wildcard_chars(ref_part):
            return True
    if ":environment:" in value:
        env_part = value.split(":environment:", 1)[1]
        if _has_wildcard_chars(env_part):
            return True
    return False


def _statement_label(stmt: dict, index: int) -> str:
    sid = stmt.get("Sid")
    if isinstance(sid, str) and sid.strip():
        return f"Statement '{sid}'"
    return f"Statement #{index + 1}"


def _make_check(rule_id: str, passed: bool, detail: str) -> dict:
    meta = RULE_METADATA[rule_id]
    return {
        "rule_id": rule_id,
        "name": meta["name"],
        "status": "PASS" if passed else "FAIL",
        "severity": meta["severity"],
        "detail": detail,
        "remediation": meta["remediation"],
    }


def _check_oidc_001(statements: list[dict]) -> dict:
    failures = []
    for idx, stmt in enumerate(statements):
        label = _statement_label(stmt, idx)
        entries = _get_condition_entries(
            stmt.get("Condition", {}), f"{GITHUB_OIDC_HOST}:aud"
        )
        if not entries:
            failures.append(f"{label} is missing {GITHUB_OIDC_HOST}:aud condition")
            continue
        non_exact = [op for op, _ in entries if op != "StringEquals"]
        if non_exact:
            failures.append(
                f"{label} uses non-StringEquals operator(s) {non_exact} for aud"
            )
            continue
        aud_values = [val for _, vals in entries for val in vals]
        if not aud_values or any(val != ALLOWED_AUDIENCE for val in aud_values):
            failures.append(
                f"{label} allows unexpected audience value(s) {aud_values}"
            )
    if failures:
        return _make_check("OIDC-001", False, "; ".join(failures))
    return _make_check(
        "OIDC-001",
        True,
        f"All GitHub OIDC Allow statements enforce StringEquals {GITHUB_OIDC_HOST}:aud == '{ALLOWED_AUDIENCE}'.",
    )


def _check_oidc_002(statements: list[dict]) -> dict:
    failures = []
    for idx, stmt in enumerate(statements):
        label = _statement_label(stmt, idx)
        cond = stmt.get("Condition", {})
        sub_entries = _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:sub")
        repo_id_entries = _get_condition_entries(
            cond, f"{GITHUB_OIDC_HOST}:repository_id"
        )
        owner_id_entries = _get_condition_entries(
            cond, f"{GITHUB_OIDC_HOST}:repository_owner_id"
        )

        if not sub_entries and not (repo_id_entries and owner_id_entries):
            failures.append(
                f"{label} has neither sub nor repository_id/repository_owner_id constraints"
            )
            continue

        for op, vals in sub_entries:
            if _is_string_like_operator(op):
                bad_vals = [v for v in vals if _is_unbounded_sub(v)]
                if bad_vals or not vals:
                    failures.append(
                        f"{label} uses {op} with unbounded sub pattern(s) {bad_vals}"
                    )
            else:
                bad_vals = [v for v in vals if _is_unbounded_sub(v)]
                if bad_vals:
                    failures.append(
                        f"{label} contains unbounded sub value(s) {bad_vals}"
                    )
    if failures:
        return _make_check("OIDC-002", False, "; ".join(failures))
    return _make_check(
        "OIDC-002",
        True,
        "No org-wide or unbounded wildcard subject patterns detected.",
    )


def _check_oidc_003(statements: list[dict]) -> dict:
    failures = []
    modes = []
    for idx, stmt in enumerate(statements):
        label = _statement_label(stmt, idx)
        cond = stmt.get("Condition", {})
        sub_entries = _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:sub")
        sub_vals = [val for _, vals in sub_entries for val in vals]

        sub_immutable = bool(sub_vals) and all(
            IMMUTABLE_SUB_RE.match(val) for val in sub_vals
        )

        repo_id_entries = _get_condition_entries(
            cond, f"{GITHUB_OIDC_HOST}:repository_id"
        )
        owner_id_entries = _get_condition_entries(
            cond, f"{GITHUB_OIDC_HOST}:repository_owner_id"
        )
        repo_id_eq = [
            val for op, vals in repo_id_entries if op == "StringEquals" for val in vals
        ]
        owner_id_eq = [
            val for op, vals in owner_id_entries if op == "StringEquals" for val in vals
        ]
        repo_id_non_eq = [op for op, _ in repo_id_entries if op != "StringEquals"]
        owner_id_non_eq = [op for op, _ in owner_id_entries if op != "StringEquals"]

        numeric_claims_pinned = (
            not repo_id_non_eq
            and not owner_id_non_eq
            and bool(repo_id_eq)
            and bool(owner_id_eq)
            and all(NUMERIC_ID_RE.match(val) for val in repo_id_eq)
            and all(NUMERIC_ID_RE.match(val) for val in owner_id_eq)
        )

        if not (sub_immutable or numeric_claims_pinned):
            failures.append(
                f"{label} lacks immutable '@<id>' sub pinning and numeric StringEquals repository_id/repository_owner_id claims"
            )
        elif sub_immutable and numeric_claims_pinned:
            modes.append("immutable sub + numeric ID claims")
        elif sub_immutable:
            modes.append("immutable '@<id>' sub")
        else:
            modes.append("explicit numeric repository_id + repository_owner_id")

    if failures:
        return _make_check("OIDC-003", False, "; ".join(failures))
    return _make_check(
        "OIDC-003",
        True,
        f"Immutable numeric identity pinning verified ({', '.join(dict.fromkeys(modes))}).",
    )


def _check_oidc_004(statements: list[dict]) -> dict:
    identity_keys = (
        f"{GITHUB_OIDC_HOST}:sub",
        f"{GITHUB_OIDC_HOST}:repository_id",
        f"{GITHUB_OIDC_HOST}:repository_owner_id",
    )
    failures = []
    for idx, stmt in enumerate(statements):
        label = _statement_label(stmt, idx)
        cond = stmt.get("Condition", {})
        has_exact_identity = False
        stmt_bad = []
        for key in identity_keys:
            for op, vals in _get_condition_entries(cond, key):
                if op == "StringEquals" and vals:
                    has_exact_identity = True
                elif _is_string_like_operator(op) or op != "StringEquals":
                    stmt_bad.append(f"{key} uses {op}")
        if stmt_bad:
            failures.append(f"{label}: {', '.join(stmt_bad)}")
        elif not has_exact_identity:
            failures.append(
                f"{label} has no StringEquals identity condition on sub, repository_id, or repository_owner_id"
            )
    if failures:
        return _make_check("OIDC-004", False, "; ".join(failures))
    return _make_check(
        "OIDC-004",
        True,
        "All identity claims (sub, repository_id, repository_owner_id) use StringEquals.",
    )


def _has_valid_custom_scope(cond: dict) -> bool:
    env_entries = _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:environment")
    ref_entries = _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:ref")

    env_eq = [val for op, vals in env_entries if op == "StringEquals" for val in vals]
    ref_eq = [val for op, vals in ref_entries if op == "StringEquals" for val in vals]

    env_non_eq = [op for op, _ in env_entries if op != "StringEquals"]
    ref_non_eq = [op for op, _ in ref_entries if op != "StringEquals"]

    valid_env = bool(env_eq) and not env_non_eq and all(
        CONCRETE_ENV_RE.match(v) for v in env_eq
    )
    valid_ref = bool(ref_eq) and not ref_non_eq and all(
        CONCRETE_REF_RE.match(v) and not v.endswith("/") for v in ref_eq
    )
    return valid_env or valid_ref


def _check_oidc_005(statements: list[dict]) -> dict:
    failures = []
    for idx, stmt in enumerate(statements):
        label = _statement_label(stmt, idx)
        cond = stmt.get("Condition", {})
        sub_entries = _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:sub")
        sub_vals = [val for _, vals in sub_entries for val in vals]
        custom_scope_ok = _has_valid_custom_scope(cond)

        if not sub_vals:
            if not custom_scope_ok:
                failures.append(
                    f"{label} lacks sub ref/environment scope and lacks StringEquals environment/ref condition"
                )
            continue

        unbounded_vals = [val for val in sub_vals if _has_unbounded_scope_in_sub(val)]
        if unbounded_vals:
            failures.append(
                f"{label} allows unbounded sub scope(s) {unbounded_vals}"
            )
            continue

        explicit_sub_vals = [
            bool(EXPLICIT_SUB_SCOPE_RE.search(val)) and not _is_unbounded_sub(val)
            for val in sub_vals
        ]
        if not all(explicit_sub_vals) and not custom_scope_ok:
            failures.append(
                f"{label} sub claim(s) {sub_vals} do not restrict to explicit ref/environment and no StringEquals environment/ref condition is present"
            )

    if failures:
        return _make_check("OIDC-005", False, "; ".join(failures))
    return _make_check(
        "OIDC-005",
        True,
        "Execution is restricted to explicit ref or GitHub Environment scope.",
    )


def _is_structured_session_name(value: str) -> bool:
    if not value or value == "*" or value.startswith("*") or value.startswith("?"):
        return False
    return bool(STRUCTURED_SESSION_RE.match(value))


def _check_oidc_006(statements: list[dict]) -> dict:
    failures = []
    for idx, stmt in enumerate(statements):
        label = _statement_label(stmt, idx)
        entries = _get_condition_entries(
            stmt.get("Condition", {}), "sts:RoleSessionName"
        )
        if not entries:
            failures.append(f"{label} is missing sts:RoleSessionName condition")
            continue
        allowed_ops = {"StringEquals", "StringLike"}
        bad_ops = [op for op, _ in entries if op not in allowed_ops]
        if bad_ops:
            failures.append(
                f"{label} uses unsupported operator(s) {bad_ops} for sts:RoleSessionName"
            )
            continue
        vals = [val for _, group in entries for val in group]
        bad_vals = [val for val in vals if not _is_structured_session_name(val)]
        if not vals or bad_vals:
            failures.append(
                f"{label} has unstructured or wildcard sts:RoleSessionName value(s) {bad_vals}"
            )
    if failures:
        return _make_check("OIDC-006", False, "; ".join(failures))
    return _make_check(
        "OIDC-006",
        True,
        "sts:RoleSessionName is constrained to structured session prefixes for CloudTrail traceability.",
    )


def audit_trust_policy(policy_doc: dict, role_name: str = "<inline>") -> dict:
    """Audit an IAM OIDC trust policy document against OIDC-001 through OIDC-006."""
    statements = _extract_github_statements(policy_doc)
    if not statements:
        no_stmt_msg = (
            f"No Allow statement trusting {GITHUB_OIDC_HOST} via "
            "sts:AssumeRoleWithWebIdentity found."
        )
        checks = [
            _make_check(rule_id, False, no_stmt_msg)
            for rule_id in RULE_METADATA
        ]
    else:
        checks = [
            _check_oidc_001(statements),
            _check_oidc_002(statements),
            _check_oidc_003(statements),
            _check_oidc_004(statements),
            _check_oidc_005(statements),
            _check_oidc_006(statements),
        ]

    failed_rules = [c["rule_id"] for c in checks if c["status"] == "FAIL"]
    passed = len(failed_rules) == 0

    if passed:
        overall_severity = "PASS"
    else:
        overall_severity = max(
            (c["severity"] for c in checks if c["status"] == "FAIL"),
            key=lambda sev: SEVERITY_RANK[sev],
        )

    return {
        "role_name": role_name,
        "passed": passed,
        "severity": overall_severity,
        "failed_rules": failed_rules,
        "checks": checks,
    }


DEFAULT_OIDC_PROVIDER_ARN = (
    "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
)
OIDC_TOKEN_SEGMENT_RE = re.compile(r"^[A-Za-z0-9_.-]+$")


def _infer_oidc_fix_params(policy_doc: dict) -> dict:
    provider_arn = DEFAULT_OIDC_PROVIDER_ARN
    org = "<ORG>"
    org_id = "<ORG_ID>"
    repo = "<REPO>"
    repo_id = "<REPO_ID>"

    candidates = _extract_github_statements(policy_doc)
    if not candidates and isinstance(policy_doc, dict):
        raw_stmts = policy_doc.get("Statement", [])
        if isinstance(raw_stmts, dict):
            candidates = [raw_stmts]
        elif isinstance(raw_stmts, list):
            candidates = [s for s in raw_stmts if isinstance(s, dict)]

    for stmt in candidates:
        principal = stmt.get("Principal")
        if isinstance(principal, dict):
            for entry in _as_str_list(principal.get("Federated")):
                if GITHUB_OIDC_HOST in entry.lower():
                    provider_arn = entry
                    break

        cond = stmt.get("Condition", {})
        for _, vals in _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:repository_owner_id"):
            for val in vals:
                if NUMERIC_ID_RE.match(val):
                    org_id = val
                    break
        for _, vals in _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:repository_id"):
            for val in vals:
                if NUMERIC_ID_RE.match(val):
                    repo_id = val
                    break

        for _, vals in _get_condition_entries(cond, f"{GITHUB_OIDC_HOST}:sub"):
            for val in vals:
                if not val.startswith("repo:"):
                    continue
                remainder = val[len("repo:") :]
                if "/" not in remainder:
                    candidate_org = remainder.split(":", 1)[0].rstrip("*?")
                    if OIDC_TOKEN_SEGMENT_RE.match(candidate_org):
                        org = candidate_org
                    continue
                org_part, rest = remainder.split("/", 1)
                repo_part = rest.split(":", 1)[0]

                if "@" in org_part:
                    o_name, o_id = org_part.split("@", 1)
                    if OIDC_TOKEN_SEGMENT_RE.match(o_name):
                        org = o_name
                    if NUMERIC_ID_RE.match(o_id):
                        org_id = o_id
                elif OIDC_TOKEN_SEGMENT_RE.match(org_part):
                    org = org_part

                if "@" in repo_part:
                    r_name, r_id = repo_part.split("@", 1)
                    if OIDC_TOKEN_SEGMENT_RE.match(r_name):
                        repo = r_name
                    if NUMERIC_ID_RE.match(r_id):
                        repo_id = r_id
                elif OIDC_TOKEN_SEGMENT_RE.match(repo_part):
                    repo = repo_part
                break
        break

    return {
        "provider_arn": provider_arn,
        "org": org,
        "org_id": org_id,
        "repo": repo,
        "repo_id": repo_id,
    }


def generate_remediated_policy(policy_doc: dict) -> dict:
    """Generate a hardened July 2026 immutable OIDC trust policy from an existing policy."""
    params = _infer_oidc_fix_params(policy_doc)
    sub_value = (
        f"repo:{params['org']}@{params['org_id']}/"
        f"{params['repo']}@{params['repo_id']}:ref:refs/heads/main"
    )
    session_prefix = f"gh-{params['repo']}-*"
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "GitHubActionsImmutableOIDCTrust",
                "Effect": "Allow",
                "Principal": {
                    "Federated": params["provider_arn"],
                },
                "Action": "sts:AssumeRoleWithWebIdentity",
                "Condition": {
                    "StringEquals": {
                        f"{GITHUB_OIDC_HOST}:aud": ALLOWED_AUDIENCE,
                        f"{GITHUB_OIDC_HOST}:sub": sub_value,
                    },
                    "StringLike": {
                        "sts:RoleSessionName": session_prefix,
                    },
                },
            }
        ],
    }


def _format_human_report(result: dict) -> str:
    lines = [
        f"OIDC Trust Policy Audit: {result['role_name']}",
        f"Overall Result: {'PASS' if result['passed'] else 'FAIL'} (Severity: {result['severity']})",
        "-" * 72,
    ]
    for check in result["checks"]:
        tag = f"[{check['status']}]"
        lines.append(
            f"{tag} {check['rule_id']} ({check['severity']}) - {check['name']}"
        )
        lines.append(f"       Detail: {check['detail']}")
        if check["status"] == "FAIL":
            lines.append(f"       Remediation: {check['remediation']}")
    lines.append("-" * 72)
    passed_count = sum(1 for c in result["checks"] if c["status"] == "PASS")
    total_count = len(result["checks"])
    lines.append(
        f"Summary: {passed_count}/{total_count} passed, {len(result['failed_rules'])} failed"
    )
    return "\n".join(lines)


def main(argv: list[str] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit a GitHub Actions AWS IAM OIDC trust policy JSON file."
    )
    parser.add_argument("policy_file", type=pathlib.Path, help="Path to IAM trust policy JSON.")
    parser.add_argument(
        "--json",
        action="store_true",
        dest="json_output",
        help="Emit structured JSON report.",
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        dest="fix_output",
        help="Print a remediated immutable OIDC trust policy JSON template.",
    )
    args = parser.parse_args(argv)

    try:
        raw_text = args.policy_file.read_text(encoding="utf-8")
        policy_doc = json.loads(raw_text)
    except OSError as exc:
        print(f"[ERROR] Unable to read '{args.policy_file}': {exc}", file=sys.stderr)
        return 2
    except json.JSONDecodeError as exc:
        print(f"[ERROR] Invalid JSON in '{args.policy_file}': {exc}", file=sys.stderr)
        return 2

    if not isinstance(policy_doc, dict):
        print(
            f"[ERROR] Policy document in '{args.policy_file}' must be a JSON object.",
            file=sys.stderr,
        )
        return 2

    if args.fix_output:
        remediated = generate_remediated_policy(policy_doc)
        print(json.dumps(remediated, indent=2))
        return 0

    result = audit_trust_policy(policy_doc, role_name=args.policy_file.name)
    if args.json_output:
        print(json.dumps(result, indent=2))
    else:
        print(_format_human_report(result))

    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
