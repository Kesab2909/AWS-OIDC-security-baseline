#!/usr/bin/env python3
"""Offline AWS IAM OIDC trust policy evaluation simulator."""

import fnmatch
import json
import pathlib
import sys

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent

GITHUB_PROVIDER_ARN = (
    "arn:aws:iam::123456789012:oidc-provider/token.actions.githubusercontent.com"
)
OIDC_PREFIX = "token.actions.githubusercontent.com"

GOLDEN_FIXTURE_PATH = SCRIPT_DIR / "fixtures" / "sts_golden.json"

BANNER = (
    "====================================================================\n"
    "[SIMULATED OFFLINE IAM POLICY EVALUATION — Validated against golden fixtures in scripts/fixtures/sts_golden.json]\n"
    "Zero AWS API calls executed. For real sandbox STS & CloudTrail captures, see: 03-real-sandbox-proof/\n"
    "===================================================================="
)


def _as_str_list(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, str)]
    return []


def _escape_fnmatch_brackets(pattern: str) -> str:
    escaped = []
    for ch in pattern:
        if ch == "[":
            escaped.append("[[]")
        elif ch == "]":
            escaped.append("[]]")
        else:
            escaped.append(ch)
    return "".join(escaped)


def _match_string_like(actual: str, expected_pattern: str) -> bool:
    return fnmatch.fnmatchcase(actual, _escape_fnmatch_brackets(expected_pattern))


def _principal_matches(principal: object, request_principal: str) -> bool:
    if principal == "*":
        return True
    if not isinstance(principal, dict):
        return False
    federated = _as_str_list(principal.get("Federated"))
    for entry in federated:
        if entry == "*" or entry == request_principal:
            return True
    return False


def _action_matches(action: object, request_action: str) -> bool:
    req_lower = request_action.lower()
    for candidate in _as_str_list(action):
        cand_lower = candidate.lower()
        if cand_lower in ("*", "sts:*", req_lower):
            return True
    return False


def _evaluate_operator(operator: str, actual_value: str, expected_values: list[str]) -> bool:
    if not expected_values:
        return False
    if operator == "StringEquals":
        return any(actual_value == expected for expected in expected_values)
    if operator == "StringLike":
        return any(_match_string_like(actual_value, expected) for expected in expected_values)
    return False


def _conditions_match(condition_block: object, claims: dict) -> bool:
    if condition_block is None:
        return True
    if not isinstance(condition_block, dict):
        return False
    if not condition_block:
        return True

    claims_lower = {
        str(k).lower(): v for k, v in claims.items() if isinstance(v, str)
    }

    for operator, key_map in condition_block.items():
        if not isinstance(key_map, dict):
            return False
        for cond_key, expected_raw in key_map.items():
            if not isinstance(cond_key, str):
                return False
            actual_val = claims_lower.get(cond_key.lower())
            if actual_val is None:
                return False
            expected_values = _as_str_list(expected_raw)
            if not _evaluate_operator(operator, actual_val, expected_values):
                return False
    return True


def _statement_matches(stmt: dict, request: dict) -> bool:
    principal = request.get("principal", "")
    action = request.get("action", "sts:AssumeRoleWithWebIdentity")
    claims = request.get("claims", {})
    if not isinstance(claims, dict):
        claims = {}

    if not _principal_matches(stmt.get("Principal"), str(principal)):
        return False
    if not _action_matches(stmt.get("Action"), str(action)):
        return False
    return _conditions_match(stmt.get("Condition"), claims)


def evaluate_trust_policy(policy_doc: dict, request: dict) -> str:
    """Evaluate an IAM trust policy document against an STS request context."""
    if not isinstance(policy_doc, dict):
        return "ImplicitDeny"
    raw_statements = policy_doc.get("Statement", [])
    if isinstance(raw_statements, dict):
        statements = [raw_statements]
    elif isinstance(raw_statements, list):
        statements = [stmt for stmt in raw_statements if isinstance(stmt, dict)]
    else:
        return "ImplicitDeny"

    allowed = False
    for stmt in statements:
        effect = stmt.get("Effect")
        if effect not in ("Allow", "Deny"):
            continue
        if _statement_matches(stmt, request):
            if effect == "Deny":
                return "ExplicitDeny"
            allowed = True

    return "ALLOW" if allowed else "ImplicitDeny"


def _build_scenarios() -> list[dict]:
    def _pair(sub_classic: str, sub_immutable: str, aud: str, owner_id: str, repo_id: str, session_name: str) -> tuple:
        base = {
            f"{OIDC_PREFIX}:aud": aud,
            f"{OIDC_PREFIX}:repository_owner_id": owner_id,
            f"{OIDC_PREFIX}:repository_id": repo_id,
            "sts:RoleSessionName": session_name,
        }
        legacy = dict(base, **{f"{OIDC_PREFIX}:sub": sub_classic})
        hardened = dict(base, **{f"{OIDC_PREFIX}:sub": sub_immutable})
        return legacy, hardened

    s1_leg, s1_hard = _pair(
        "repo:acme-corp/payments-api:ref:refs/heads/main",
        "repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/main",
        "sts.amazonaws.com",
        "1048576",
        "9876543",
        "gh-payments-api-9918273640-alice",
    )
    s2_leg, s2_hard = _pair(
        "repo:acme-corp/payments-api:ref:refs/heads/feat/payments-v2",
        "repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/feat/payments-v2",
        "sts.amazonaws.com",
        "1048576",
        "9876543",
        "gh-payments-api-9918273641-bob",
    )
    s3_leg, s3_hard = _pair(
        "repo:acme-corp/marketing-site:ref:refs/heads/main",
        "repo:acme-corp@1048576/marketing-site@5551234:ref:refs/heads/main",
        "sts.amazonaws.com",
        "1048576",
        "5551234",
        "gh-marketing-site-9918273642-mallory",
    )
    s4_leg, s4_hard = _pair(
        "repo:acme-corp/payments-api:ref:refs/heads/main",
        "repo:acme-corp@1048576/payments-api@9999999:ref:refs/heads/main",
        "sts.amazonaws.com",
        "1048576",
        "9999999",
        "gh-payments-api-9918273643-eve",
    )
    s5_leg, s5_hard = _pair(
        "repo:acme-corp/payments-api:ref:refs/heads/main",
        "repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/main",
        "https://github.com/acme-corp",
        "1048576",
        "9876543",
        "gh-payments-api-9918273644-alice",
    )
    s6_leg, s6_hard = _pair(
        "repo:acme-corp/payments-api:ref:refs/heads/main",
        "repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/main",
        "sts.amazonaws.com",
        "1048576",
        "9876543",
        "attacker-shell",
    )

    return [
        {
            "id": "SCN-01",
            "name": "Legitimate main Deploy (payments-api@9876543, refs/heads/main)",
            "legacy_claims": s1_leg,
            "claims": s1_hard,
            "legacy_expected": "ALLOW",
            "hardened_expected": "ALLOW",
            "note": "Exact pinned prod deploy passes hardened controls",
        },
        {
            "id": "SCN-02",
            "name": "Feature Branch PR (refs/heads/feat/payments-v2)",
            "legacy_claims": s2_leg,
            "claims": s2_hard,
            "legacy_expected": "ALLOW",
            "hardened_expected": "DENY",
            "note": "Legacy wildcard allows unapproved branch (breach!)",
        },
        {
            "id": "SCN-03",
            "name": "Unrelated Org Repo Lateral Movement (marketing-site@5551234)",
            "legacy_claims": s3_leg,
            "claims": s3_hard,
            "legacy_expected": "ALLOW",
            "hardened_expected": "DENY",
            "note": "Legacy org-wide wildcard allows lateral movement",
        },
        {
            "id": "SCN-04",
            "name": "Repo-Rename / Transfer Hijack (payments-api@9999999)",
            "legacy_claims": s4_leg,
            "claims": s4_hard,
            "legacy_expected": "ALLOW",
            "hardened_expected": "DENY",
            "note": "Mismatched numeric repository_id blocks name-squatting hijack",
        },
        {
            "id": "SCN-05",
            "name": "Wrong Audience Confused Deputy (aud=https://github.com/acme-corp)",
            "legacy_claims": s5_leg,
            "claims": s5_hard,
            "legacy_expected": "ALLOW",
            "hardened_expected": "DENY",
            "note": "Hardened aud == sts.amazonaws.com stops confused deputy",
        },
        {
            "id": "SCN-06",
            "name": "Unattributed Session Name (RoleSessionName=attacker-shell)",
            "legacy_claims": s6_leg,
            "claims": s6_hard,
            "legacy_expected": "ALLOW",
            "hardened_expected": "DENY",
            "note": "Hardened sts:RoleSessionName prefix blocks unattributed sessions",
        },
    ]


def _load_golden_fixtures() -> dict:
    raw_text = GOLDEN_FIXTURE_PATH.read_text(encoding="utf-8")
    payload = json.loads(raw_text)
    if not isinstance(payload, dict) or not isinstance(payload.get("scenarios"), list):
        raise ValueError("Golden fixture must be a JSON object containing a 'scenarios' list.")
    by_id = {}
    for entry in payload["scenarios"]:
        if not isinstance(entry, dict):
            raise ValueError("Each golden fixture scenario entry must be a JSON object.")
        scn_id = entry.get("id")
        exp_legacy = entry.get("expected_legacy")
        exp_hardened = entry.get("expected_hardened")
        if not isinstance(scn_id, str) or not isinstance(exp_legacy, str) or not isinstance(exp_hardened, str):
            raise ValueError(f"Malformed golden fixture entry: {entry}")
        by_id[scn_id] = entry
    return by_id


def run_simulation_suite() -> dict:
    """Evaluate all 6 OIDC STS scenarios against legacy/hardened policies and golden fixtures."""
    try:
        golden_by_id = _load_golden_fixtures()
        legacy_policy = json.loads(
            (REPO_ROOT / "01-vulnerable-pipeline" / "trust-policy-legacy-mutable.json")
            .read_text(encoding="utf-8")
        )
        hardened_policy = json.loads(
            (REPO_ROOT / "02-hardened-production" / "trust-policy-hardened.json")
            .read_text(encoding="utf-8")
        )
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        return {
            "passed": False,
            "total": 0,
            "passed_count": 0,
            "scenarios": [],
            "error": str(exc),
        }

    scenarios = _build_scenarios()
    scenario_ids = {s["id"] for s in scenarios}
    if set(golden_by_id.keys()) != scenario_ids:
        return {
            "passed": False,
            "total": len(scenarios),
            "passed_count": 0,
            "scenarios": [],
            "error": (
                f"Golden fixture scenario IDs {sorted(golden_by_id.keys())} "
                f"do not match simulator IDs {sorted(scenario_ids)}."
            ),
        }

    scenarios_out = []
    for scenario in scenarios:
        golden = golden_by_id[scenario["id"]]
        legacy_expected = golden["expected_legacy"]
        hardened_expected = golden["expected_hardened"]
        security_note = str(golden.get("security_note") or scenario["note"])

        legacy_request = {
            "principal": GITHUB_PROVIDER_ARN,
            "action": "sts:AssumeRoleWithWebIdentity",
            "claims": scenario["legacy_claims"],
        }
        hardened_request = {
            "principal": GITHUB_PROVIDER_ARN,
            "action": "sts:AssumeRoleWithWebIdentity",
            "claims": scenario["claims"],
        }
        legacy_actual = evaluate_trust_policy(legacy_policy, legacy_request)
        hardened_actual = evaluate_trust_policy(hardened_policy, hardened_request)
        assertion_passed = (
            legacy_actual == legacy_expected
            and hardened_actual == hardened_expected
        )
        scenarios_out.append(
            {
                "id": scenario["id"],
                "name": str(golden.get("name") or scenario["name"]),
                "claims": scenario["claims"],
                "legacy_actual": legacy_actual,
                "legacy_expected": legacy_expected,
                "hardened_actual": hardened_actual,
                "hardened_expected": hardened_expected,
                "passed": assertion_passed,
                "note": security_note,
            }
        )

    passed_count = sum(1 for item in scenarios_out if item["passed"])
    total = len(scenarios_out)
    return {
        "passed": passed_count == total,
        "total": total,
        "passed_count": passed_count,
        "scenarios": scenarios_out,
    }


def _format_simulation_table(result: dict) -> str:
    if result.get("error"):
        return f"[ERROR] Golden fixture validation failed: {result['error']}"

    headers = ("Scenario", "Legacy Policy", "Hardened Policy", "Assertion")
    rows = []
    for item in result["scenarios"]:
        legacy_cell = item["legacy_actual"]
        if item["legacy_actual"] == "ALLOW" and item["hardened_actual"] != "ALLOW":
            legacy_cell = f"{item['legacy_actual']} (Breach)"
        assertion_cell = (
            f"PASS (exp {item['legacy_expected']}/{item['hardened_expected']})"
            if item["passed"]
            else f"FAIL (got {item['legacy_actual']}/{item['hardened_actual']}, "
            f"exp {item['legacy_expected']}/{item['hardened_expected']})"
        )
        rows.append(
            (
                f"{item['id']}: {item['name']}",
                legacy_cell,
                item["hardened_actual"],
                assertion_cell,
            )
        )

    widths = [
        max([len(headers[i])] + [len(row[i]) for row in rows])
        for i in range(4)
    ]

    def fmt_row(cols: tuple) -> str:
        return " | ".join(cols[i].ljust(widths[i]) for i in range(4))

    lines = [
        fmt_row(headers),
        "-+-".join("-" * w for w in widths),
    ]
    for row in rows:
        lines.append(fmt_row(row))
    lines.append("")
    lines.append(
        f"Simulation Summary: {result['passed_count']}/{result['total']} scenarios matched expected IAM decisions"
    )
    return "\n".join(lines)


def main() -> int:
    print(BANNER)
    print()
    result = run_simulation_suite()
    print(_format_simulation_table(result))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
