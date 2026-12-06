#!/usr/bin/env python3
"""GitHub Actions OIDC preflight inspector for July 2026 immutable subject migration."""

import argparse
import json
import shutil
import subprocess
import sys

JULY_2026_CUTOFF = "2026-07-15T00:00:00Z"


def _validate_repo_slug(slug: str) -> tuple[str, str]:
    parts = slug.strip().split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise ValueError(
            f"Invalid repository '{slug}'. Expected '<owner>/<repo>' format."
        )
    owner, repo = parts
    allowed_chars = set(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"
    )
    if not set(owner).issubset(allowed_chars) or not set(repo).issubset(allowed_chars):
        raise ValueError(
            f"Invalid repository '{slug}'. Owner and repo may only contain [A-Za-z0-9_.-]."
        )
    return owner, repo


def _run_gh_api(endpoint: str) -> tuple[int, dict, str]:
    cmd = ["gh", "api", endpoint]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        return proc.returncode, {}, err
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        return 1, {}, f"Invalid JSON from 'gh api {endpoint}': {exc}"
    if not isinstance(data, dict):
        return 1, {}, f"Unexpected non-object JSON payload from 'gh api {endpoint}'."
    return 0, data, ""


def _build_demo_payloads() -> tuple[dict, dict, dict]:
    owner_data = {
        "login": "acme-corp",
        "id": 1048576,
        "type": "Organization",
    }
    repo_data = {
        "name": "payments-api",
        "full_name": "acme-corp/payments-api",
        "id": 9876543,
        "created_at": "2025-11-10T14:22:00Z",
    }
    sub_data = {
        "use_default": True,
        "include_claim_keys": [],
    }
    return owner_data, repo_data, sub_data


def _fetch_live_payloads(owner: str, repo: str) -> tuple[dict, dict, dict]:
    if not shutil.which("gh"):
        print(
            "[ERROR] GitHub CLI ('gh') was not found on PATH. "
            "Install 'gh' and run 'gh auth login', or pass '--demo' for offline inspection.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    rc_repo, repo_data, err_repo = _run_gh_api(f"/repos/{owner}/{repo}")
    if rc_repo != 0:
        print(
            f"[ERROR] Failed to fetch repository metadata for '{owner}/{repo}': {err_repo}. "
            "Verify authentication via 'gh auth login' or pass '--demo'.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    rc_owner, owner_data, err_owner = _run_gh_api(f"/orgs/{owner}")
    if rc_owner != 0:
        rc_user, user_data, err_user = _run_gh_api(f"/users/{owner}")
        if rc_user != 0:
            print(
                f"[ERROR] Failed to resolve owner '{owner}' via /orgs or /users: "
                f"{err_owner}; {err_user}",
                file=sys.stderr,
            )
            raise SystemExit(2)
        owner_data = user_data

    rc_sub, sub_data, err_sub = _run_gh_api(
        f"/repos/{owner}/{repo}/actions/oidc/customization/sub"
    )
    if rc_sub != 0:
        print(
            f"[ERROR] Failed to inspect OIDC sub customization for '{owner}/{repo}': {err_sub}. "
            "Ensure your token has Actions/repo read permissions via 'gh auth login', or pass '--demo'.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    return owner_data, repo_data, sub_data


def _classify_oidc_state(repo_data: dict, sub_data: dict) -> dict:
    created_at = str(repo_data.get("created_at") or "unknown")
    is_post_cutoff = (
        created_at != "unknown" and created_at >= JULY_2026_CUTOFF
    )
    use_default = bool(sub_data.get("use_default", False))
    include_keys = sub_data.get("include_claim_keys")
    if not isinstance(include_keys, list):
        include_keys = []
    use_immutable_subject = sub_data.get("use_immutable_subject")

    if use_immutable_subject is True:
        mode = "IMMUTABLE NUMERIC @<id>"
        if not use_default and include_keys:
            mode = "CUSTOM TEMPLATE (with immutable @<id>)"
    elif not use_default and include_keys:
        mode = "CUSTOM TEMPLATE"
    elif is_post_cutoff and use_default:
        mode = "IMMUTABLE NUMERIC @<id>"
    else:
        mode = "CLASSIC NAME-BASED"

    return {
        "created_at": created_at,
        "is_post_july_2026": is_post_cutoff,
        "use_default": use_default,
        "use_immutable_subject": use_immutable_subject,
        "include_claim_keys": include_keys,
        "sub_claim_mode": mode,
    }


def inspect_repository(owner: str, repo: str, demo: bool = False) -> dict:
    """Inspect a GitHub repository's OIDC numeric IDs and sub claim configuration."""
    if demo:
        owner_data, repo_data, sub_data = _build_demo_payloads()
        owner = str(owner_data["login"])
        repo = str(repo_data["name"])
        source = "demo"
    else:
        owner_data, repo_data, sub_data = _fetch_live_payloads(owner, repo)
        source = "github-api"

    state = _classify_oidc_state(repo_data, sub_data)
    return {
        "source": source,
        "owner": owner,
        "owner_id": str(owner_data.get("id", "")),
        "owner_type": str(owner_data.get("type", "Unknown")),
        "repo": repo,
        "repo_id": str(repo_data.get("id", "")),
        "created_at": state["created_at"],
        "is_post_july_2026": state["is_post_july_2026"],
        "use_default": state["use_default"],
        "use_immutable_subject": state["use_immutable_subject"],
        "include_claim_keys": state["include_claim_keys"],
        "sub_claim_mode": state["sub_claim_mode"],
    }


def _format_report(info: dict) -> str:
    owner = info["owner"]
    repo = info["repo"]
    owner_id = info["owner_id"]
    repo_id = info["repo_id"]
    created_ctx = (
        "Post-July 15, 2026 repo (immutable numeric @<id> sub enabled by default)"
        if info["is_post_july_2026"]
        else "Pre-July 15, 2026 repo (defaults to classic name-based sub unless opted in)"
    )

    lines = [
        f"GitHub OIDC Preflight Inspection ({info['source'].upper()}): {owner}/{repo}",
        "=" * 72,
        f"Owner Login / Type : {owner} ({info['owner_type']})",
        f"github_org_id      : {owner_id}",
        f"Repository Name    : {repo}",
        f"github_repo_id     : {repo_id}",
        f"Repository Created : {info['created_at']} -> {created_ctx}",
        f"Current sub Mode   : {info['sub_claim_mode']}",
        f"OIDC sub Config    : use_default={info['use_default']}, "
        f"use_immutable_subject={info['use_immutable_subject']}, "
        f"include_claim_keys={info['include_claim_keys']}",
    ]

    if info["sub_claim_mode"] == "CUSTOM TEMPLATE":
        lines.append(
            "[WARN] Custom OIDC sub template detected without use_immutable_subject=true. "
            "Keep enforce_belt_and_braces_id_claims = true in Terraform so AWS IAM validates "
            "repository_owner_id and repository_id directly."
        )

    lines.extend(
        [
            "",
            "Engineering Note (July 2026 GitHub OIDC Semantics):",
            "  - job_workflow_ref remains path/name-based "
            "(<org>/<repo>/.github/workflows/<file>@<ref>)",
            "    even after use_immutable_subject is enabled—do not expect '@<id>' "
            "inside job_workflow_ref.",
            "",
            "Opt-In Command for Legacy Repositories (Enable Immutable Numeric sub):",
            f"  gh api -X PUT /repos/{owner}/{repo}/actions/oidc/customization/sub "
            "-F use_default=false -F use_immutable_subject=true",
            "",
            "Terraform .tfvars — Phase 1: Zero-Downtime Rollout (migration_phase = \"dual_stack\"):",
            "  ```hcl",
            f'  github_org                        = "{owner}"',
            f'  github_org_id                     = "{owner_id}"',
            f'  github_repo                       = "{repo}"',
            f'  github_repo_id                    = "{repo_id}"',
            '  allowed_ref                       = "refs/heads/main"',
            '  migration_phase                   = "dual_stack"',
            "  enforce_belt_and_braces_id_claims = true",
            "  ```",
            "",
            "Terraform .tfvars — Phase 2: Post-Cutover Lockdown (migration_phase = \"immutable_strict\"):",
            "  ```hcl",
            f'  github_org                        = "{owner}"',
            f'  github_org_id                     = "{owner_id}"',
            f'  github_repo                       = "{repo}"',
            f'  github_repo_id                    = "{repo_id}"',
            '  allowed_ref                       = "refs/heads/main"',
            '  migration_phase                   = "immutable_strict"',
            "  enforce_belt_and_braces_id_claims = true",
            "  ```",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Inspect GitHub repository numeric IDs and OIDC sub claim settings "
            "for July 2026 immutable subject migration."
        )
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--repo",
        help="Target GitHub repository in '<owner>/<repo>' format.",
    )
    group.add_argument(
        "--demo",
        action="store_true",
        help="Run offline using synthetic acme-corp/payments-api GitHub API payloads.",
    )
    args = parser.parse_args(argv)

    if args.demo:
        info = inspect_repository("acme-corp", "payments-api", demo=True)
    else:
        try:
            owner, repo = _validate_repo_slug(args.repo)
        except ValueError as exc:
            print(f"[ERROR] {exc}", file=sys.stderr)
            return 2
        info = inspect_repository(owner, repo, demo=False)

    print(_format_report(info))
    return 0


if __name__ == "__main__":
    sys.exit(main())
