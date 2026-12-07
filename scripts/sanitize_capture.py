#!/usr/bin/env python3
"""Sanitize AWS CLI STS logs and CloudTrail JSON captures before committing."""

import argparse
import json
import pathlib
import re
import sys

ACCOUNT_ID_RE = re.compile(r"(?<![0-9])\d{12}(?![0-9])")
ASIA_KEY_RE = re.compile(r"(?<![A-Z0-9])ASIA[A-Z0-9]{16}(?![A-Z0-9])")
AKIA_KEY_RE = re.compile(r"(?<![A-Z0-9])AKIA[A-Z0-9]{16}(?![A-Z0-9])")
JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")
IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

SENSITIVE_JSON_KEYS = frozenset(
    {"sessiontoken", "secretaccesskey", "webidentitytoken", "sourceipaddress"}
)


def _redact_string(value: str, org: str = None, repo: str = None) -> str:
    redacted = ACCOUNT_ID_RE.sub("123456789012", value)
    redacted = ASIA_KEY_RE.sub("ASIASAND000000000000", redacted)
    redacted = AKIA_KEY_RE.sub("AKIASAND000000000000", redacted)
    redacted = JWT_RE.sub("<REDACTED_JWT>", redacted)
    redacted = IPV4_RE.sub("198.51.100.1", redacted)
    if org:
        org_re = re.compile(r"(?<![A-Za-z0-9])" + re.escape(org) + r"(?![A-Za-z0-9])")
        redacted = org_re.sub("acme-corp", redacted)
    if repo:
        repo_re = re.compile(r"(?<![A-Za-z0-9])" + re.escape(repo) + r"(?![A-Za-z0-9])")
        redacted = repo_re.sub("payments-api", redacted)
    return redacted


def _sanitize_json_node(node: object, org: str = None, repo: str = None) -> object:
    if isinstance(node, dict):
        sanitized = {}
        for key, val in node.items():
            if (
                isinstance(key, str)
                and key.lower() in SENSITIVE_JSON_KEYS
                and isinstance(val, str)
            ):
                sanitized[key] = "<REDACTED>"
            else:
                sanitized[key] = _sanitize_json_node(val, org=org, repo=repo)
        return sanitized
    if isinstance(node, list):
        return [_sanitize_json_node(item, org=org, repo=repo) for item in node]
    if isinstance(node, str):
        stripped = node.strip()
        if stripped.startswith("{") and stripped.endswith("}"):
            try:
                nested = json.loads(stripped)
            except json.JSONDecodeError:
                nested = None
            if isinstance(nested, dict):
                sanitized_nested = _sanitize_json_node(nested, org=org, repo=repo)
                return json.dumps(sanitized_nested, separators=(",", ":"))
        return _redact_string(node, org=org, repo=repo)
    return node


def sanitize_text(raw_text: str, org: str = None, repo: str = None) -> str:
    """Sanitize raw AWS CLI logs or CloudTrail JSON while preserving formatting."""
    stripped = raw_text.strip()
    if stripped:
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError:
            parsed = None
        if parsed is not None:
            sanitized_obj = _sanitize_json_node(parsed, org=org, repo=repo)
            return json.dumps(sanitized_obj, indent=2) + "\n"

    normalized = raw_text.replace("\r\n", "\n")
    redacted = _redact_string(normalized, org=org, repo=repo)
    if redacted and not redacted.endswith("\n"):
        redacted += "\n"
    return redacted


def main(argv: list[str] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sanitize AWS STS CLI logs and CloudTrail JSON captures."
    )
    parser.add_argument(
        "--in",
        dest="input_file",
        default="-",
        help="Input file path, or '-' / omitted to read from stdin.",
    )
    parser.add_argument(
        "--out",
        dest="output_file",
        type=pathlib.Path,
        default=None,
        help="Output file path, or omitted to write to stdout.",
    )
    parser.add_argument(
        "--org",
        default=None,
        help="Optional real GitHub org name to mask as 'acme-corp'.",
    )
    parser.add_argument(
        "--repo",
        default=None,
        help="Optional real GitHub repo name to mask as 'payments-api'.",
    )
    args = parser.parse_args(argv)

    if args.input_file == "-":
        raw_text = sys.stdin.read()
    else:
        in_path = pathlib.Path(args.input_file)
        try:
            raw_text = in_path.read_text(encoding="utf-8")
        except OSError as exc:
            print(f"[ERROR] Unable to read '{in_path}': {exc}", file=sys.stderr)
            return 2

    sanitized = sanitize_text(raw_text, org=args.org, repo=args.repo)

    if args.output_file is not None:
        args.output_file.parent.mkdir(parents=True, exist_ok=True)
        args.output_file.write_bytes(sanitized.encode("utf-8"))
    else:
        sys.stdout.write(sanitized)

    return 0


if __name__ == "__main__":
    sys.exit(main())
