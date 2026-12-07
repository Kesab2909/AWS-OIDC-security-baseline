# AWS-CICD-Security-Baseline

[![CI Verification](https://github.com/Kesab2909/AWS-CICD-Security-Baseline/actions/workflows/verify.yml/badge.svg)](https://github.com/Kesab2909/AWS-CICD-Security-Baseline/actions/workflows/verify.yml)

**Want this run across your AWS accounts and GitHub org—with every broken OIDC role and workflow fixed in 48 hours?** [See the 48-Hour AWS OIDC & CI/CD Hardening Sprint →](#48-hour-aws-oidc--cicd-hardening-sprint)

```text
$ python3 scripts/scan_account.py --demo
Account-Wide OIDC Blast-Radius Summary (Account: 123456789012, Mode: demo)

Role Name                    | Severity | Failed Rules                                               | Remediation Priority
-----------------------------+----------+------------------------------------------------------------+---------------------------------------------------------
gh-actions-legacy-org-admin  | CRITICAL | OIDC-001, OIDC-002, OIDC-003, OIDC-004, OIDC-005, OIDC-006 | P0 — Immediate (Block org-wide/confused-deputy exposure)
gh-actions-staging-no-aud    | CRITICAL | OIDC-001, OIDC-006                                         | P0 — Immediate (Block org-wide/confused-deputy exposure)
gh-actions-billing-mutable   | HIGH     | OIDC-003                                                   | P1 — Urgent (Pin immutable @<id> / repository_id)
gh-actions-payments-api-prod | PASS     | -                                                          | OK — Compliant

Scanned 4 OIDC-federated roles: 3 vulnerable, 1 compliant
```

> **Disclaimer:** This repository provides reference IaC patterns and static audit utilities—it is not a penetration test, formal SOC 2 audit attestation, or legal advice.

---

## Why July 15, 2026 Changed GitHub Actions → AWS OIDC

On **July 15, 2026**, GitHub updated Actions OIDC token issuance to mitigate repository-rename and org-transfer hijacking ("confused deputy" / name-squatting attacks against name-based `sub` claims) — see [`VERIFIED.md`](VERIFIED.md) for primary vendor documentation links (`CLM-01`–`CLM-06`) and enforcement gates:

1. **New, Renamed, or Transferred Repositories (On or After July 15, 2026):** GitHub automatically emits **Immutable Subject Claims** embedding permanent numeric organization and repository IDs:
   ```text
   repo:<org>@<org_id>/<repo>@<repo_id>:ref:refs/heads/main
   ```
   Trust policies written with legacy patterns like `repo:acme-corp/*` or `repo:acme-corp/payments-api:ref:refs/heads/main` fail to match `@<org_id>` / `@<repo_id>` unless updated—or silently leave legacy repos exposed to rename attacks.
2. **Legacy Repositories (Created Before July 15, 2026):** Existing repositories continue receiving classic name-based `sub` claims (`repo:<org>/<repo>:...`) until explicitly opted in via GitHub's OIDC customization API (`use_immutable_subject=true`).
3. **`job_workflow_ref` Remains Path/Name-Based:** Even after `use_immutable_subject` is enabled, GitHub keeps `job_workflow_ref` in `<org>/<repo>/.github/workflows/<file>@<ref>` format—never expect `@<id>` inside `job_workflow_ref`.
4. **Standard AWS OIDC Claims vs. Custom OIDC Claim Mapping:** Standard AWS IAM OIDC providers expose `sub` and `aud` out-of-the-box, whereas `token.actions.githubusercontent.com:repository_id` and `token.actions.githubusercontent.com:repository_owner_id` **require AWS custom OIDC claim mapping** to be enabled first (otherwise `StringEquals` fails closed against missing context keys with `AccessDenied`). That is why `enforce_belt_and_braces_id_claims` defaults to `false` in [`02-hardened-production/oidc-immutable.tf`](02-hardened-production/oidc-immutable.tf), while custom `sub` templates that omit `repo:` can pair `StringEquals` on `repository_owner_id` and `repository_id` once custom claim mapping is verified.

---

## 30-Second Executive Comparison (`01-vulnerable-pipeline/` vs. `02-hardened-production/`)

Full deterministic audit results, simulation assertions, and Vanta/Drata mappings are maintained in [`SCORECARD.md`](SCORECARD.md).

| Control Area | `01-vulnerable-pipeline/` (Red) | `02-hardened-production/` (Green) | SOC 2 Criteria | Vanta / Drata Check |
| :--- | :--- | :--- | :--- | :--- |
| **Ambient `GITHUB_TOKEN`** | `permissions: write-all` | `permissions: {}` + job-level `id-token: write, contents: read` | `CC6.1, CC6.6` | GitHub Actions Least-Privilege Token Permissions |
| **Cloud Authentication** | Static `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` | Ephemeral OIDC federation (`sts:AssumeRoleWithWebIdentity`) | `CC6.1, CC6.6` | No Long-Lived IAM Access Keys in CI/CD Secrets |
| **Action Supply Chain** | Mutable `@v4` tags | Pinned 40-char commit SHAs (`actions/checkout`, `configure-aws-credentials`) | `CC6.6, CC7.1` | Supply-Chain Dependency Pinning |
| **Git Credential Hygiene** | Default persisted token in `.git/config` | `persist-credentials: false` | `CC6.1` | Ephemeral Credential Lifecycle |
| **PR Expression Injection** | Direct `${{ github.event.pull_request.title }}` in `run:` | `env:` indirection (zero untrusted template interpolation in shell) | `CC6.6, CC7.1` | CI/CD Code Injection Prevention |
| **OIDC Audience & Wildcards** | Missing `aud` + `StringLike` `repo:acme-corp/*` | `StringEquals` `aud = sts.amazonaws.com` (`OIDC-001` defense-in-depth for shared providers) & exact `sub` | `CC6.1` | Confused-Deputy & Wildcard Trust Lock |
| **July 2026 Identity Pinning** | Mutable org/repo names | `repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/main` (+ optional `repository_id` / `repository_owner_id` with custom claim mapping) | `CC6.1, CC6.6` | Immutable Workload Identity Pinning |
| **Session & IAM Least Privilege** | Unconstrained session + broad access | `sts:RoleSessionName = gh-payments-api-*` + explicit S3/ECS/`iam:PassRole` ARNs | `CC6.1, CC7.2` | CloudTrail Attribution & Resource Scoping |

---

## Account-Wide Blast-Radius Quickstart

Zero third-party Python dependencies (`>= 3.9` standard library only). Run the entire verification gate offline with `make verify`.

1. **Offline 4-Role Blast-Radius Preview (No AWS credentials required):**
   ```bash
   python3 scripts/scan_account.py --demo
   ```
2. **Read-Only Live AWS Account Scan (Enumerates `aws iam list-roles` and audits every GitHub OIDC trust policy):**
   ```bash
   python3 scripts/scan_account.py
   # Optional profile + JSON report export:
   python3 scripts/scan_account.py --profile prod-readonly --json-out scan-report.json
   ```
3. **Audit & One-Command Remediation JSON (`check_oidc_trust.py --fix`):**
   ```bash
   # Emit a hardened July 2026 immutable trust policy JSON template from a legacy policy:
   python3 scripts/check_oidc_trust.py 01-vulnerable-pipeline/trust-policy-legacy-mutable.json --fix
   # Audit the hardened reference policy directly:
   python3 scripts/check_oidc_trust.py 02-hardened-production/trust-policy-hardened.json
   ```
4. **GitHub OIDC Preflight Inspector (Extracts numeric `github_org_id` / `github_repo_id` and generates `.tfvars`):**
   ```bash
   python3 scripts/inspect_repo_oidc.py --demo
   # Live repository inspection via GitHub CLI:
   python3 scripts/inspect_repo_oidc.py --repo acme-corp/payments-api
   ```
5. **Offline IAM Policy Evaluation Simulator (Golden-fixture validated against [`scripts/fixtures/sts_golden.json`](scripts/fixtures/sts_golden.json)):**
   ```bash
   python3 scripts/simulate_oidc_sts.py
   ```
   > **Simulation vs. Real AWS Proof:** `scripts/simulate_oidc_sts.py` runs an offline Python IAM condition engine (`0` AWS API calls, including `SCN-05` Defense-in-Depth for `OIDC-001` on shared/multi-audience OIDC providers). Sanitized Reference Artifacts modeling AWS STS `AccessDenied` rejections and AWS CloudTrail `AssumeRoleWithWebIdentity` events live in [`03-real-sandbox-proof/`](03-real-sandbox-proof/).

---

## Zero-Downtime 2026 Migration Guide (`dual_stack` → `immutable_strict`)

[`02-hardened-production/oidc-immutable.tf`](02-hardened-production/oidc-immutable.tf) provides a `migration_phase` toggle and an enforced expiry guard (`dual_stack_expires_on = "2027-01-15"`) so production deployments never break during cutover—and temporary `dual_stack` trust never goes stale:

1. **Phase 1 — Deploy `dual_stack` Trust Policy (Accepts Both Classic & Immutable `sub` Claims):**
   Set `migration_phase = "dual_stack"` and keep `dual_stack_expires_on` set to a bounded cutover date (default `"2027-01-15"`, enforced by Terraform `check "dual_stack_cutover_window"` and `make check-dual-stack-expiry`). Keep `enforce_belt_and_braces_id_claims = false` unless AWS custom OIDC claim mapping has been verified in [`sandbox/`](sandbox/):
   ```hcl
   github_org                        = "acme-corp"
   github_org_id                     = "1048576"
   github_repo                       = "payments-api"
   github_repo_id                    = "9876543"
   allowed_ref                       = "refs/heads/main"
   migration_phase                   = "dual_stack"
   dual_stack_expires_on             = "2027-01-15"
   enforce_belt_and_braces_id_claims = false
   ```
2. **Phase 2 — Opt the Legacy Repository Into Immutable Numeric `sub` Claims:**
   ```bash
   gh api -X PUT /repos/acme-corp/payments-api/actions/oidc/customization/sub \
     -F use_default=false \
     -F use_immutable_subject=true
   ```
3. **Phase 3 — Lock Down to `immutable_strict`:**
   After one successful deployment emits `repo:<org>@<org_id>/<repo>@<repo_id>:...`, switch `migration_phase = "immutable_strict"` and re-apply Terraform so classic name-based `sub` claims are permanently rejected.

---

## Live AWS Sandbox Verification (`sandbox/` & `03-real-sandbox-proof/`)

Before enabling `enforce_belt_and_braces_id_claims = true` or rolling out across production accounts, verify real `sts:AssumeRoleWithWebIdentity` behavior in an AWS sandbox:

1. **Validate & Deploy Ephemeral Sandbox Stack (`make live-proof`):**
   [`sandbox/main.tf`](sandbox/main.tf) provisions a **zero-permission** (`0` attached IAM policies) role (`gh-oidc-sandbox-verify-<repo>`) with `test_custom_claim_keys` to test empirically whether `repository_id` and `repository_owner_id` are exposed by your AWS IAM OIDC provider. Run `make live-proof` to format-check and validate the stack, then follow [`sandbox/README.md`](sandbox/README.md) to apply, test `main` (`ALLOW`) vs. feature-branch (`AccessDenied`), and `terraform destroy` immediately.
2. **Sanitize Real Captures (`scripts/sanitize_capture.py`):**
   Pipe raw AWS CLI/CloudTrail outputs through [`scripts/sanitize_capture.py`](scripts/sanitize_capture.py) before committing—it deterministically masks 12-digit AWS account IDs to `123456789012`, `ASIA...` temporary access keys, `sessionToken` / `secretAccessKey` / `webIdentityToken` JSON values, and raw `eyJ...` JWTs.
3. **Sanitized Reference Artifacts (`03-real-sandbox-proof/`):**
   The files shipped in [`03-real-sandbox-proof/`](03-real-sandbox-proof/) (`01-real-sts-branch-denied.log` and `02-real-cloudtrail-event.json`) are **Sanitized Reference Artifacts** modeling the exact AWS STS and CloudTrail v1.09 schemas until replaced by your own live `make live-proof` captures.

---

## Repository Architecture

```text
AWS-CICD-Security-Baseline/
├── .gitattributes                            # Enforces LF line endings across all text/code assets
├── .gitignore                                # Excludes .terraform/, *.tfstate, and local reports
├── .github/workflows/verify.yml              # Fail-closed CI verification & fresh-clone LF smoke check
├── 01-vulnerable-pipeline/
│   ├── deploy-vulnerable.yml                 # 5 anti-patterns (write-all, @v4, static keys, injection)
│   ├── trust-policy-legacy-mutable.json      # Org-wide wildcard (`repo:acme-corp/*`), missing aud
│   └── scanner-failures.log                  # Authentic zizmor + check_oidc_trust.py failures
├── 02-hardened-production/
│   ├── deploy-hardened.yml                   # SHA-pinned, permissions: {}, env: safe, OIDC role
│   ├── oidc-immutable.tf                     # Terraform OIDC provider + dual_stack/immutable_strict + expiry check
│   ├── iam-least-privilege.tf                # Explicit S3, ECS, and PassRole ARN scoping
│   ├── trust-policy-hardened.json            # Immutable @<id> sub + aud + RoleSessionName
│   ├── terraform.tfvars.example              # Copy-ready production configuration template
│   ├── versions.tf                           # Terraform >= 1.6.0, AWS provider ~> 5.0
│   └── scanner-clean.log                     # Clean actionlint, zizmor, terraform fmt, and OIDC audit
├── 03-real-sandbox-proof/
│   ├── README.md                             # Live capture & sanitization instructions (123456789012)
│   ├── 01-real-sts-branch-denied.log         # Sanitized Reference Artifact: AWS STS AccessDenied log
│   └── 02-real-cloudtrail-event.json         # Sanitized Reference Artifact: CloudTrail AssumeRoleWithWebIdentity
├── assets/
│   └── RECORDING_GUIDE.md                    # 20-second asciinema + Charm vhs recording guide
├── sandbox/
│   ├── README.md                             # 3-step ephemeral sandbox apply/test/destroy guide
│   └── main.tf                               # Zero-permission IAM role testing custom claim mapping live
├── scripts/
│   ├── fixtures/
│   │   └── sts_golden.json                   # Canonical golden IAM expectations (SCN-01..SCN-06)
│   ├── check_oidc_trust.py                   # 6-rule custom-template-aware OIDC auditor + --fix generator
│   ├── scan_account.py                       # Read-only AWS IAM OIDC blast-radius scanner (--demo/live)
│   ├── inspect_repo_oidc.py                  # GitHub numeric ID & sub customization preflight tool
│   ├── simulate_oidc_sts.py                  # Golden-fixture validated offline AWS IAM condition simulator
│   ├── sanitize_capture.py                   # Redacts AWS account IDs, ASIA keys, tokens, and JWTs
│   └── generate_scorecard.py                 # Deterministic SOC 2 & Vanta/Drata SCORECARD.md generator
├── LICENSE                                   # MIT License
├── Makefile                                  # `make verify` & `make live-proof` verification gates
├── README.md                                 # Executive overview, quickstart, and migration guide
├── SCORECARD.md                              # Generated compliance scorecard and control matrix
├── SECURITY.md                               # Private vulnerability reporting & test-fixture policy
└── VERIFIED.md                               # Primary-source technical verification ledger (CLM-01..06)
```

---

## 48-Hour AWS OIDC & CI/CD Hardening Sprint

Fixed-scope engineering engagement for teams migrating off static AWS keys or preparing for GitHub's July 2026 immutable OIDC format and SOC 2 audits:

- **Account-Wide IAM OIDC Discovery & Blast-Radius Triage:** Read-only scan across your AWS accounts (`aws iam list-roles`) identifying org-wide wildcards, missing `aud` checks, and unpinned mutable trust policies.
- **GitHub Org & Repo `use_immutable_subject` Cutover:** Automated preflight inventory across target repositories, `dual_stack` zero-downtime rollout, and post-cutover `immutable_strict` lockdown.
- **Terraform & Workflow Remediation PRs:** Production-ready Terraform trust/least-privilege modules and SHA-pinned GitHub Actions workflows passing `actionlint`, `zizmor`, `checkov`, and `check_oidc_trust.py`.
- **SOC 2 / Vanta / Drata Evidence Pack:** Deterministic scorecard, CloudTrail non-repudiation verification (`sts:RoleSessionName`), and branch-denial proof artifacts.
- **Pay-On-Green SLA:** Every remediated role and workflow passes all automated security gates before sign-off.

---

Maintained by **Kesab Maharana** · [GitHub](https://github.com/Kesab2909) · [LinkedIn](https://www.linkedin.com/in/kesab-maharana-221a01352) · [48-Hour Hardening Sprint Scope](#48-hour-aws-oidc--cicd-hardening-sprint)
