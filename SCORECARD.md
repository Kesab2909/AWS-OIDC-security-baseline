# AWS CI/CD OIDC Security & Compliance Scorecard

> **Verification Engine:** `AWS-OIDC-Security-Baseline v1.0.0 (Deterministic Gate)`  
> **Scope:** GitHub Actions OIDC Federation (`token.actions.githubusercontent.com`) -> AWS IAM (`sts:AssumeRoleWithWebIdentity`)

## Executive Verification Summary

| Verification Gate | Target Artifact | Result | Severity / Score | Summary |
| :--- | :--- | :--- | :--- | :--- |
| Legacy Trust Policy Audit | `01-vulnerable-pipeline/trust-policy-legacy-mutable.json` | FAIL | `CRITICAL` | 6/6 OIDC rules failed (OIDC-001, OIDC-002, OIDC-003, OIDC-004, OIDC-005, OIDC-006) |
| Hardened Trust Policy Audit | `02-hardened-production/trust-policy-hardened.json` | PASS | `PASS` | 6/6 OIDC rules passed |
| Offline STS Policy Simulation | `scripts/simulate_oidc_sts.py` | PASS | `6/6` | 6/6 security assertions matched |

## Red-to-Green Control Matrix (SOC 2 & Vanta / Drata Mapping)

| # | Control Area | Red (Vulnerable Baseline) | Green (Hardened Production) | SOC 2 Criteria | Vanta / Drata Automated Check |
| :---: | :--- | :--- | :--- | :--- | :--- |
| 1 | Ambient `GITHUB_TOKEN` Scope | `permissions: write-all` | `permissions: {}` + job-level `id-token: write, contents: read` | `SOC 2 CC6.1, CC6.6` | GitHub Actions Least-Privilege Token Permissions / CI-CD Access Control |
| 2 | Cloud Authentication | `AWS_ACCESS_KEY_ID` static secrets | Short-lived OIDC federation via `sts:AssumeRoleWithWebIdentity` | `SOC 2 CC6.1, CC6.6` | No Long-Lived IAM Access Keys in CI/CD Secrets |
| 3 | Third-Party Action Integrity | Mutable `@v4` tags | Immutable 40-char commit SHAs | `SOC 2 CC6.6, CC7.1` | Supply-Chain Dependency Pinning / Change Management Integrity |
| 4 | Git Credential Hygiene | Default persisted token | `persist-credentials: false` | `SOC 2 CC6.1` | Ephemeral Credential Lifecycle / Workspace Token Isolation |
| 5 | Untrusted Input Handling | Direct `${{ github.event.pull_request.title }}` in `run:` | `env:` indirection | `SOC 2 CC6.6, CC7.1` | CI/CD Code Injection Prevention / Secure Build Pipeline |
| 6 | OIDC Audience & Wildcard Lock | Missing `aud` + `repo:acme-corp/*` | `StringEquals` on `aud = sts.amazonaws.com` & exact `sub` | `SOC 2 CC6.1` | Federated Trust Boundary & Confused-Deputy Prevention |
| 7 | July 2026 Immutable Identity Pinning | Mutable repo names | `repo:org@<org_id>/repo@<repo_id>` (+ optional `repository_id` / `repository_owner_id` with AWS custom OIDC claim mapping) | `SOC 2 CC6.1, CC6.6` | Immutable Workload Identity Pinning (Anti-Rename/Transfer Hijack) |
| 8 | CloudTrail Session Attribution & IAM Least Privilege | Unconstrained session + broad access | `sts:RoleSessionName = gh-payments-api-*` + explicit S3/ECS/PassRole ARNs | `SOC 2 CC6.1, CC7.2` | Audit Trail Attribution & Least-Privilege IAM Resource Scoping |

## Live OIDC Trust Rule Audit (`OIDC-001` through `OIDC-006`)

| Rule ID | Severity | Control Name | Legacy Policy | Hardened Policy | Hardened Detail |
| :--- | :--- | :--- | :---: | :---: | :--- |
| `OIDC-001` | `CRITICAL` | Audience Validation (aud) | **FAIL** | **PASS** | All GitHub OIDC Allow statements enforce StringEquals token.actions.githubusercontent.com:aud == 'sts.amazonaws.com'. |
| `OIDC-002` | `CRITICAL` | Org-Wide / Unbounded Wildcard Subject Ban | **FAIL** | **PASS** | No org-wide or unbounded wildcard subject patterns detected. |
| `OIDC-003` | `HIGH` | Immutable Numeric Identity Pinning | **FAIL** | **PASS** | Immutable numeric identity pinning verified (immutable sub + numeric ID claims). |
| `OIDC-004` | `HIGH` | Exact Condition Operator Enforcement (StringEquals) | **FAIL** | **PASS** | All identity claims (sub, repository_id, repository_owner_id) use StringEquals. |
| `OIDC-005` | `HIGH` | Environment / Ref Scope Restriction | **FAIL** | **PASS** | Execution is restricted to explicit ref or GitHub Environment scope. |
| `OIDC-006` | `MEDIUM` | CloudTrail Session Traceability (sts:RoleSessionName) | **FAIL** | **PASS** | sts:RoleSessionName is constrained to structured session prefixes for CloudTrail traceability. |

## Offline STS Simulation Results (`SCN-01` through `SCN-06`)

> Simulated offline IAM condition evaluation (`0` AWS API calls executed, validated against `scripts/fixtures/sts_golden.json`). For real sandbox captures, see `03-real-sandbox-proof/` (Sanitized Reference Artifacts).

| ID | Scenario | Legacy Policy | Hardened Policy | Expected (Legacy/Hardened) | Assertion | Security Note |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| `SCN-01` | Legitimate main Deploy (payments-api@9876543, refs/heads/main) | ALLOW | ALLOW | `ALLOW / ALLOW` | **PASS** | Exact July 2026 immutable @<id> subject, audience, and structured RoleSessionName pass hardened controls. |
| `SCN-02` | Feature Branch PR (refs/heads/feat/payments-v2) | ALLOW (Breach) | ImplicitDeny | `ALLOW / ImplicitDeny` | **PASS** | Legacy org-wide wildcard permits unapproved feature branches; hardened StringEquals ref lock blocks execution. |
| `SCN-03` | Unrelated Org Repo Lateral Movement (marketing-site@5551234) | ALLOW (Breach) | ImplicitDeny | `ALLOW / ImplicitDeny` | **PASS** | Legacy org-wide wildcard allows lateral movement from unrelated repos; hardened policy enforces exact repo ID. |
| `SCN-04` | Repo-Rename / Transfer Hijack (payments-api@9999999) | ALLOW (Breach) | ImplicitDeny | `ALLOW / ImplicitDeny` | **PASS** | Mismatched numeric repository_id (9999999 vs. 9876543) blocks repository rename/transfer name-squatting hijacks. |
| `SCN-05` | Wrong Audience Defense-in-Depth (aud=https://github.com/acme-corp) | ALLOW (Breach) | ImplicitDeny | `ALLOW / ImplicitDeny` | **PASS** | Defense-in-Depth (OIDC-001): while a single-audience AWS OIDC provider (client_id_list=['sts.amazonaws.com']) rejects mismatched audiences at the provider layer, explicit aud condition enforcement in the IAM trust policy protects roles attached to shared or multi-audience OIDC providers. |
| `SCN-06` | Unattributed Session Name (sts:RoleSessionName=attacker-shell) | ALLOW (Breach) | ImplicitDeny | `ALLOW / ImplicitDeny` | **PASS** | Hardened sts:RoleSessionName prefix ('gh-payments-api-*') blocks unattributed sessions in CloudTrail. |
