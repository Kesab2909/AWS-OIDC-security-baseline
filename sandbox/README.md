# Ephemeral AWS OIDC Sandbox Verification Stack

This directory provisions a **zero-permission** (`0` attached IAM policies) AWS IAM role (`gh-oidc-sandbox-verify-<repo>`) solely to empirically test live `sts:AssumeRoleWithWebIdentity` behavior against real GitHub Actions OIDC JWTs before promoting trust policies to production.

---

## 3-Step Live AWS Sandbox Verification Flow

### Step 1 — Provision the Ephemeral Sandbox Role (`terraform apply`)

Inspect your repository's numeric IDs first (`python3 scripts/inspect_repo_oidc.py --repo <owner>/<repo>`), then apply the sandbox stack (or run `make live-proof` for the guided helper):

```bash
terraform -chdir=sandbox init
terraform -chdir=sandbox apply \
  -var="github_org=<owner>" \
  -var="github_org_id=<owner_id>" \
  -var="github_repo=<repo>" \
  -var="github_repo_id=<repo_id>" \
  -var="create_oidc_provider=false" \
  -var="test_custom_claim_keys=true"
```

> Pass `-var="create_oidc_provider=true"` if `https://token.actions.githubusercontent.com` does not yet exist in the target AWS account.

### Step 2 — Run Empirical STS Tests (Run A `main` ALLOW + Run B Feature-Branch `AccessDenied`)

1. **Run A (`refs/heads/main` — Expected `ALLOW`):**
   Execute a GitHub Actions workflow on `main` assuming `sandbox_role_arn` with `--role-session-name "gh-sandbox-${GITHUB_RUN_ID}-${GITHUB_ACTOR}"`, then capture the CloudTrail `AssumeRoleWithWebIdentity` event:
   ```bash
   aws cloudtrail lookup-events \
     --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRoleWithWebIdentity \
     --max-results 5 \
     --output json | python3 scripts/sanitize_capture.py > 03-real-sandbox-proof/02-real-cloudtrail-event.json
   ```
2. **Run B (`refs/heads/feat/payments-v2` — Expected `AccessDenied`):**
   Trigger the same OIDC assumption from a non-`main` branch and sanitize the captured rejection log:
   ```bash
   aws sts assume-role-with-web-identity \
     --role-arn "$(terraform -chdir=sandbox output -raw sandbox_role_arn)" \
     --role-session-name "gh-sandbox-${GITHUB_RUN_ID}-${GITHUB_ACTOR}" \
     --web-identity-token "${ACTIONS_ID_TOKEN}" \
     2>&1 | python3 scripts/sanitize_capture.py > 03-real-sandbox-proof/01-real-sts-branch-denied.log
   ```

### Step 3 — Tear Down Immediately (`terraform destroy`)

```bash
terraform -chdir=sandbox destroy \
  -var="github_org=<owner>" \
  -var="github_org_id=<owner_id>" \
  -var="github_repo=<repo>" \
  -var="github_repo_id=<repo_id>"
```

---

## Empirical Decision Rule (`test_custom_claim_keys`)

If **Run A (`refs/heads/main`)** fails with `AccessDenied` while `test_custom_claim_keys = true`, AWS custom OIDC claim mapping is **not active** on that account (`token.actions.githubusercontent.com:repository_id` and `:repository_owner_id` evaluate against missing IAM condition context keys and fail closed).

1. Re-apply with custom claim conditions disabled:
   ```bash
   terraform -chdir=sandbox apply \
     -var="github_org=<owner>" \
     -var="github_org_id=<owner_id>" \
     -var="github_repo=<repo>" \
     -var="github_repo_id=<repo_id>" \
     -var="test_custom_claim_keys=false"
   ```
2. Re-run **Run A** to confirm `ALLOW` via the standard July 2026 immutable `sub` claim (`repo:<org>@<org_id>/<repo>@<repo_id>:ref:refs/heads/main`).
3. Keep `enforce_belt_and_braces_id_claims = true` (default) in [`02-hardened-production/oidc-immutable.tf`](../02-hardened-production/oidc-immutable.tf) so AWS STS enforces both the immutable `sub` claim and native `repository_id` / `repository_owner_id` claims.
