# Sandbox Proof Artifacts & Sanitization Guide

> **[SANITIZED REFERENCE ARTIFACTS]**  
> The files shipped in `03-real-sandbox-proof/` are **Sanitized Reference Artifacts** modeling the exact AWS STS `AccessDenied` and AWS CloudTrail `AssumeRoleWithWebIdentity` structures until overwritten by an operator's live `make live-proof` run.  
> They are strictly separate from [`scripts/simulate_oidc_sts.py`](../scripts/simulate_oidc_sts.py), which executes offline Python IAM policy evaluation validated against [`scripts/fixtures/sts_golden.json`](../scripts/fixtures/sts_golden.json).

## Shipped Reference Artifacts

| File | Classification | What It Models |
| :--- | :--- | :--- |
| `01-real-sts-branch-denied.log` | Sanitized Reference Artifact | AWS STS `AccessDenied` rejection when a GitHub OIDC JWT from `refs/heads/feat/payments-v2` attempts to assume `gh-actions-payments-api-prod`. |
| `02-real-cloudtrail-event.json` | Sanitized Reference Artifact | AWS CloudTrail `AssumeRoleWithWebIdentity` (`eventVersion: "1.09"`) management event tying `repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/main` to `gh-payments-api-9918273640-alice`. |

---

## End-to-End Capture & Sanitization Workflow

Replace the reference artifacts with captures from your own AWS sandbox using [`sandbox/main.tf`](../sandbox/main.tf) and [`scripts/sanitize_capture.py`](../scripts/sanitize_capture.py):

### Step 1 — Deploy the Zero-Permission Sandbox Role

Run the guided preflight/sandbox helper or apply Terraform directly:

```bash
make live-proof
# or directly:
terraform -chdir=sandbox init
terraform -chdir=sandbox apply -auto-approve \
  -var="github_org=<owner>" \
  -var="github_org_id=<owner_id>" \
  -var="github_repo=<repo>" \
  -var="github_repo_id=<repo_id>"
```

### Step 2 — Capture Run A (`main` ALLOW + CloudTrail) & Run B (Feature-Branch `AccessDenied`)

1. **Run A (`refs/heads/main` — `ALLOW`):** Assume the sandbox role from `main` with `--role-session-name "gh-sandbox-${GITHUB_RUN_ID}-${GITHUB_ACTOR}"`, then query CloudTrail (after 2–5 minutes of propagation):
   ```bash
   aws cloudtrail lookup-events \
     --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRoleWithWebIdentity \
     --max-results 5 \
     --output json > /tmp/raw-cloudtrail.json
   ```
2. **Run B (`refs/heads/feat/payments-v2` — `AccessDenied`):** Capture the STS rejection from a non-`main` branch:
   ```bash
   aws sts assume-role-with-web-identity \
     --role-arn "$(terraform -chdir=sandbox output -raw sandbox_role_arn)" \
     --role-session-name "gh-sandbox-${GITHUB_RUN_ID}-${GITHUB_ACTOR}" \
     --web-identity-token "${ACTIONS_ID_TOKEN}" \
     > /tmp/raw-sts-denied.log 2>&1 || true
   ```

### Step 3 — Sanitize Before Committing (`scripts/sanitize_capture.py`)

Pipe both raw captures through `scripts/sanitize_capture.py` to mask 12-digit AWS account IDs to `123456789012`, `ASIA...` temporary keys to `ASIASAND000000000000`, `sessionToken` / `secretAccessKey` / `webIdentityToken` JSON fields to `<REDACTED>`, and raw `eyJ...` JWTs to `<REDACTED_JWT>`:

```bash
python3 scripts/sanitize_capture.py \
  --in /tmp/raw-sts-denied.log \
  --out 03-real-sandbox-proof/01-real-sts-branch-denied.log

python3 scripts/sanitize_capture.py \
  --in /tmp/raw-cloudtrail.json \
  --out 03-real-sandbox-proof/02-real-cloudtrail-event.json
```

Verify zero secrets remain before committing:

```bash
gitleaks detect --source . --no-git
```

### Step 4 — Tear Down the Ephemeral Sandbox Stack

```bash
terraform -chdir=sandbox destroy -auto-approve \
  -var="github_org=<owner>" \
  -var="github_org_id=<owner_id>" \
  -var="github_repo=<repo>" \
  -var="github_repo_id=<repo_id>"
```
