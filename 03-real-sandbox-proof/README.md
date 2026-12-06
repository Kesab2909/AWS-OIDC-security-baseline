# Real AWS Sandbox Proof & Redaction Guide

> **Artifact Distinction:** This directory (`03-real-sandbox-proof/`) stores **captured AWS CLI STS and CloudTrail artifacts** from an AWS sandbox deployment, sanitized to synthetic account `123456789012` and documentation credential placeholder `ASIAIOSFODNN7EXAMPLE`.  
> It is strictly separate from [`scripts/simulate_oidc_sts.py`](../scripts/simulate_oidc_sts.py), which runs **`[SIMULATED OFFLINE POLICY EVALUATION — Zero AWS API calls executed]`** locally in Python.

## Captured Proof Artifacts

| File | Evidence Type | What It Demonstrates |
| :--- | :--- | :--- |
| `01-real-sts-branch-denied.log` | Live STS Rejection Log | AWS STS rejecting a real GitHub OIDC JWT issued on feature branch `refs/heads/feat/payments-v2` (`AccessDenied`) against `gh-actions-payments-api-prod`. |
| `02-real-cloudtrail-event.json` | CloudTrail Management Event | Immutable AWS CloudTrail `AssumeRoleWithWebIdentity` audit record tying `repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/main` to session `gh-payments-api-9918273640-alice`. |

---

## Reproducing & Capturing Fresh Live Sandbox Evidence

### Step 1 — Capture Live STS Branch Denial (`01-real-sts-branch-denied.log`)

Trigger a workflow run on a non-`main` branch (such as `refs/heads/feat/payments-v2`) using [`02-hardened-production/deploy-hardened.yml`](../02-hardened-production/deploy-hardened.yml), or invoke `aws sts assume-role-with-web-identity` with the workflow's OIDC JWT against `arn:aws:iam::123456789012:role/gh-actions-payments-api-prod` and capture the `AccessDenied` rejection:

```bash
aws sts assume-role-with-web-identity \
  --role-arn "arn:aws:iam::<YOUR_ACCOUNT_ID>:role/gh-actions-payments-api-prod" \
  --role-session-name "gh-payments-api-${GITHUB_RUN_ID}-${GITHUB_ACTOR}" \
  --web-identity-token "${ACTIONS_ID_TOKEN}" \
  2>&1 | tee 03-real-sandbox-proof/01-real-sts-branch-denied.log
```

Expected response when `sub` is `repo:acme-corp@1048576/payments-api@9876543:ref:refs/heads/feat/payments-v2`:

```text
An error occurred (AccessDenied) when calling the AssumeRoleWithWebIdentity operation: Not authorized to perform sts:AssumeRoleWithWebIdentity
```

### Step 2 — Capture Live CloudTrail Non-Repudiation Event (`02-real-cloudtrail-event.json`)

After a successful `refs/heads/main` deployment assumes the hardened role, wait 2–5 minutes for CloudTrail event delivery and query the management event:

```bash
aws cloudtrail lookup-events \
  --lookup-attributes AttributeKey=EventName,AttributeValue=AssumeRoleWithWebIdentity \
  --max-results 5 \
  --output json
```

Extract the matching `CloudTrailEvent` JSON payload into `03-real-sandbox-proof/02-real-cloudtrail-event.json` (pretty-printed with 2-space indentation).

### Step 3 — Sanitize & Redact Before Commit

Before committing captured evidence to Git:

1. Replace every 12-digit AWS account ID with synthetic account `123456789012`.
2. Replace any captured JWT (`--web-identity-token`) with `<REDACTED_JWT>`.
3. Scrub `accessKeyId` (replace with AWS documentation placeholder `ASIAIOSFODNN7EXAMPLE`) and `sessionToken` (`<REDACTED_SESSION_TOKEN>` or remove the field).
4. Verify zero secrets or real credentials remain across the repository:

```bash
gitleaks detect --source . --no-git
```
