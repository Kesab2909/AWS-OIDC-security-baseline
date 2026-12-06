SHELL := /bin/bash
.DEFAULT_GOAL := verify

.PHONY: verify scan-demo simulate audit-policies scorecard lint check-dual-stack-expiry live-proof

lint:
	@echo "[INFO] Compiling Python scripts..."
	python3 -m py_compile scripts/*.py
	@if command -v actionlint >/dev/null 2>&1; then \
		echo "[INFO] Running actionlint..."; \
		actionlint .github/workflows/verify.yml 02-hardened-production/deploy-hardened.yml || exit 1; \
	else \
		if [ "$${CI:-false}" = "true" ]; then echo "[FAIL] actionlint is required when CI=true" >&2; exit 1; else echo "[SKIP] actionlint not installed locally"; fi; \
	fi
	@if command -v zizmor >/dev/null 2>&1; then \
		echo "[INFO] Running zizmor..."; \
		zizmor .github/workflows/verify.yml 02-hardened-production/deploy-hardened.yml || exit 1; \
	else \
		if [ "$${CI:-false}" = "true" ]; then echo "[FAIL] zizmor is required when CI=true" >&2; exit 1; else echo "[SKIP] zizmor not installed locally"; fi; \
	fi
	@if command -v checkov >/dev/null 2>&1; then \
		echo "[INFO] Running checkov..."; \
		checkov -d 02-hardened-production --framework terraform --quiet || exit 1; \
	else \
		if [ "$${CI:-false}" = "true" ]; then echo "[FAIL] checkov is required when CI=true" >&2; exit 1; else echo "[SKIP] checkov not installed locally"; fi; \
	fi
	@if command -v terraform >/dev/null 2>&1; then \
		echo "[INFO] Running terraform fmt check..."; \
		terraform -chdir=02-hardened-production fmt -check -diff && terraform -chdir=sandbox fmt -check -diff || exit 1; \
	else \
		if [ "$${CI:-false}" = "true" ]; then echo "[FAIL] terraform is required when CI=true" >&2; exit 1; else echo "[SKIP] terraform not installed locally"; fi; \
	fi

check-dual-stack-expiry:
	@echo "[INFO] Checking dual_stack migration phase and expiry guard..."
	@python3 -c 'import datetime, pathlib, re, sys; text = pathlib.Path("02-hardened-production/oidc-immutable.tf").read_text(encoding="utf-8"); m_phase = re.search(r"variable\s+\"migration_phase\"\s*\{.*?default\s*=\s*\"([^\"]+)\"", text, re.S); m_exp = re.search(r"variable\s+\"dual_stack_expires_on\"\s*\{.*?default\s*=\s*\"([^\"]+)\"", text, re.S); phase = m_phase.group(1) if m_phase else ""; exp_s = m_exp.group(1) if m_exp else ""; today = datetime.datetime.now(datetime.timezone.utc).date(); exp_d = datetime.date.fromisoformat(exp_s) if exp_s else None; bad = (not phase or not exp_d or phase == "dual_stack" or exp_d < today); print(f"[FAIL] Invalid or expired dual_stack state: migration_phase={phase!r}, dual_stack_expires_on={exp_s!r}, utc_today={today}", file=sys.stderr) if bad else print(f"[PASS] migration_phase={phase}, dual_stack_expires_on={exp_s} (UTC today={today})"); sys.exit(1 if bad else 0)'

audit-policies:
	@echo "[INFO] Auditing OIDC trust policies..."
	@if python3 scripts/check_oidc_trust.py 01-vulnerable-pipeline/trust-policy-legacy-mutable.json >/dev/null 2>&1; then \
		echo "[FAIL] Expected vulnerable policy to fail audit"; \
		exit 1; \
	else \
		echo "[EXPECTED-FAIL] Vulnerable trust policy rejected as expected"; \
	fi
	python3 scripts/check_oidc_trust.py 01-vulnerable-pipeline/trust-policy-legacy-mutable.json --fix | python3 -m json.tool >/dev/null
	@echo "[PASS] Legacy trust policy --fix JSON output verified"
	python3 scripts/check_oidc_trust.py 02-hardened-production/trust-policy-hardened.json
	@echo "[PASS] Hardened trust policy verified"

scan-demo:
	@echo "[INFO] Running offline demo scanners..."
	python3 scripts/scan_account.py --demo
	python3 scripts/inspect_repo_oidc.py --demo

simulate:
	@echo "[INFO] Running OIDC STS trust policy simulation..."
	python3 scripts/simulate_oidc_sts.py

scorecard:
	@echo "[INFO] Generating security scorecard..."
	python3 scripts/generate_scorecard.py
	test -s SCORECARD.md
	@echo "[PASS] SCORECARD.md verified"

live-proof:
	@echo "[INFO] Preparing ephemeral AWS sandbox verification stack (sandbox/)..."
	@echo "[INFO] Inspect sandbox/README.md before running 'terraform -chdir=sandbox apply' against an AWS sandbox account."
	@if command -v terraform >/dev/null 2>&1; then \
		terraform -chdir=sandbox fmt -check -diff || exit 1; \
		if terraform -chdir=sandbox init -backend=false >/dev/null 2>&1; then \
			terraform -chdir=sandbox validate || exit 1; \
		else \
			echo "[INFO] Offline mode: skipped provider plugin download during init -backend=false."; \
		fi; \
	else \
		echo "[SKIP] terraform not installed locally"; \
	fi

verify: lint check-dual-stack-expiry audit-policies scan-demo simulate scorecard
	@echo "[PASS] ALL VERIFICATION GATES SUCCEEDED"
