SHELL := /bin/bash
.DEFAULT_GOAL := verify

.PHONY: verify scan-demo simulate audit-policies scorecard lint

lint:
	@echo "[INFO] Compiling Python scripts..."
	python3 -m py_compile scripts/*.py
	@if command -v actionlint >/dev/null 2>&1; then \
		echo "[INFO] Running actionlint..."; \
		actionlint .github/workflows/verify.yml 02-hardened-production/deploy-hardened.yml || exit 1; \
	else \
		echo "[SKIP] actionlint not found on PATH"; \
	fi
	@if command -v zizmor >/dev/null 2>&1; then \
		echo "[INFO] Running zizmor..."; \
		zizmor .github/workflows/verify.yml 02-hardened-production/deploy-hardened.yml || exit 1; \
	else \
		echo "[SKIP] zizmor not found on PATH"; \
	fi
	@if command -v checkov >/dev/null 2>&1; then \
		echo "[INFO] Running checkov..."; \
		checkov -d 02-hardened-production --quiet --compact || exit 1; \
	else \
		echo "[SKIP] checkov not found on PATH"; \
	fi
	@if command -v terraform >/dev/null 2>&1; then \
		echo "[INFO] Running terraform fmt check..."; \
		terraform -chdir=02-hardened-production fmt -check -diff || exit 1; \
	else \
		echo "[SKIP] terraform not found on PATH"; \
	fi

audit-policies:
	@echo "[INFO] Auditing OIDC trust policies..."
	@if python3 scripts/check_oidc_trust.py 01-vulnerable-pipeline/trust-policy-legacy-mutable.json >/dev/null 2>&1; then \
		echo "[FAIL] Expected vulnerable policy to fail audit"; \
		exit 1; \
	else \
		echo "[EXPECTED-FAIL] Vulnerable trust policy rejected as expected"; \
	fi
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

verify: lint audit-policies scan-demo simulate scorecard
	@echo "[PASS] ALL VERIFICATION GATES SUCCEEDED"
