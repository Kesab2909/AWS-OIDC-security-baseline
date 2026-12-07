# Security Policy

## Supported Versions

| Version | Supported | Notes |
| :--- | :---: | :--- |
| `v1.0.x` | Yes | Active security updates and verification gate maintenance |
| `< v1.0.0` | No | Unsupported pre-release baseline drafts |

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Please report security findings privately through GitHub's Private Vulnerability Reporting / Security Advisories on `Kesab2909/AWS-CICD-Security-Baseline`:

- Navigate to the repository's **Security → Advisories → Report a vulnerability** page on GitHub (`https://github.com/Kesab2909/AWS-CICD-Security-Baseline/security/advisories/new`).
- Include affected file paths, reproduction steps, and any relevant trust policy or workflow snippet (with all real AWS account IDs, tokens, or credentials redacted).

We acknowledge reports promptly and coordinate remediation and disclosure before publishing any advisory.

## Intentionally Vulnerable Reference Fixtures

The `01-vulnerable-pipeline/` directory (`deploy-vulnerable.yml`, `trust-policy-legacy-mutable.json`, and `scanner-failures.log`) contains **intentionally insecure reference fixtures** used for negative verification testing (`make audit-policies`, `make scan-demo`, and `make simulate`). Findings reported against files inside `01-vulnerable-pipeline/` are expected behavior and should not be reported as vulnerabilities.
