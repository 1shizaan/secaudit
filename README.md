<div align="center">

# SecAudit

**Static security scanner for any codebase. No API keys. No cloud. Runs locally in seconds.**

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://python.org)
[![OWASP Top 10](https://img.shields.io/badge/checks-OWASP%20Top%2010-red.svg)](https://owasp.org/www-project-top-ten/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen.svg)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](CONTRIBUTING.md)

Checks 60+ security rules across **OWASP Top 10**, secrets, auth flaws, injection,  
rate limiting, and misconfigs — for Python, JavaScript, TypeScript, React, FastAPI, Node, and more.

[**Quick Start**](#quick-start) · [**What It Catches**](#what-it-catches) · [**Output Formats**](#output-formats) · [**Contributing**](#contributing)

</div>

---

## Why SecAudit?

Most security tools require signup, cloud upload, or a dozen dependencies. SecAudit is:

- **Zero dependencies** — pure Python standard library
- **Zero cloud** — everything runs on your machine
- **Zero config** — one command, works on any project
- **Fast** — scans 12,000+ line codebases in under 2 seconds
- **Universal** — Python · JavaScript · TypeScript · React · FastAPI · Flask · Node · Go · Ruby · PHP

```bash
python3 secaudit.py /path/to/your/project
```

---

## Quick Start

```bash
# Clone or download the single file
curl -O https://raw.githubusercontent.com/YOUR_USERNAME/secaudit/main/secaudit.py

# Run on any project
python3 secaudit.py /path/to/your/project

# Or scan current directory
python3 secaudit.py .

# Save a text report
python3 secaudit.py . --output report.txt

# Generate HTML report (open in browser)
python3 secaudit.py . --format html

# JSON output for CI/CD pipelines
python3 secaudit.py . --format json

# Only show HIGH and CRITICAL
python3 secaudit.py . --severity high
```

No pip install. No virtualenv. No API keys. Just Python 3.8+.

---

## What It Catches

###  Secrets & Credentials
- Hardcoded API keys (Anthropic, OpenAI, AWS, Stripe, GitHub, Google, Resend)
- Hardcoded passwords and JWT secrets
- Database connection strings with credentials
- `.env` files committed to the repository
- Real secret values in `.env` files

###  Injection (OWASP A03)
- SQL injection via f-strings or string concatenation in queries
- OS command injection via `subprocess`/`os.system` with user input
- XSS via `dangerouslySetInnerHTML` and direct `innerHTML` assignment
- Server-Side Template Injection (SSTI)
- NoSQL injection, LDAP injection

###  Auth & Access Control (OWASP A01, A07)
- JWT `algorithm: "none"` bypass attack
- JWT signature verification disabled (`verify=False`)
- Hardcoded admin credentials
- Plaintext password comparison
- Weak/placeholder JWT secrets
- Missing CSRF protection on mutating routes
- Timing attack vulnerabilities in secret comparison

###  Sensitive Data Exposure (OWASP A02)
- PII or credentials in log statements
- Stack traces returned to HTTP clients
- Auth tokens stored in `localStorage`
- Secret API keys in frontend environment variables (`VITE_`, `REACT_APP_`)
- CORS wildcard origin (`*`)
- Credentials in URL query parameters
- HTTP instead of HTTPS for external URLs

###  Rate Limiting & DoS
- Auth endpoints (login, register, forgot-password) without rate limiting
- AI/LLM endpoints without per-user rate limits
- Unbounded file upload without size validation

### Configuration & Supply Chain (OWASP A06)
- No `.gitignore` file
- `.env`, `node_modules`, `__pycache__` missing from `.gitignore`
- `console.log` left in production code
- Unresolved security `TODO/FIXME` comments
- Insecure cookie flags (missing `HttpOnly`, `Secure`, `SameSite`)
- Known vulnerable npm packages (lodash, axios, jsonwebtoken, etc.)

###  Python-Specific
- `pickle.loads()` on untrusted data (Remote Code Execution)
- `yaml.load()` without `SafeLoader` (RCE)
- Path traversal via user-controlled file paths
- XML External Entity (XXE) injection
- `shell=True` in subprocess calls
- Catastrophic regex (ReDoS)

### ⚛️Frontend / React
- Array index as React key
- Open redirect from user-controlled input
- URL concatenation in `fetch()` calls

---

## Output Formats

### Text Report (default) — pipe-friendly, readable everywhere

```
══════════════════════════════════════════════════════════════════════
  SecAudit — Static Security Scanner  v1.0.0
  Target : /home/user/myproject
  Files  : 73 scanned  |  Duration: 1.8s
══════════════════════════════════════════════════════════════════════

  SECURITY SCORE: 42/100  (CRITICAL RISK 🔴)
  TOTAL FINDINGS: 53

  🔴 CRITICAL      2  ██
  🟠 HIGH         24  ████████████████████████
  🟡 MEDIUM       19  ███████████████████
  ⚪ LOW           8  ████████

──────────────────────────────────────────────────────────────────────
  🔴 CRITICAL  (2 findings)
──────────────────────────────────────────────────────────────────────

  ┌─ .env File Detected in Repository
  │  📍 .env:0
  │  📂 Category: Secrets & Credentials
  │  🔖 CWE-312  |  OWASP A02:2021
  │
  │  ℹ  .env files contain secrets and must never be version-controlled.
  │
  └─ 🔧 Fix: Add .env to .gitignore. Use .env.example with placeholders.
```

### HTML Report — full dashboard with sidebar, filters, and fixes

```bash
python3 secaudit.py . --format html
# Open secaudit_report.html in your browser
```

### JSON Report — for CI/CD integration

```bash
python3 secaudit.py . --format json --output secaudit.json
```

```json
{
  "meta": { "version": "1.0.0", "score": 42, "files_scanned": 73 },
  "summary": { "CRITICAL": 2, "HIGH": 24, "MEDIUM": 19, "LOW": 8 },
  "findings": [
    {
      "severity": "CRITICAL",
      "category": "Secrets & Credentials",
      "title": ".env File Detected in Repository",
      "file": ".env",
      "line": 0,
      "cwe": "CWE-312",
      "owasp": "A02:2021",
      "fix": "Add .env to .gitignore..."
    }
  ]
}
```

---

## CI/CD Integration

**GitHub Actions:**

```yaml
# .github/workflows/security.yml
name: Security Audit
on: [push, pull_request]

jobs:
  secaudit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run SecAudit
        run: |
          python3 secaudit.py . --format json --output secaudit.json --severity high
          # Fail if CRITICAL or HIGH findings exist
          python3 -c "
          import json, sys
          data = json.load(open('secaudit.json'))
          s = data['summary']
          if s['CRITICAL'] > 0 or s['HIGH'] > 0:
              print(f'❌ {s[\"CRITICAL\"]} CRITICAL, {s[\"HIGH\"]} HIGH findings. Fix before merge.')
              sys.exit(1)
          print('✅ No CRITICAL or HIGH findings.')
          "
      - uses: actions/upload-artifact@v4
        with:
          name: secaudit-report
          path: secaudit.json
```

**Pre-commit hook:**

```bash
# .git/hooks/pre-commit
#!/bin/bash
python3 secaudit.py . --severity critical --no-report
if [ $? -ne 0 ]; then
  echo "❌ Critical security issues found. Fix before committing."
  exit 1
fi
```

---

## Language Support

| Language | Secrets | Injection | Auth | Config |
|----------|---------|-----------|------|--------|
| Python   | ✅ | ✅ | ✅ | ✅ |
| JavaScript | ✅ | ✅ | ✅ | ✅ |
| TypeScript | ✅ | ✅ | ✅ | ✅ |
| React (JSX/TSX) | ✅ | ✅ | ✅ | ✅ |
| Go | ✅ | ⚡ | ✅ | ✅ |
| Ruby | ✅ | ⚡ | ✅ | ✅ |
| PHP | ✅ | ⚡ | ✅ | ✅ |
| YAML/TOML | ✅ | — | — | ✅ |
| Shell scripts | ✅ | ✅ | — | ✅ |

✅ Full support · ⚡ Partial (patterns-based) · — Not applicable

---

## What It Does NOT Replace

SecAudit is a **static analysis** tool — it reads code, it does not execute it. It should complement, not replace:

- `npm audit` / `pip-audit` — dependency vulnerability scanning
- [Snyk](https://snyk.io) / [Semgrep](https://semgrep.dev) — deeper static analysis
- Dynamic testing (DAST) tools like OWASP ZAP
- Manual penetration testing for production systems

Think of SecAudit as a fast, zero-setup first pass to catch the obvious issues before the expensive tools run.

---

## Contributing

Contributions are very welcome — especially new security rules.

**Adding a new rule** is just one tuple:

```python
# In the appropriate PATTERNS list:
(HIGH, 'My New Check',
 r'your_regex_pattern_here',
 'Description of the vulnerability.',
 'Specific fix with code example.',
 'CWE-XXX', 'A0X:2021'),
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for full guidelines.

**Ideas for contributions:**
- Rules for Ruby on Rails, Django, Laravel
- Docker / Kubernetes misconfig checks
- Terraform / IaC security checks
- More language-specific rules

---

## False Positives

SecAudit will have false positives — regex-based scanning always does. Treat findings as **candidates for review**, not confirmed vulnerabilities. A finding like "Missing CSRF Protection" on a route that uses stateless JWT auth is a false positive — skip it.

To suppress a specific line, add a comment:

```python
# secaudit: ignore
jwt_secret = os.getenv("JWT_SECRET")  # this is fine, it's from env
```

*(Suppression via inline comment is on the roadmap)*

---

## License

MIT — use it, fork it, ship it. Attribution appreciated.

---

<div align="center">

Made by [Mohammed Mohi Uddin](https://github.com/1shizaan)

If this helped you catch a bug before production, consider giving it a ⭐

</div>
