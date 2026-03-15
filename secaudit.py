#!/usr/bin/env python3
"""
 ██████╗███████╗ ██████╗ █████╗ ██╗   ██╗██████╗ ██╗████████╗
██╔════╝██╔════╝██╔════╝██╔══██╗██║   ██║██╔══██╗██║╚══██╔══╝
╚█████╗ █████╗  ██║     ███████║██║   ██║██║  ██║██║   ██║
 ╚═══██╗██╔══╝  ██║     ██╔══██║██║   ██║██║  ██║██║   ██║
██████╔╝███████╗╚██████╗██║  ██║╚██████╔╝██████╔╝██║   ██║
╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝ ╚═════╝ ╚═════╝ ╚═╝   ╚═╝

SecAudit — Static Security Scanner for Any Codebase
Version: 1.0.0 | License: MIT | https://github.com/YOUR_USERNAME/secaudit

Checks OWASP Top 10, secrets, auth flaws, injection, misconfigs
Works on Python · JavaScript · TypeScript · React · FastAPI · Flask · Node
No external dependencies. No internet required. Runs in seconds.

Usage:
    python3 secaudit.py /path/to/project
    python3 secaudit.py . --output report.txt
    python3 secaudit.py . --format html
    python3 secaudit.py . --format json
    python3 secaudit.py . --severity high        # only HIGH+ findings
    python3 secaudit.py . --no-report            # console only
"""

import os
import re
import sys
import json
import argparse
from pathlib import Path
from datetime import datetime
from collections import defaultdict
from typing import List

VERSION = "1.0.0"

# ─── SKIP / INCLUDE CONFIG ────────────────────────────────────────────────────

SKIP_DIRS = {
    'node_modules', '.git', '__pycache__', '.next', 'dist', 'build',
    '.venv', 'venv', 'env', 'coverage', '.nyc_output', 'storybook-static',
    '.turbo', '.cache', 'public/static', 'vendor', 'bower_components',
    '.idea', '.vscode', 'target', 'out', '.gradle',
}

EXTENSIONS_TO_SCAN = {
    '.py', '.js', '.jsx', '.ts', '.tsx', '.env', '.json',
    '.yaml', '.yml', '.toml', '.cfg', '.ini', '.sh', '.bash',
    '.sql', '.html', '.md', '.txt', '.rb', '.go', '.php',
}

MAX_FILE_SIZE_MB = 5

# ─── SEVERITY ─────────────────────────────────────────────────────────────────

CRITICAL = 'CRITICAL'
HIGH     = 'HIGH'
MEDIUM   = 'MEDIUM'
LOW      = 'LOW'
INFO     = 'INFO'

SEV_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
SEV_EMOJI = {CRITICAL: '🔴', HIGH: '🟠', MEDIUM: '🟡', LOW: '⚪', INFO: 'ℹ️ '}
SEV_COLOR = {
    CRITICAL: '#DC2626', HIGH: '#D97706',
    MEDIUM: '#1A56DB', LOW: '#6B6B63', INFO: '#A8A89E',
}

# ─── FINDING ──────────────────────────────────────────────────────────────────

class Finding:
    def __init__(self, severity, category, title, description,
                 file_path='', line_num=0, line_content='',
                 fix='', cwe='', owasp=''):
        self.severity     = severity
        self.category     = category
        self.title        = title
        self.description  = description
        self.file_path    = file_path
        self.line_num     = line_num
        self.line_content = line_content.strip()[:200]
        self.fix          = fix
        self.cwe          = cwe
        self.owasp        = owasp

    def to_dict(self):
        return {
            'severity':     self.severity,
            'category':     self.category,
            'title':        self.title,
            'description':  self.description,
            'file':         self.file_path,
            'line':         self.line_num,
            'snippet':      self.line_content,
            'fix':          self.fix,
            'cwe':          self.cwe,
            'owasp':        self.owasp,
        }

# ─── SECURITY RULES ───────────────────────────────────────────────────────────

# Format: (SEVERITY, 'Title', r'regex', 'description', 'fix', 'CWE', 'OWASP?')

SECRETS_PATTERNS = [
    (CRITICAL, 'Hardcoded API Key',
     r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']([a-zA-Z0-9_\-]{20,})["\']',
     'Hardcoded API keys can be extracted from source and abused.',
     'Move to environment variables. Never hardcode credentials.', 'CWE-798'),

    (CRITICAL, 'Hardcoded Secret/Password',
     r'(?i)(secret|password|passwd|pwd)\s*[=:]\s*["\']([^"\']{8,})["\']',
     'Hardcoded credentials are a top cause of breaches.',
     'Use env vars: os.getenv("SECRET") or process.env.SECRET', 'CWE-259'),

    (CRITICAL, 'Private Key / JWT Secret',
     r'(?i)(jwt[_-]?secret|private[_-]?key)\s*[=:]\s*["\']([^"\']{10,})["\']',
     'JWT secret in source lets attackers forge tokens.',
     'Rotate immediately. Store only in env vars.', 'CWE-321'),

    (HIGH, 'Anthropic API Key',
     r'sk-ant-[a-zA-Z0-9\-_]{20,}',
     'Live Anthropic API key found in source.',
     'Revoke at console.anthropic.com and move to env var.', 'CWE-798'),

    (HIGH, 'OpenAI API Key',
     r'sk-[a-zA-Z0-9]{20,}',
     'OpenAI API key found in source.',
     'Revoke and rotate. Use env var OPENAI_API_KEY.', 'CWE-798'),

    (HIGH, 'GitHub Personal Access Token',
     r'ghp_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{82}',
     'GitHub PAT found — full repo/org access risk.',
     'Revoke at github.com/settings/tokens immediately.', 'CWE-798'),

    (HIGH, 'AWS Access Key',
     r'AKIA[0-9A-Z]{16}',
     'AWS access key found — could expose cloud infrastructure.',
     'Rotate in AWS IAM. Use IAM roles instead of keys where possible.', 'CWE-798'),

    (HIGH, 'Stripe API Key',
     r'sk_live_[a-zA-Z0-9]{24,}',
     'Live Stripe secret key found — payment system at risk.',
     'Rotate at dashboard.stripe.com. Use env var STRIPE_SECRET_KEY.', 'CWE-798'),

    (HIGH, 'Resend / Email Service Key',
     r'(?i)(resend[_-]?api[_-]?key|re_[a-zA-Z0-9]{20,})',
     'Email service API key exposed.',
     'Rotate key. Store in RESEND_API_KEY env var.', 'CWE-798'),

    (HIGH, 'Database Connection String with Credentials',
     r'(?i)(postgres|mysql|mongodb|redis|sqlite)://[^\s"\']+:[^\s"\']+@',
     'Database URL with credentials found in code.',
     'Use DATABASE_URL env var. Never commit connection strings.', 'CWE-259'),

    (MEDIUM, 'Generic Token Hardcoded',
     r'(?i)(token|auth[_-]?token)\s*[=:]\s*["\']([a-zA-Z0-9_\.\-]{20,})["\']',
     'Token value hardcoded in source.',
     'Move all tokens to environment variables.', 'CWE-798'),

    (MEDIUM, 'Google API Key',
     r'AIza[0-9A-Za-z\-_]{35}',
     'Google API key found — may expose Maps, Firebase, or GCP services.',
     'Restrict key in Google Cloud Console. Move to env var.', 'CWE-798'),
]

INJECTION_PATTERNS = [
    (CRITICAL, 'SQL Injection Risk (f-string in query)',
     r'(?i)(execute|cursor\.execute|db\.query|session\.execute)\s*\(\s*f["\']',
     'f-string in SQL query enables SQL injection.',
     'Use parameterized queries: cursor.execute("SELECT * FROM t WHERE id = %s", (id,))',
     'CWE-89', 'A03:2021'),

    (HIGH, 'Unsafe eval() Usage',
     r'\beval\s*\(',
     'eval() executes arbitrary code — extremely dangerous with user input.',
     'Remove eval(). Use JSON.parse() for data, or explicit function mapping.',
     'CWE-95', 'A03:2021'),

    (HIGH, 'OS Command Injection Risk',
     r'(?i)(os\.system|subprocess\.call|subprocess\.run|exec|spawn)\s*\([^)]*\+[^)]*\)',
     'Dynamic string in shell command allows OS command injection.',
     'Use subprocess with list args: subprocess.run(["cmd", arg], shell=False)',
     'CWE-78', 'A03:2021'),

    (HIGH, 'XSS via dangerouslySetInnerHTML',
     r'dangerouslySetInnerHTML',
     'Sets raw HTML — XSS risk if content is user-controlled.',
     'Sanitize with DOMPurify before use, or avoid entirely.',
     'CWE-79', 'A03:2021'),

    (HIGH, 'XSS via innerHTML',
     r'\.innerHTML\s*=(?!=)',
     'Direct innerHTML assignment — XSS if content is user-controlled.',
     'Use textContent for text, or sanitize with DOMPurify.',
     'CWE-79', 'A03:2021'),

    (MEDIUM, 'Server-Side Template Injection',
     r'(?i)(render_template_string|jinja2\.Template)\s*\([^)]*request\.',
     'User input in template string enables SSTI.',
     'Never pass user data directly to template strings. Use template files.',
     'CWE-94', 'A03:2021'),

    (MEDIUM, 'NoSQL Injection Risk',
     r'(?i)\$where\s*:|\\.find\s*\(\s*\{[^}]*\$',
     'Potential NoSQL injection via unsanitized query operators.',
     'Validate all query inputs. Reject keys starting with "$".',
     'CWE-943'),

    (MEDIUM, 'LDAP Injection Risk',
     r'(?i)ldap.*search.*\+.*request\.',
     'User input concatenated into LDAP query.',
     'Use parameterized LDAP queries and input whitelisting.',
     'CWE-90'),
]

AUTH_PATTERNS = [
    (CRITICAL, 'Admin Key Hardcoded in Comparison',
     r'(?i)(admin[_-]?key|x-admin-key)\s*[=!]=\s*["\'][^"\']+["\']',
     'Admin key compared against a hardcoded value in source.',
     'Use secrets.compare_digest() and load key from env var.',
     'CWE-798'),

    (HIGH, 'JWT Algorithm: none (Critical Bypass)',
     r'(?i)algorithm\s*[=:]\s*["\']none["\']',
     '"none" algorithm disables signature verification — trivially forgeable tokens.',
     'Always specify algorithm="HS256" or "RS256". Never allow "none".',
     'CWE-347', 'A07:2021'),

    (HIGH, 'JWT Signature Verification Disabled',
     r'(?i)verify\s*=\s*False|"verify_signature"\s*:\s*False',
     'JWT signature verification disabled.',
     'Never disable JWT verification. Remove verify=False.',
     'CWE-347', 'A07:2021'),

    (HIGH, 'Hardcoded Default Credentials',
     r'(?i)(admin|root|superuser)\s*[=:]\s*["\'](?:admin|password|123|root|test)["\']',
     'Default/hardcoded admin credentials.',
     'Remove entirely. Use env vars + strong unique passwords.',
     'CWE-259', 'A07:2021'),

    (HIGH, 'Password Compared in Plaintext',
     r'(?i)(password|passwd)\s*==\s*',
     'Direct password comparison — likely plaintext storage.',
     'Hash passwords: bcrypt.checkpw(provided.encode(), stored_hash)',
     'CWE-256', 'A02:2021'),

    (MEDIUM, 'Weak JWT Secret (placeholder)',
     r'(?i)jwt[_-]?secret\s*[=:]\s*["\'](?:secret|test|dev|debug|change.?me|your.?secret|mysecret)["\']',
     'Weak or placeholder JWT secret — easily guessable.',
     'Generate: python3 -c "import secrets; print(secrets.token_hex(32))"',
     'CWE-321'),

    (MEDIUM, 'Missing CSRF Protection on Mutating Route',
     r'(?i)@(app|router)\.(post|put|delete|patch)\s*\(',
     'POST/PUT/DELETE route — verify CSRF protection is applied.',
     'Use CSRF tokens or SameSite=Strict cookies.',
     'CWE-352', 'A01:2021'),

    (MEDIUM, 'Session Without Expiry',
     r'(?i)session\s*\[.*\]\s*=(?!.*expire)',
     'Session set without explicit expiry.',
     'Always set session expiry: SESSION_LIFETIME = timedelta(hours=1)',
     'CWE-613'),

    (LOW, 'Timing Attack Risk in Secret Comparison',
     r'(?i)(if\s+\w*(?:token|key|secret|password)\w*\s*==\s*)',
     'Direct string comparison of secrets leaks timing information.',
     'Use: import hmac; hmac.compare_digest(provided, expected)',
     'CWE-208'),
]

DATA_EXPOSURE_PATTERNS = [
    (HIGH, 'PII/Credentials in Logs',
     r'(?i)(print|logger\.(info|debug|warning|error)|console\.(log|warn|error))\s*\([^)]*(?:email|password|token|ssn|credit.?card|phone)',
     'PII or credentials being logged — violates privacy regulations.',
     'Never log PII. Log user IDs instead of emails. Mask sensitive fields.',
     'CWE-532', 'A02:2021'),

    (HIGH, 'Stack Trace Returned to Client',
     r'(?i)(traceback\.format_exc|str\(e\)|exception\.message)\s*.*(?:return|response|jsonify)',
     'Internal error details returned to client — reveals system internals.',
     'Return generic 500 errors to clients. Log full details server-side.',
     'CWE-209', 'A05:2021'),

    (HIGH, 'Sensitive Data in localStorage',
     r'localStorage\.(setItem|getItem)\s*\(["\'][^"\']*(?:token|key|password|secret)',
     'Sensitive data in localStorage — accessible to any JS (XSS risk).',
     'Use httpOnly cookies for auth tokens instead.',
     'CWE-922', 'A02:2021'),

    (MEDIUM, 'CORS Wildcard Origin',
     r'(?i)(allow_origins\s*=\s*\[\s*["\']?\*["\']?\s*\]|Access-Control-Allow-Origin["\']?\s*[=:]\s*["\']?\*)',
     'CORS allows all origins — any site can make authenticated cross-origin requests.',
     'Restrict: allow_origins=["https://yourdomain.com"]',
     'CWE-942', 'A05:2021'),

    (MEDIUM, 'HTTP (Non-HTTPS) External URL',
     r'http://(?!localhost|127\.0\.0\.1|0\.0\.0\.0|::1)[a-zA-Z0-9]',
     'Non-localhost HTTP URL — data transmitted unencrypted.',
     'Use HTTPS for all external URLs.',
     'CWE-319'),

    (MEDIUM, 'Credentials in URL Query Params',
     r'(?i)[?&](token|key|password|secret|api[_-]?key)=',
     'Credentials in URL query params — logged by proxies and browsers.',
     'Use Authorization header or POST body for sensitive data.',
     'CWE-598'),

    (MEDIUM, 'API Key Exposed in Frontend Bundle',
     r'(?i)(VITE_|REACT_APP_|NEXT_PUBLIC_)[A-Z_]*(?:KEY|SECRET|TOKEN)\s*=\s*[^\n]{10,}',
     'Secret key in frontend env var — visible in compiled JavaScript bundle.',
     'Only put public/non-secret values in VITE_/REACT_APP_ vars. Use backend proxy for APIs.',
     'CWE-312'),

    (LOW, 'Debug Mode Enabled',
     r'(?i)(debug\s*=\s*True|DEBUG\s*=\s*True|app\.run\s*\([^)]*debug\s*=\s*True)',
     'Debug mode exposes stack traces and interactive debugger in production.',
     'Set debug=False in production. Control via env: DEBUG=False',
     'CWE-94'),

    (LOW, 'Verbose Error Messages',
     r'(?i)(raise\s+HTTPException|abort)\s*\([^)]*detail\s*=\s*str\(',
     'Internal error detail passed directly to HTTP response.',
     'Use generic user-facing messages. Log specifics server-side.',
     'CWE-209'),
]

RATE_LIMIT_PATTERNS = [
    (HIGH, 'Auth Endpoint Without Rate Limiting',
     r'(?i)@(app|router)\.(post)\s*\(["\']/?(?:login|auth|token|register|signup|forgot)["\']',
     'Auth endpoint without visible rate limiting — brute force attack risk.',
     'Add: from slowapi import Limiter; @limiter.limit("5/minute")',
     'CWE-307', 'A07:2021'),

    (MEDIUM, 'AI/LLM Endpoint Without Rate Limiting',
     r'(?i)@(app|router)\.(post)\s*\(["\']/?(?:debug|analyze|chat|complete|generate)["\']',
     'AI endpoint without rate limiting — cost amplification attack risk.',
     'Add per-user rate limit. Track usage and enforce daily limits.',
     'CWE-770'),

    (MEDIUM, 'Unbounded File Upload',
     r'(?i)(file\.read\(\)|request\.files|UploadFile)',
     'File upload without apparent size limit — DoS risk.',
     'Validate: if file.size > MAX_SIZE: raise HTTPException(413)',
     'CWE-400'),

    (LOW, 'No Pagination on List Endpoint',
     r'(?i)@(app|router)\.(get)\s*\(["\']/?[^"\']*s["\'].*\n.*return.*\.all\(\)',
     'List endpoint may return unbounded results — DoS and data leak risk.',
     'Add pagination: ?page=1&limit=50. Never return all records.',
     'CWE-770'),
]

CONFIG_PATTERNS = [
    (MEDIUM, 'console.log in Production Code',
     r'\bconsole\.log\s*\(',
     'console.log leaks internal data and should not be in production.',
     'Remove all console.log. Use structured logging with appropriate levels.',
     'CWE-532'),

    (MEDIUM, 'Security TODO/FIXME Unresolved',
     r'(?i)#\s*(todo|fixme|hack|xxx)\s*.*(?:auth|security|password|token|encrypt|sanitize|vuln)',
     'Security-related TODO left unresolved in code.',
     'Resolve before deploying to production.',
     'CWE-1176'),

    (MEDIUM, 'Insecure Cookie Configuration',
     r'(?i)set_cookie\s*\([^)]*(?!.*httponly)(?!.*secure)',
     'Cookie set without HttpOnly/Secure flags.',
     'set_cookie(key, val, httponly=True, secure=True, samesite="strict")',
     'CWE-614'),

    (LOW, 'Missing Security Headers (no middleware)',
     r'(?i)(app\s*=\s*FastAPI|app\s*=\s*Flask\()',
     'Verify security headers are configured (CSP, HSTS, X-Frame-Options, etc.)',
     'Add: X-Content-Type-Options: nosniff, X-Frame-Options: DENY, Strict-Transport-Security',
     'CWE-693'),

    (LOW, 'Unpinned Dependency in requirements.txt',
     r'^[a-zA-Z][a-zA-Z0-9\-]+\s*$',
     'Unpinned dependency — supply chain attack risk.',
     'Pin all versions: fastapi==0.104.1. Run: pip freeze > requirements.txt',
     'CWE-1357', 'A06:2021'),
]

PYTHON_PATTERNS = [
    (CRITICAL, 'Unsafe Deserialization (pickle)',
     r'(?i)(pickle\.loads|pickle\.load)\s*\(',
     'pickle.loads on untrusted data is Remote Code Execution.',
     'Never unpickle untrusted data. Use json.loads() instead.',
     'CWE-502', 'A08:2021'),

    (CRITICAL, 'Unsafe YAML Load',
     r'yaml\.load\s*\([^)]*(?!Loader=yaml\.SafeLoader|Loader=yaml\.FullLoader)',
     'yaml.load() without SafeLoader can execute arbitrary Python.',
     'Use yaml.safe_load() for all untrusted input.',
     'CWE-502', 'A08:2021'),

    (HIGH, 'Path Traversal Risk',
     r'(?i)(open\s*\([^)]*(?:request|param|query|body)|os\.path\.join\s*\([^)]*(?:request|param))',
     'File path constructed from user input — directory traversal risk.',
     'Validate: safe = Path(BASE).joinpath(user_path).resolve(); assert str(safe).startswith(BASE)',
     'CWE-22', 'A01:2021'),

    (HIGH, 'XML External Entity (XXE) Risk',
     r'(?i)(etree\.parse|minidom\.parseString|lxml\.etree)',
     'XML parsing — verify XXE protection is enabled.',
     'Disable entities: parser = etree.XMLParser(resolve_entities=False, no_network=True)',
     'CWE-611', 'A05:2021'),

    (MEDIUM, 'ReDoS — Catastrophic Regex',
     r'(?i)re\.(match|search|findall)\s*\(["\'][^"\']*(\+|\*|\?)[^"\']*(\+|\*|\?)',
     'Regex with nested quantifiers — Denial of Service via ReDoS.',
     'Test with https://redosify.com. Add re.fullmatch() timeout.',
     'CWE-1333'),

    (MEDIUM, 'Shell=True in subprocess',
     r'(?i)subprocess\.(run|call|Popen)\s*\([^)]*shell\s*=\s*True',
     'shell=True with user input enables command injection.',
     'Use shell=False (default) and pass args as list: subprocess.run(["cmd", arg])',
     'CWE-78', 'A03:2021'),
]

FRONTEND_PATTERNS = [
    (MEDIUM, 'React Key Using Array Index',
     r'key\s*=\s*\{[^}]*index\}',
     'Array index as React key causes subtle rendering bugs.',
     'Use stable unique IDs: key={item.id}',
     'CWE-1177'),

    (MEDIUM, 'Open Redirect from User Input',
     r'(?i)(window\.location|router\.push|navigate)\s*\([^)]*(?:req\.|request\.|params\.|query\.)',
     'Redirect destination from user input — open redirect vulnerability.',
     'Validate redirect URLs against an allowlist before redirecting.',
     'CWE-601', 'A01:2021'),

    (LOW, 'URL Concatenation in fetch()',
     r'fetch\s*\(\s*["\'][^"\']+["\']\s*\+',
     'String concatenation in fetch URL — potential injection.',
     'Encode URL parameters: encodeURIComponent(param)',
     'CWE-918'),
]

ALL_RULE_GROUPS = [
    ('Secrets & Credentials',   SECRETS_PATTERNS),
    ('Injection',               INJECTION_PATTERNS),
    ('Auth & Access Control',   AUTH_PATTERNS),
    ('Sensitive Data Exposure', DATA_EXPOSURE_PATTERNS),
    ('Rate Limiting & DoS',     RATE_LIMIT_PATTERNS),
    ('Configuration',           CONFIG_PATTERNS),
    ('Python / Backend',        PYTHON_PATTERNS),
    ('Frontend / React',        FRONTEND_PATTERNS),
]

# ─── SCANNER ──────────────────────────────────────────────────────────────────

class SecurityScanner:
    def __init__(self, root_path: str, min_severity: str = 'LOW'):
        self.root         = Path(root_path).resolve()
        self.min_severity = min_severity
        self.findings: List[Finding] = []
        self.files_scanned = 0
        self.start_time    = datetime.now()

    def scan(self):
        self._scan_files()
        self._check_env_files()
        self._check_gitignore()
        self._check_package_json_deps()
        self.findings.sort(key=lambda f: (SEV_ORDER[f.severity], f.file_path, f.line_num))
        return self

    def _should_include(self, sev: str) -> bool:
        return SEV_ORDER[sev] <= SEV_ORDER[self.min_severity]

    def _iter_files(self):
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith('.')]
            for fname in filenames:
                fpath = Path(dirpath) / fname
                if fpath.suffix.lower() in EXTENSIONS_TO_SCAN:
                    if fpath.stat().st_size <= MAX_FILE_SIZE_MB * 1024 * 1024:
                        yield fpath

    def _scan_files(self):
        for fpath in self._iter_files():
            self.files_scanned += 1
            self._scan_file(fpath)

    def _scan_file(self, fpath: Path):
        rel = str(fpath.relative_to(self.root))
        try:
            content = fpath.read_text(encoding='utf-8', errors='ignore')
        except Exception:
            return

        lines = content.splitlines()
        ext   = fpath.suffix.lower()

        for category, group in ALL_RULE_GROUPS:
            for rule in group:
                sev, title, pattern = rule[0], rule[1], rule[2]
                desc = rule[3] if len(rule) > 3 else ''
                fix  = rule[4] if len(rule) > 4 else ''
                cwe  = rule[5] if len(rule) > 5 else ''
                owasp = rule[6] if len(rule) > 6 else ''

                if not pattern or not self._should_include(sev):
                    continue

                # Skip rules irrelevant to file type
                if 'React' in title and ext not in ('.jsx', '.tsx', '.js', '.ts'):
                    continue
                if 'SQL' in title and ext not in ('.py', '.js', '.ts', '.sql'):
                    continue
                if 'yaml' in title.lower() and ext not in ('.py', '.yaml', '.yml'):
                    continue
                if ext in ('.md', '.txt') and sev not in (CRITICAL, HIGH):
                    continue
                if ext == '.sql' and category == 'Configuration':
                    continue

                try:
                    for i, line in enumerate(lines, 1):
                        stripped = line.strip()
                        # Skip pure comment lines for most checks
                        is_comment = stripped.startswith(('#', '//', '/*', '*')) and \
                                     'secret' not in title.lower() and \
                                     'password' not in title.lower()
                        if is_comment:
                            continue

                        if re.search(pattern, line, re.IGNORECASE):
                            # Deduplicate — same title+file within 5 lines
                            if not any(f.title == title and f.file_path == rel
                                       and abs(f.line_num - i) <= 5
                                       for f in self.findings):
                                self.findings.append(Finding(
                                    severity=sev, category=category, title=title,
                                    description=desc, file_path=rel, line_num=i,
                                    line_content=line, fix=fix, cwe=cwe, owasp=owasp,
                                ))
                except re.error:
                    pass

    def _check_env_files(self):
        for env_file in self.root.rglob('.env'):
            rel = str(env_file.relative_to(self.root))
            if 'node_modules' in rel or '.venv' in rel:
                continue
            self.findings.append(Finding(
                CRITICAL, 'Secrets & Credentials', '.env File Detected in Repository',
                '.env files contain secrets and must never be version-controlled.',
                rel, 0, '',
                'Add .env to .gitignore. Use .env.example with placeholders. '
                'If committed: git rm --cached .env && git commit -m "remove .env"',
                'CWE-312', 'A02:2021',
            ))
            # Check for real (non-placeholder) values
            try:
                for i, line in enumerate(env_file.read_text(errors='ignore').splitlines(), 1):
                    if '=' in line and not line.strip().startswith('#'):
                        key, _, val = line.partition('=')
                        val = val.strip().strip('"\'')
                        if len(val) > 5 and not any(p in val.lower() for p in
                                ['your_', 'change_me', 'replace', 'example', 'xxx', 'todo', '<', '>']):
                            if any(x in key.upper() for x in ['SECRET', 'KEY', 'PASSWORD', 'TOKEN', 'DSN']):
                                self.findings.append(Finding(
                                    HIGH, 'Secrets & Credentials',
                                    f'Real Secret Value in {rel}',
                                    f'Key "{key.strip()}" has a non-placeholder value. Ensure this file is never committed.',
                                    rel, i, line.strip(),
                                    'Confirm .env is in .gitignore. Rotate immediately if ever committed.',
                                    'CWE-312',
                                ))
            except Exception:
                pass

    def _check_gitignore(self):
        gitignore = self.root / '.gitignore'
        if not gitignore.exists():
            self.findings.append(Finding(
                HIGH, 'Configuration', 'No .gitignore File Found',
                'Without .gitignore, secrets and build artifacts may be committed accidentally.',
                '.gitignore', 0, '',
                'Create .gitignore. Minimum entries: .env, node_modules/, __pycache__/, *.pyc, dist/, .DS_Store',
                'CWE-312',
            ))
            return
        content = gitignore.read_text(errors='ignore')
        for required in ['.env', 'node_modules', '__pycache__']:
            if required not in content:
                self.findings.append(Finding(
                    MEDIUM, 'Configuration', f'.gitignore Missing "{required}"',
                    f'"{required}" not excluded — may be accidentally committed.',
                    '.gitignore', 0, '',
                    f'Add a line containing: {required}', 'CWE-312',
                ))

    def _check_package_json_deps(self):
        known_risky = {
            'lodash':       'Prototype pollution vulnerabilities in versions < 4.17.21',
            'axios':        'SSRF and ReDoS issues in versions < 1.6.0',
            'jsonwebtoken': 'Algorithm confusion vulnerabilities in versions < 9.0.0',
            'node-fetch':   'Multiple CVEs in v2 branch',
            'minimist':     'Prototype pollution in older versions',
        }
        for pkg_file in self.root.rglob('package.json'):
            rel = str(pkg_file.relative_to(self.root))
            if 'node_modules' in rel:
                continue
            try:
                data = json.loads(pkg_file.read_text())
                all_deps = {**data.get('dependencies', {}), **data.get('devDependencies', {})}
                for pkg, reason in known_risky.items():
                    if pkg in all_deps:
                        self.findings.append(Finding(
                            LOW, 'Configuration', f'Potentially Outdated Package: {pkg}',
                            reason,
                            rel, 0, f'"{pkg}": "{all_deps[pkg]}"',
                            f'Run: npm audit fix. Update {pkg} to latest safe version.',
                            'CWE-1357', 'A06:2021',
                        ))
            except Exception:
                pass

# ─── REPORTERS ────────────────────────────────────────────────────────────────

class TextReporter:
    """Outputs a clean, readable text report — great for terminals, piping, or saving to file."""

    W = 70  # width

    def __init__(self, scanner: SecurityScanner, output_path: str = None):
        self.scanner     = scanner
        self.output_path = output_path
        self.lines       = []

    def _l(self, text=''):
        self.lines.append(text)

    def generate(self) -> str:
        s = self.scanner
        findings = s.findings
        counts   = defaultdict(int)
        for f in findings:
            counts[f.severity] += 1

        total    = len(findings)
        duration = (datetime.now() - s.start_time).total_seconds()
        score    = max(0, 100 - (counts[CRITICAL]*25 + counts[HIGH]*10 + counts[MEDIUM]*3 + counts[LOW]*1))

        L = self._l
        W = self.W

        L('=' * W)
        L('  SecAudit — Static Security Scanner  v' + VERSION)
        L(f'  Target : {s.root}')
        L(f'  Date   : {s.start_time.strftime("%Y-%m-%d %H:%M:%S")}')
        L(f'  Files  : {s.files_scanned} scanned  |  Duration: {duration:.1f}s')
        L('=' * W)
        L()

        # Score + summary
        if score >= 80:
            grade = 'GOOD ✅'
        elif score >= 60:
            grade = 'NEEDS WORK ⚠️'
        else:
            grade = 'CRITICAL RISK 🔴'

        L(f'  SECURITY SCORE: {score}/100  ({grade})')
        L(f'  TOTAL FINDINGS: {total}')
        L()

        for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]:
            n = counts[sev]
            if n:
                bar = '█' * min(n, 35)
                L(f'  {SEV_EMOJI[sev]} {sev:<10} {n:>3}  {bar}')
        L()

        if counts[CRITICAL]:
            L(f'  ⛔  {counts[CRITICAL]} CRITICAL issue(s) — do NOT deploy until resolved.')
        elif counts[HIGH]:
            L(f'  ⚠️   {counts[HIGH]} HIGH issue(s) — resolve before public launch.')
        else:
            L('  ✅  No CRITICAL or HIGH issues found.')

        # ── FINDINGS BY SEVERITY ──────────────────────────────────────────────
        for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]:
            sev_findings = [f for f in findings if f.severity == sev]
            if not sev_findings:
                continue

            L()
            L('─' * W)
            L(f'  {SEV_EMOJI[sev]} {sev}  ({len(sev_findings)} findings)')
            L('─' * W)

            for f in sev_findings:
                L()
                loc = f'{f.file_path}:{f.line_num}' if f.file_path else 'Project-level'
                L(f'  ┌─ {f.title}')
                L(f'  │  📍 {loc}')
                L(f'  │  📂 Category: {f.category}')
                if f.cwe:
                    ref = f'{f.cwe}'
                    if f.owasp:
                        ref += f'  |  OWASP {f.owasp}'
                    L(f'  │  🔖 {ref}')
                L(f'  │')
                L(f'  │  ℹ  {f.description}')
                if f.line_content:
                    snippet = f.line_content[:100] + ('...' if len(f.line_content) > 100 else '')
                    L(f'  │')
                    L(f'  │  Code:  {snippet}')
                L(f'  │')
                L(f'  └─ 🔧 Fix: {f.fix}')

        # ── BY CATEGORY SUMMARY ───────────────────────────────────────────────
        L()
        L('=' * W)
        L('  FINDINGS BY CATEGORY')
        L('=' * W)
        by_cat = defaultdict(list)
        for f in findings:
            by_cat[f.category].append(f)
        for cat, cat_findings in sorted(by_cat.items(), key=lambda x: -len(x[1])):
            cat_counts = defaultdict(int)
            for f in cat_findings:
                cat_counts[f.severity] += 1
            parts = []
            for sev in [CRITICAL, HIGH, MEDIUM, LOW]:
                if cat_counts[sev]:
                    parts.append(f'{SEV_EMOJI[sev]}{cat_counts[sev]}')
            L(f'  {cat:<35} {len(cat_findings):>3} findings  {" ".join(parts)}')

        # ── PRE-DEPLOY CHECKLIST ──────────────────────────────────────────────
        L()
        L('=' * W)
        L('  PRE-DEPLOYMENT SECURITY CHECKLIST')
        L('=' * W)
        checklist = [
            (counts[CRITICAL] == 0, 'Zero CRITICAL findings'),
            (counts[HIGH] == 0,     'Zero HIGH findings'),
            (None, 'Run: npm audit --audit-level=moderate (frontend)'),
            (None, 'Run: pip-audit -r requirements.txt (backend)'),
            (None, '.env is in .gitignore and not in git history'),
            (None, 'HTTPS enforced on all external endpoints'),
            (None, 'Rate limits on all auth + AI routes'),
            (None, 'CORS restricted to your production domain'),
            (None, 'Security headers set (CSP, HSTS, X-Frame-Options)'),
            (None, 'All user inputs validated via Pydantic / Zod'),
            (None, 'Error responses do not leak internal details'),
            (None, 'Cookies: HttpOnly=True, Secure=True, SameSite=Strict'),
        ]
        for done, item in checklist:
            if done is True:
                L(f'  ✅ {item}')
            elif done is False:
                L(f'  ❌ {item}')
            else:
                L(f'  ☐  {item}')

        L()
        L('=' * W)
        L(f'  Full report saved.')
        L('=' * W)
        L()

        return '\n'.join(self.lines)

    def save(self):
        report = self.generate()
        # Always print to console
        print(report)
        # Save to file if requested
        if self.output_path:
            Path(self.output_path).write_text(report, encoding='utf-8')
            print(f'\n  📄 Report saved to: {self.output_path}')


class JsonReporter:
    def __init__(self, scanner: SecurityScanner, output_path: str):
        self.scanner     = scanner
        self.output_path = output_path

    def save(self):
        s = self.scanner
        counts = defaultdict(int)
        for f in s.findings:
            counts[f.severity] += 1
        score = max(0, 100 - (counts[CRITICAL]*25 + counts[HIGH]*10 + counts[MEDIUM]*3 + counts[LOW]*1))

        data = {
            'meta': {
                'version':       VERSION,
                'target':        str(s.root),
                'timestamp':     s.start_time.isoformat(),
                'files_scanned': s.files_scanned,
                'score':         score,
            },
            'summary': {sev: counts[sev] for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]},
            'findings': [f.to_dict() for f in s.findings],
        }
        Path(self.output_path).write_text(json.dumps(data, indent=2), encoding='utf-8')
        print(f'\n  📄 JSON report saved to: {self.output_path}')


class HtmlReporter:
    def __init__(self, scanner: SecurityScanner, output_path: str):
        self.scanner     = scanner
        self.output_path = output_path

    def save(self):
        s = self.scanner
        counts = defaultdict(int)
        for f in s.findings:
            counts[f.severity] += 1
        score = max(0, 100 - (counts[CRITICAL]*25 + counts[HIGH]*10 + counts[MEDIUM]*3 + counts[LOW]*1))
        score_color = '#16A34A' if score >= 80 else '#D97706' if score >= 60 else '#DC2626'
        total = len(s.findings)

        by_cat = defaultdict(list)
        for f in s.findings:
            by_cat[f.category].append(f)

        def e(t): return str(t).replace('&','&amp;').replace('<','&lt;').replace('>','&gt;').replace('"','&quot;')

        findings_html = ''
        for sev in [CRITICAL, HIGH, MEDIUM, LOW, INFO]:
            sf = [f for f in s.findings if f.severity == sev]
            if not sf:
                continue
            findings_html += f'<div class="sev-group"><h2 class="sh" style="color:{SEV_COLOR[sev]}">{SEV_EMOJI[sev]} {sev} ({len(sf)})</h2>'
            for f in sf:
                loc = f'{e(f.file_path)}:{f.line_num}' if f.file_path else 'Project-level'
                code = f'<pre class="code">{e(f.line_content)}</pre>' if f.line_content else ''
                refs = ''
                if f.cwe:   refs += f'<span class="tag">{e(f.cwe)}</span>'
                if f.owasp: refs += f'<span class="tag owasp">OWASP {e(f.owasp)}</span>'
                if f.category: refs += f'<span class="tag cat">{e(f.category)}</span>'
                findings_html += f'''<div class="finding sev-{sev.lower()}">
  <div class="fh"><span class="ft">{e(f.title)}</span><span class="fl">{loc}</span></div>
  <div class="fb">
    <div class="desc">{e(f.description)}</div>
    {code}
    <div class="fix">🔧 <strong>Fix:</strong> {e(f.fix)}</div>
    <div class="meta">{refs}</div>
  </div>
</div>'''
            findings_html += '</div>'

        cat_html = ''
        for cat, cf in sorted(by_cat.items(), key=lambda x: -len(x[1])):
            cc = defaultdict(int)
            for f in cf: cc[f.severity] += 1
            dots = ''.join(f'<span style="color:{SEV_COLOR[sv]}">' + '●'*min(cc[sv],5) + '</span>'
                           for sv in [CRITICAL,HIGH,MEDIUM,LOW] if cc[sv])
            cat_html += f'<div class="cr"><span class="cn">{e(cat)}</span><span class="cc">{len(cf)} {dots}</span></div>'

        html = f'''<!DOCTYPE html><html lang="en"><head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SecAudit Report — {e(str(s.root))}</title>
<style>
*{{box-sizing:border-box;margin:0;padding:0}}
body{{font-family:system-ui,-apple-system,sans-serif;background:#FAFAF8;color:#0F0F0E;line-height:1.5;font-size:14px}}
.top{{position:sticky;top:0;background:rgba(250,250,248,.95);backdrop-filter:blur(12px);border-bottom:1px solid #E2E0DA;padding:12px 24px;display:flex;align-items:center;justify-content:space-between;z-index:99}}
.logo{{font-weight:700;font-size:15px}}.ts{{font-size:11px;color:#A8A89E;font-family:monospace}}
.wrap{{max-width:1200px;margin:0 auto;padding:28px 24px}}
.hero{{display:grid;grid-template-columns:repeat(4,1fr);gap:1px;background:#E2E0DA;border-radius:12px;overflow:hidden;border:1px solid #E2E0DA;margin-bottom:24px}}
.hc{{background:#FAFAF8;padding:20px 16px;text-align:center}}
.hv{{font-size:34px;font-weight:600;line-height:1;margin-bottom:4px;font-family:monospace;letter-spacing:-.03em}}
.hl{{font-size:11px;color:#A8A89E}}
.grid{{display:grid;grid-template-columns:260px 1fr;gap:16px}}
.side{{display:flex;flex-direction:column;gap:12px}}
.panel{{background:#F4F3F0;border:1px solid #E2E0DA;border-radius:10px;padding:16px}}
.panel h3{{font-size:12px;font-weight:600;margin-bottom:12px;color:#6B6B63;text-transform:uppercase;letter-spacing:.05em}}
.cr{{display:flex;justify-content:space-between;align-items:center;padding:7px 0;border-bottom:1px solid #E2E0DA;font-size:12px}}
.cr:last-child{{border-bottom:none}}.cn{{color:#6B6B63}}.cc{{font-family:monospace;font-size:11px;display:flex;align-items:center;gap:3px}}
.sev-group{{margin-bottom:20px}}
.sh{{font-size:15px;font-weight:700;margin-bottom:10px;padding-bottom:7px;border-bottom:2px solid currentColor}}
.finding{{border:1px solid #E2E0DA;border-radius:9px;overflow:hidden;margin-bottom:8px}}
.finding.sev-critical{{border-left:4px solid #DC2626}}
.finding.sev-high{{border-left:4px solid #D97706}}
.finding.sev-medium{{border-left:4px solid #1A56DB}}
.finding.sev-low{{border-left:4px solid #A8A89E}}
.finding.sev-info{{border-left:4px solid #A8A89E}}
.fh{{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;background:#F4F3F0;border-bottom:1px solid #E2E0DA;gap:8px;flex-wrap:wrap}}
.ft{{font-weight:600;font-size:13px}}.fl{{font-family:monospace;font-size:11px;color:#A8A89E;background:#ECEAE5;padding:2px 7px;border-radius:4px}}
.fb{{padding:12px}}
.desc{{font-size:12px;color:#6B6B63;margin-bottom:8px}}
.code{{font-family:monospace;font-size:11px;background:#0F0F0E;color:#A8A89E;padding:9px 12px;border-radius:6px;margin-bottom:8px;overflow-x:auto;white-space:pre}}
.fix{{font-size:12px;background:rgba(22,163,74,.06);border:1px solid rgba(22,163,74,.2);border-radius:6px;padding:8px 12px;margin-bottom:8px}}
.meta{{display:flex;gap:5px;flex-wrap:wrap}}
.tag{{font-family:monospace;font-size:10px;padding:2px 6px;border-radius:3px;background:#ECEAE5;color:#6B6B63;border:1px solid #E2E0DA}}
.tag.owasp{{background:rgba(26,86,219,.08);color:#1A56DB;border-color:rgba(26,86,219,.2)}}
.tag.cat{{background:rgba(217,119,6,.08);color:#D97706;border-color:rgba(217,119,6,.2)}}
.cl{{display:flex;flex-direction:column;gap:7px;font-size:12px}}
@media(max-width:900px){{.grid{{grid-template-columns:1fr}}.hero{{grid-template-columns:1fr 1fr}}}}
</style></head><body>
<div class="top">
  <div class="logo">⚡ SecAudit v{VERSION}</div>
  <span class="ts">{e(str(s.root))} · {s.files_scanned} files · {s.start_time.strftime('%Y-%m-%d %H:%M')}</span>
</div>
<div class="wrap">
  <div class="hero">
    <div class="hc"><div class="hv" style="color:{score_color}">{score}</div><div class="hl">Security Score / 100</div></div>
    <div class="hc"><div class="hv" style="color:{SEV_COLOR[CRITICAL]}">{counts[CRITICAL]}</div><div class="hl">Critical</div></div>
    <div class="hc"><div class="hv" style="color:{SEV_COLOR[HIGH]}">{counts[HIGH]}</div><div class="hl">High</div></div>
    <div class="hc"><div class="hv" style="color:{SEV_COLOR[MEDIUM]}">{counts[MEDIUM]+counts[LOW]}</div><div class="hl">Medium + Low</div></div>
  </div>
  <div class="grid">
    <div class="side">
      <div class="panel"><h3>By Category</h3>{cat_html}</div>
      <div class="panel"><h3>Severity</h3>
        {''.join(f'<div class="cr"><span class="cn" style="color:{SEV_COLOR[sv]}">{SEV_EMOJI[sv]} {sv}</span><span class="cc" style="color:{SEV_COLOR[sv]};font-weight:600">{counts[sv]}</span></div>' for sv in [CRITICAL,HIGH,MEDIUM,LOW,INFO])}
      </div>
      <div class="panel" style="border-left:3px solid #1A56DB">
        <h3>Pre-Deploy Checklist</h3>
        <div class="cl">
          <span>{"✅" if counts[CRITICAL]==0 else "❌"} Zero CRITICAL issues</span>
          <span>{"✅" if counts[HIGH]==0 else "❌"} Zero HIGH issues</span>
          <span>☐ npm audit (frontend)</span>
          <span>☐ pip-audit (backend)</span>
          <span>☐ .env not in git history</span>
          <span>☐ HTTPS on all endpoints</span>
          <span>☐ Rate limits on auth routes</span>
          <span>☐ CORS restricted to prod</span>
          <span>☐ Security headers set</span>
          <span>☐ All inputs validated</span>
        </div>
      </div>
    </div>
    <div>{findings_html or '<div style="text-align:center;padding:48px;color:#A8A89E">🎉 No findings at this severity level.</div>'}</div>
  </div>
</div></body></html>'''

        Path(self.output_path).write_text(html, encoding='utf-8')
        print(f'\n  📄 HTML report saved to: {self.output_path}')

# ─── CLI ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        prog='secaudit',
        description='Static security scanner for any codebase — OWASP Top 10, secrets, auth, injection, misconfig.',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python3 secaudit.py .                          # scan current dir, print report
  python3 secaudit.py /path/to/project           # scan specific dir
  python3 secaudit.py . --output report.txt      # save text report
  python3 secaudit.py . --format html            # save HTML report
  python3 secaudit.py . --format json            # save JSON report (CI/CD)
  python3 secaudit.py . --severity high          # only HIGH+ findings
  python3 secaudit.py . --no-report              # console output only
        '''
    )
    parser.add_argument('path',         help='Path to scan (directory)')
    parser.add_argument('--output',     help='Output file path (default: secaudit_report.txt / .html / .json)', default=None)
    parser.add_argument('--format',     help='Output format: text (default), html, json', default='text',
                        choices=['text', 'html', 'json'])
    parser.add_argument('--severity',   help='Minimum severity to report: critical, high, medium, low (default: low)',
                        default='low', choices=['critical', 'high', 'medium', 'low', 'info'])
    parser.add_argument('--no-report',  help='Skip saving report file (console only)', action='store_true')
    parser.add_argument('--version',    action='version', version=f'SecAudit {VERSION}')

    args = parser.parse_args()

    target = Path(args.path)
    if not target.exists():
        print(f"Error: path '{args.path}' does not exist.")
        sys.exit(1)

    min_sev = args.severity.upper()

    print(f'\n  ⚡ SecAudit v{VERSION}  |  Scanning: {target.resolve()}')
    print(f'  Min severity: {min_sev}  |  Format: {args.format}')
    print()

    scanner = SecurityScanner(str(target), min_severity=min_sev)
    scanner.scan()

    if args.no_report:
        # Just print summary to console
        counts = defaultdict(int)
        for f in scanner.findings: counts[f.severity] += 1
        for sev in [CRITICAL, HIGH, MEDIUM, LOW]:
            if counts[sev]:
                print(f'  {SEV_EMOJI[sev]} {sev}: {counts[sev]}')
        return

    # Determine output path
    if args.output:
        out_path = args.output
    else:
        ext_map = {'text': 'txt', 'html': 'html', 'json': 'json'}
        out_path = str(target.resolve() / f'secaudit_report.{ext_map[args.format]}')

    if args.format == 'html':
        HtmlReporter(scanner, out_path).save()
        # Also print a short text summary to console
        TextReporter(scanner).generate()
        counts = defaultdict(int)
        for f in scanner.findings: counts[f.severity] += 1
        total = len(scanner.findings)
        print(f'\n  FINDINGS: {total} total')
        for sev in [CRITICAL, HIGH, MEDIUM, LOW]:
            if counts[sev]:
                print(f'  {SEV_EMOJI[sev]} {sev}: {counts[sev]}')
        if counts[CRITICAL]:
            print(f'\n  ⛔ {counts[CRITICAL]} CRITICAL — do NOT deploy.')
        elif counts[HIGH]:
            print(f'\n  ⚠️  {counts[HIGH]} HIGH — fix before launch.')
        else:
            print('\n  ✅ No CRITICAL or HIGH issues.')
        print(f'\n  📄 Full HTML report: {out_path}')

    elif args.format == 'json':
        JsonReporter(scanner, out_path).save()
        counts = defaultdict(int)
        for f in scanner.findings: counts[f.severity] += 1
        for sev in [CRITICAL, HIGH, MEDIUM, LOW]:
            if counts[sev]:
                print(f'  {SEV_EMOJI[sev]} {sev}: {counts[sev]}')

    else:  # text (default)
        TextReporter(scanner, out_path).save()


if __name__ == '__main__':
    main()
