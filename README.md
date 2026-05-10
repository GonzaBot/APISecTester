# APISecTester

**OWASP API Security Top 10 2023 — Automated CLI Tester**

> 50 Cybersecurity Apps in 100 Days  
> Category: Purple Team (Red + Blue)

---

## ⚠ Legal Disclaimer

**This tool is intended exclusively for authorized security testing.**

Only use it against APIs you own or systems for which you have explicit written permission from the owner. Testing third-party APIs without authorization is **illegal** and may result in criminal penalties under laws such as the Computer Fraud and Abuse Act (CFAA), the Budapest Convention on Cybercrime, and local legislation in your country.

By using this tool, the user accepts full responsibility for how it is used.

---

## What Is It?

APIs are currently the number one attack surface in modern applications. The **OWASP API Security Top 10** is the global reference for the ten most critical security risks affecting REST APIs. The 2023 edition (the latest version) introduces new categories not present in the 2019 list.

**APISecTester** is a Python CLI tool that automatically tests REST APIs against the OWASP API Security Top 10 2023 risks. Unlike many other tools:

- **No OpenAPI/Swagger file required** — works using only the base URL and endpoints
- **Fully offline** — no SaaS dependency or external accounts required
- **Supports real authentication** — Bearer JWT, API Key, and Basic Auth
- **Exportable reports** — JSON for CI/CD pipelines, HTML for clients
- **Implements the 2023 Top 10** — not the outdated 2019 list

---

## What Each Check Does

| ID | Name | Severity | What It Detects |
|---|---|---|---|
| API1:2023 | Broken Object Level Authorization (BOLA/IDOR) | CRITICAL | Access to another user’s resources by changing IDs; ID enumeration |
| API2:2023 | Broken Authentication | HIGH/CRITICAL | JWT alg:none, missing expiration, plain HTTP, token in URL, access without authentication |
| API3:2023 | Broken Object Property Level Authorization | HIGH/MEDIUM | Mass assignment (`admin` fields accepted), sensitive field exposure |
| API4:2023 | Unrestricted Resource Consumption | HIGH | Missing rate limiting (15 requests without HTTP 429 or RateLimit headers) |
| API5:2023 | Broken Function Level Authorization | CRITICAL/HIGH | Accessible admin paths, unrestricted HTTP methods (DELETE on GET-only endpoints) |
| API6:2023 | Unrestricted Access to Sensitive Business Flows | MEDIUM | Sensitive flows without throttling (checkout, transfer, OTP) |
| API7:2023 | Server Side Request Forgery (SSRF) | CRITICAL/HIGH | Timing-based SSRF and confirmed SSRF via cloud metadata exposure |
| API8:2023 | Security Misconfiguration | CRITICAL/LOW | Misconfigured CORS, TRACE enabled, missing security headers, error disclosure |
| API9:2023 | Improper Inventory Management | HIGH/MEDIUM | Accessible legacy API versions, exposed documentation (Swagger, ReDoc) |
| API10:2023 | Unsafe Consumption of APIs | HIGH/MEDIUM | Payload reflection, SSTI (`${7*7}` and `{{7*7}}`) |

---

## What It Does NOT Do (Honest Limitations)

- **No deep fuzzing** — tests targeted vectors, not thousands of payloads
- **API6 and API10 are partially manual** — the tool detects basic patterns, but business logic analysis still requires domain knowledge
- **SSRF without callback server** — only timing and direct-response detection; blind SSRF requires interactsh or Burp Collaborator
- **Does not fully test complex OAuth 2.0 authentication** (flows, code exchange)
- **No framework fingerprinting** or CVE-specific detection
- **No advanced GraphQL testing** beyond exposed endpoint detection

---

## Installation

### Linux / Kali

```bash
chmod +x setup.sh
./setup.sh
```

Or manually:

```bash
pip install requests rich urllib3
python apisectester.py --help
```

### Windows

Double-click `setup.bat`, or run from CMD:

```bat
pip install requests rich urllib3
python apisectester.py --help
```

For interactive scanning: double-click `run.bat`.

---

## Quick Usage

### Windows (Easiest)

Double-click `run.bat` — the interactive launcher guides you step by step.

### Direct CLI Usage

```bash
# Basic scan with bearer token
python apisectester.py \
  --url https://api.target.com \
  --auth bearer \
  --token eyJhbGciOiJSUzI1NiJ9... \
  --endpoint "GET /api/users/{id}" \
  --endpoint "POST /api/users" \
  --user-id 1001 \
  --alt-user-id 1002 \
  --export html

# Run only specific checks
python apisectester.py \
  --url https://api.target.com \
  --auth bearer --token TOKEN \
  --endpoint "GET /api/users/{id}" \
  --checks API1,API4,API8 \
  --export json

# Using API Key authentication
python apisectester.py \
  --url https://api.corp.com \
  --auth apikey \
  --apikey-header "X-Corp-API-Key" \
  --apikey-value "corp_key_abc123" \
  --endpoint "GET /api/employees/{id}" \
  --user-id E001 --alt-user-id E002

# Using Basic Auth
python apisectester.py \
  --url https://api.target.com \
  --auth basic \
  --username admin \
  --password secret \
  --endpoint "GET /api/resources/{id}"
```

### Using a JSON Config File

```bash
python apisectester.py --config target.json --export html
```

---

## The 10 Checks Explained

### API1:2023 — BOLA/IDOR

Checks whether a user can access another user's resources simply by changing the ID in the URL. Requires `--user-id` and `--alt-user-id`.

### API2:2023 — Broken Authentication

Analyzes JWT tokens (when applicable) for insecure configurations such as `alg:none`, missing `exp`, or expiration longer than one year. Also checks whether the API accepts tokens in URLs and whether protected endpoints are accessible without authentication.

### API3:2023 — Object Property Level Authorization

For PUT/POST endpoints, attempts to send privileged fields (`role: admin`, `is_admin: true`). For GET endpoints, searches for sensitive fields in responses (`password`, `secret`, `api_key`).

### API4:2023 — Rate Limiting

Sends 15 requests to the same endpoint and checks for HTTP 429 responses or `X-RateLimit-*` headers. If all requests return 200 without restrictions → **VULNERABLE**.

### API5:2023 — Function Level Authorization

Tests 20+ common administrative paths (`/admin`, `/internal`, `/management`, etc.) using regular user credentials. Also tests dangerous HTTP methods such as DELETE on GET-only endpoints.

### API6:2023 — Sensitive Business Flows

Detects endpoints associated with sensitive workflows (checkout, payment, transfer, OTP) and checks whether they allow multiple rapid requests without throttling.

### API7:2023 — SSRF

Searches for parameters accepting URLs (`url`, `callback`, `webhook`, `redirect`) and tests them using localhost and cloud metadata payloads. Detection is based on timing differences and direct response content.

### API8:2023 — Security Misconfiguration

Checks for insecure CORS configurations (arbitrary origin reflection, wildcard with credentials), TRACE method enabled, missing security headers (`X-Frame-Options`, CSP, HSTS, `X-Content-Type-Options`), error disclosure in 404 pages, and exposed server versions.

### API9:2023 — Improper Inventory Management

If versioning is detected in endpoints (e.g. `/api/v2/`), the tool tests older versions such as `/api/v1/`. It also probes 12 common documentation paths including Swagger, ReDoc, and GraphiQL.

### API10:2023 — Unsafe Consumption of APIs

Injects payloads into POST/PUT fields including XSS, SQL injection, path traversal, and SSTI (`${7*7}` and `{{7*7}}`). Detects reflection and template evaluation behavior.

---

## Advanced Configuration (JSON File)

```json
{
  "target": "https://api.target.com",
  "auth": {
    "type": "bearer",
    "token": "eyJhbGciOiJSUzI1NiJ9..."
  },
  "endpoints": [
    {
      "method": "GET",
      "path": "/api/v2/users/{id}",
      "params": {"id": "1001"},
      "auth_required": true,
      "description": "User profile endpoint"
    },
    {
      "method": "POST",
      "path": "/api/v2/users",
      "body": {"username": "testuser", "email": "test@test.com"},
      "auth_required": true
    },
    {
      "method": "GET",
      "path": "/api/v2/profile",
      "auth_required": true
    }
  ],
  "user_id": "1001",
  "alt_user_id": "1002",
  "delay": 0.3,
  "checks": ["API1", "API2", "API4", "API5", "API8"]
}
```

---

## Authentication

| Type | Flags | Example |
|---|---|---|
| Bearer (JWT) | `--auth bearer --token TOKEN` | `--auth bearer --token eyJhbGci...` |
| API Key | `--auth apikey --apikey-header HDR --apikey-value VAL` | `--auth apikey --apikey-header X-API-Key --apikey-value abc123` |
| Basic Auth | `--auth basic --username U --password P` | `--auth basic --username admin --password secret` |
| No Auth | `--auth none` (default) | Unauthenticated tests |

---

## Output & Interpretation

| Status | Meaning |
|---|---|
| 🔴 VULNERABLE | The issue was confirmed with evidence. High priority. |
| 🟢 SAFE | The check did not detect the issue. False negatives are still possible. |
| 🟡 INDETERMINATE | Could not be automatically determined. Manual review required. |
| ○ SKIPPED | The check could not run due to missing configuration (e.g. missing user ID for API1). |
| ✗ ERROR | Request or connection failed. Check the description for details. |

**Score:** `(SAFE checks / total executed checks) × 100`

| Score | Grade |
|---|---|
| 90-100 | A+ |
| 80-89 | A |
| 70-79 | B |
| 60-69 | C |
| 50-59 | D |
| 0-49 | F |

---

## Report Exporting

```bash
# JSON — for parsing, CI/CD, integrations
python apisectester.py --config c.json --export json

# HTML — for clients and evidence storage
python apisectester.py --config c.json --export html

# Both formats
python apisectester.py --config c.json --export all
```

Reports are saved in:

```text
reports/apisec_{host}_{timestamp}.json|html
```

---

## CI/CD Usage

### GitHub Actions

```yaml
- name: API Security Check
  run: |
    pip install requests rich urllib3
    python apisectester.py \
      --url ${{ vars.API_URL }} \
      --config api_security_config.json \
      --auth bearer \
      --token ${{ secrets.API_TEST_TOKEN }} \
      --checks API4,API8 \
      --no-disclaimer \
      --quiet \
      --export json
  # Exit code 1 if vulnerabilities are found → pipeline fails
```

### Exit Codes

| Code | Meaning |
|---|---|
| 0 | No vulnerabilities detected |
| 1 | At least one VULNERABLE finding |
| 2 | Connection error with the target |

---

## Troubleshooting

**SSL Errors:** Use `--no-verify` for self-signed certificates in lab environments.

**Timeout Issues:** Increase with `--timeout 30`. If the target is slow, also increase `--delay 1.0`.

**No Findings:** Verify the URL is reachable and endpoints are correctly formatted (`GET /api/path`). Run with `--verbose` to see every request.

**Triggered Your Own Rate Limiting:** Increase `--delay 1.0` to reduce request frequency.

**CORS Check Fails:** If the API enforces strict CORS that blocks the `Origin` header, the check may return SAFE even if issues exist. Verify manually.

---

## Dependencies

```text
requests>=2.31.0
rich>=13.0.0
urllib3>=2.0.0
```

Python 3.10+

---

## License

MIT License — See `LICENSE` for details.

Copyright 2026 Gonzabot — 50 Cybersecurity Apps in 100 Days