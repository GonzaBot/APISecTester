#!/usr/bin/env python3
"""
APISecTester v1.0 - OWASP API Security Top 10 2023 Tester
50 Cybersecurity Apps in 100 Days - Gonzabot
Category: Purple Team (red + blue)

LEGAL: For authorized security testing only.
"""

# ------------------------------------------------------------------------------
# IMPORTS
# ------------------------------------------------------------------------------
import argparse
import base64
import datetime
import json
import re
import sys
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Optional

import requests
import urllib3
from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

console = Console()
REPORTS_DIR = Path(__file__).parent / "reports"
DEFAULT_DELAY = 0.3

# ------------------------------------------------------------------------------
# DATA MODELS
# ------------------------------------------------------------------------------

@dataclass
class AuthConfig:
    type:     str       # "none"/"bearer"/"apikey"/"basic"
    token:    str = ""  # for bearer auth
    header:   str = ""  # for API key auth: header name
    value:    str = ""  # for API key auth: value
    username: str = ""  # for basic auth
    password: str = ""  # for basic auth


@dataclass
class Endpoint:
    method:        str
    path:          str
    params:        dict = field(default_factory=dict)
    body:          dict = field(default_factory=dict)
    auth_required: bool = True
    description:   str = ""


@dataclass
class Evidence:
    request_url:      str
    request_method:   str
    request_headers:  dict
    request_body:     Optional[str]
    response_code:    int
    response_body:    str    # max 500 chars
    response_time:    float
    notes:            str = ""


@dataclass
class Finding:
    check_id:    str   # "API1:2023"
    check_name:  str   # "Broken Object Level Authorization"
    severity:    str   # "CRITICAL"/"HIGH"/"MEDIUM"/"LOW"/"INFO"
    status:      str   # "VULNERABLE"/"SAFE"/"INDETERMINATE"/"SKIPPED"/"ERROR"
    endpoint:    str
    method:      str
    evidence:    Optional[Evidence]
    remediation: str
    description: str
    timestamp:   str = field(
        default_factory=lambda: datetime.datetime.now().isoformat()
    )


# ------------------------------------------------------------------------------
# AUTH SETUP
# ------------------------------------------------------------------------------

def setup_auth(auth: AuthConfig) -> requests.Session:
    session = requests.Session()
    session.verify = False

    if auth.type == "bearer":
        session.headers.update({
            "Authorization": f"Bearer {auth.token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        })
    elif auth.type == "apikey":
        hdr = auth.header if auth.header else "X-API-Key"
        session.headers[hdr] = auth.value
        session.headers.update({"Content-Type": "application/json"})
    elif auth.type == "basic":
        session.auth = (auth.username, auth.password)
        session.headers.update({"Content-Type": "application/json"})
    # "none" -> no extra headers

    session.headers["User-Agent"] = "APISecTester/1.0 (Security Assessment Tool)"
    return session


# ------------------------------------------------------------------------------
# HELPERS
# ------------------------------------------------------------------------------

def _safe_request(session, method, url, delay=0, **kwargs):
    """Execute a request with full error handling. Returns (response|None, elapsed)."""
    if delay:
        time.sleep(delay)
    try:
        start = time.time()
        r = session.request(method, url, timeout=kwargs.pop("timeout", 10), **kwargs)
        elapsed = time.time() - start
        return r, elapsed
    except requests.exceptions.Timeout:
        return None, -1.0
    except requests.exceptions.SSLError:
        return None, -2.0
    except requests.exceptions.ConnectionError:
        return None, -3.0
    except Exception:
        return None, -4.0


def _truncate(text: str, limit: int = 500) -> str:
    if len(text) > limit:
        return text[:limit] + "..."
    return text


def _make_evidence(r, url, method, body=None, notes="") -> Evidence:
    headers = {}
    if r.request and r.request.headers:
        for k, v in r.request.headers.items():
            if k.lower() == "authorization":
                v = v[:10] + "***" if len(v) > 10 else "***"
            headers[k] = v
    return Evidence(
        request_url=url,
        request_method=method,
        request_headers=headers,
        request_body=body,
        response_code=r.status_code,
        response_body=_truncate(r.text),
        response_time=r.elapsed.total_seconds() if r.elapsed else 0.0,
        notes=notes,
    )


def _error_finding(check_id, check_name, endpoint_path, method, msg) -> Finding:
    return Finding(
        check_id=check_id,
        check_name=check_name,
        severity="INFO",
        status="ERROR",
        endpoint=endpoint_path,
        method=method,
        evidence=None,
        remediation="",
        description=f"Request error: {msg[:100]}",
    )


def _ts() -> str:
    return datetime.datetime.now().strftime("%Y%m%d_%H%M%S")


def _label(target: str) -> str:
    from urllib.parse import urlparse
    parsed = urlparse(target)
    return parsed.netloc.replace(".", "_").replace(":", "_")[:30]


# ------------------------------------------------------------------------------
# CHECKER 1 - BOLA / IDOR
# ------------------------------------------------------------------------------

def check_api1_bola(session, target, endpoints, config) -> list:
    findings = []
    user_id   = config.get("user_id", "")
    alt_id    = config.get("alt_user_id", "")
    delay     = config.get("delay", DEFAULT_DELAY)

    if not user_id or not alt_id:
        findings.append(Finding(
            check_id="API1:2023", check_name="Broken Object Level Authorization (BOLA/IDOR)",
            severity="CRITICAL", status="SKIPPED",
            endpoint="-", method="GET",
            evidence=None,
            remediation="Provide --user-id and --alt-user-id to enable BOLA testing.",
            description="Skipped: user_id or alt_user_id not provided."
        ))
        return findings

    tested = False
    for endpoint in endpoints:
        if "{id}" not in endpoint.path:
            continue
        tested = True

        url_own   = target + endpoint.path.replace("{id}", user_id)
        url_other = target + endpoint.path.replace("{id}", alt_id)

        r_other, _ = _safe_request(session, "GET", url_other, delay=delay / 2)
        if r_other is None:
            findings.append(_error_finding("API1:2023", "BOLA/IDOR", endpoint.path, "GET", "Connection error"))
            continue

        if r_other.status_code == 200 and len(r_other.text) > 50:
            ev = _make_evidence(r_other, url_other, "GET",
                                notes=f"Accessed resource of user {alt_id} with token of {user_id}")
            findings.append(Finding(
                check_id="API1:2023", check_name="Broken Object Level Authorization (BOLA/IDOR)",
                severity="CRITICAL", status="VULNERABLE",
                endpoint=url_other, method="GET",
                evidence=ev,
                remediation="Implement object-level authorization checks for every API endpoint that accesses data objects. Verify that the logged-in user has permissions to perform the requested action on the specific object.",
                description=f"Accessed resource of user {alt_id} using token of user {user_id} - HTTP {r_other.status_code}"
            ))
        elif r_other.status_code in [401, 403]:
            findings.append(Finding(
                check_id="API1:2023", check_name="Broken Object Level Authorization (BOLA/IDOR)",
                severity="CRITICAL", status="SAFE",
                endpoint=url_other, method="GET",
                evidence=None,
                remediation="",
                description=f"Cross-user access correctly blocked - HTTP {r_other.status_code}"
            ))
        else:
            findings.append(Finding(
                check_id="API1:2023", check_name="Broken Object Level Authorization (BOLA/IDOR)",
                severity="CRITICAL", status="INDETERMINATE",
                endpoint=url_other, method="GET",
                evidence=None,
                remediation="Manually verify object-level authorization for this endpoint.",
                description=f"Unexpected response code {r_other.status_code} - manual review required."
            ))

        # ID enumeration
        if user_id.isdigit():
            id_num = int(user_id)
            for offset in [-1, 1, id_num + 100]:
                test_id  = str(id_num + offset) if offset != id_num + 100 else str(offset)
                url_test = target + endpoint.path.replace("{id}", test_id)
                r_t, _   = _safe_request(session, "GET", url_test, delay=delay / 2)
                if r_t and r_t.status_code == 200 and len(r_t.text) > 50:
                    ev2 = _make_evidence(r_t, url_test, "GET", notes="ID enumeration possible")
                    findings.append(Finding(
                        check_id="API1:2023", check_name="BOLA - ID Enumeration",
                        severity="HIGH", status="VULNERABLE",
                        endpoint=url_test, method="GET",
                        evidence=ev2,
                        remediation="Use unpredictable, non-sequential resource IDs (e.g. UUIDs) and enforce authorization on every access.",
                        description=f"ID enumeration possible - resource ID {test_id} returned HTTP 200."
                    ))

    if not tested:
        findings.append(Finding(
            check_id="API1:2023", check_name="Broken Object Level Authorization (BOLA/IDOR)",
            severity="CRITICAL", status="SKIPPED",
            endpoint="-", method="GET",
            evidence=None,
            remediation="Add endpoints with {id} path parameter to enable BOLA testing.",
            description="Skipped: no endpoints with {id} path parameter found."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 2 - Broken Authentication
# ------------------------------------------------------------------------------

def check_api2_auth(session, target, endpoints, config) -> list:
    findings = []
    auth     = config.get("auth_config")  # AuthConfig object
    delay    = config.get("delay", DEFAULT_DELAY)

    # 2a. JWT checks
    if auth and auth.type == "bearer" and auth.token:
        token  = auth.token
        parts  = token.split(".")
        if len(parts) == 3:
            # Decode header
            try:
                h_b64   = parts[0] + "=" * (4 - len(parts[0]) % 4)
                header  = json.loads(base64.b64decode(h_b64))
                alg     = header.get("alg", "")

                if alg.lower() == "none":
                    findings.append(Finding(
                        check_id="API2:2023", check_name="Broken Authentication - JWT alg:none",
                        severity="CRITICAL", status="VULNERABLE",
                        endpoint=target, method="-",
                        evidence=None,
                        remediation="Never accept JWTs with algorithm 'none'. Always validate signature with a strong algorithm (RS256 or ES256).",
                        description="JWT uses algorithm 'none' - signature is not verified."
                    ))
                elif alg.upper() in ["HS256", "HS384", "HS512"]:
                    findings.append(Finding(
                        check_id="API2:2023", check_name="Broken Authentication - JWT Symmetric Alg",
                        severity="INFO", status="INDETERMINATE",
                        endpoint=target, method="-",
                        evidence=None,
                        remediation="Prefer asymmetric algorithms (RS256, ES256). If using HS*, ensure a strong, random secret (>=256 bits).",
                        description=f"JWT uses symmetric algorithm {alg} - verify secret strength."
                    ))
            except Exception:
                pass

            # Decode payload - check exp
            try:
                p_b64   = parts[1] + "=" * (4 - len(parts[1]) % 4)
                payload = json.loads(base64.b64decode(p_b64))

                if "exp" not in payload:
                    findings.append(Finding(
                        check_id="API2:2023", check_name="Broken Authentication - JWT No Expiration",
                        severity="HIGH", status="VULNERABLE",
                        endpoint=target, method="-",
                        evidence=None,
                        remediation="Always include an 'exp' claim in JWTs. Use short-lived tokens (15-60 min) and implement refresh token rotation.",
                        description="JWT has no expiration claim ('exp') - token never expires."
                    ))
                else:
                    exp_ts = payload["exp"]
                    if exp_ts > time.time() + (365 * 24 * 3600):
                        findings.append(Finding(
                            check_id="API2:2023", check_name="Broken Authentication - JWT Long Expiry",
                            severity="MEDIUM", status="VULNERABLE",
                            endpoint=target, method="-",
                            evidence=None,
                            remediation="Use short-lived access tokens (<=1 hour). Implement refresh token rotation.",
                            description="JWT expires in more than 1 year - effectively non-expiring."
                        ))
            except Exception:
                pass

    # 2b. HTTP (not HTTPS)
    if target.startswith("http://"):
        findings.append(Finding(
            check_id="API2:2023", check_name="Broken Authentication - Plaintext Transport",
            severity="HIGH", status="VULNERABLE",
            endpoint=target, method="-",
            evidence=None,
            remediation="Always use HTTPS/TLS. Configure HSTS. Never transmit credentials or tokens over HTTP.",
            description="API uses HTTP - credentials and tokens are transmitted in plaintext."
        ))

    # 2c. Token in URL
    if auth and auth.type == "bearer" and auth.token and endpoints:
        ep   = endpoints[0]
        url  = target + ep.path.replace("{id}", config.get("user_id", "1"))
        url_t = f"{url}?token={auth.token}"
        no_auth_session = requests.Session()
        no_auth_session.verify = False
        no_auth_session.headers["User-Agent"] = "APISecTester/1.0"
        r, _ = _safe_request(no_auth_session, "GET", url_t, delay=delay / 2)
        if r and r.status_code == 200:
            findings.append(Finding(
                check_id="API2:2023", check_name="Broken Authentication - Token in URL",
                severity="MEDIUM", status="VULNERABLE",
                endpoint=url_t, method="GET",
                evidence=None,
                remediation="Never accept authentication tokens as URL query parameters. Tokens in URLs appear in server logs, browser history, and referrer headers.",
                description="API accepts authentication token in URL query parameter - token exposure risk."
            ))

    # 2d. Access without authentication
    no_auth = requests.Session()
    no_auth.verify = False
    no_auth.headers["User-Agent"] = "APISecTester/1.0"
    for ep in endpoints:
        if not ep.auth_required:
            continue
        url = target + ep.path.replace("{id}", config.get("user_id", "1"))
        r, _ = _safe_request(no_auth, ep.method, url, delay=delay / 2)
        if r and r.status_code == 200:
            ev = _make_evidence(r, url, ep.method, notes="Accessed without any authentication header")
            findings.append(Finding(
                check_id="API2:2023", check_name="Broken Authentication - No Auth Required",
                severity="CRITICAL", status="VULNERABLE",
                endpoint=url, method=ep.method,
                evidence=ev,
                remediation="Enforce authentication on all protected endpoints. Return 401 Unauthorized for unauthenticated requests.",
                description=f"Endpoint accessible without authentication - HTTP {r.status_code}"
            ))

    if not findings:
        findings.append(Finding(
            check_id="API2:2023", check_name="Broken Authentication",
            severity="HIGH", status="SAFE",
            endpoint=target, method="-",
            evidence=None,
            remediation="",
            description="Authentication appears properly configured. No obvious weaknesses detected."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 3 - Broken Object Property Level Authorization
# ------------------------------------------------------------------------------

def check_api3_property_auth(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)
    found    = False

    SENSITIVE_PATTERNS = [
        "password", "secret", "token", "api_key", "ssn",
        "credit_card", "card_number", "private_key", "auth_token",
    ]

    for ep in endpoints:
        # 3a. Mass Assignment - PUT/POST/PATCH
        if ep.method in ["POST", "PUT", "PATCH"]:
            body_extra = dict(ep.body)
            body_extra.update({
                "role": "admin",
                "is_admin": True,
                "admin": True,
                "privilege": "administrator",
                "user_type": "admin",
                "permissions": ["admin", "superuser"],
            })
            url = target + ep.path.replace("{id}", config.get("user_id", "1"))
            r, _ = _safe_request(session, ep.method, url, delay=delay / 2, json=body_extra)
            if r and r.status_code in [200, 201]:
                body_str = r.text.lower()
                for key in ["role", "is_admin", "admin", "privilege"]:
                    if key in body_str:
                        ev = _make_evidence(r, url, ep.method,
                                            body=json.dumps(body_extra)[:200],
                                            notes=f"Sensitive field '{key}' accepted and reflected")
                        findings.append(Finding(
                            check_id="API3:2023", check_name="Broken Object Property Level Auth - Mass Assignment",
                            severity="HIGH", status="VULNERABLE",
                            endpoint=url, method=ep.method,
                            evidence=ev,
                            remediation="Use an allowlist to define which fields can be modified by the client. Never bind all incoming data directly to internal objects.",
                            description=f"Possible mass assignment: sensitive field '{key}' accepted in {ep.method} request."
                        ))
                        found = True
                        break

        # 3b. Excessive Data Exposure - GET
        if ep.method == "GET":
            url = target + ep.path.replace("{id}", config.get("user_id", "1"))
            r, _ = _safe_request(session, "GET", url, delay=delay / 2)
            if r and r.status_code == 200:
                body_lower = r.text.lower()
                for pattern in SENSITIVE_PATTERNS:
                    if pattern in body_lower:
                        ev = _make_evidence(r, url, "GET",
                                            notes=f"Sensitive field '{pattern}' found in response")
                        findings.append(Finding(
                            check_id="API3:2023", check_name="Broken Object Property Level Auth - Data Exposure",
                            severity="MEDIUM", status="VULNERABLE",
                            endpoint=url, method="GET",
                            evidence=ev,
                            remediation="Filter API responses to include only fields required by the consumer. Never return sensitive fields unless explicitly needed.",
                            description=f"Response may expose sensitive field: '{pattern}'"
                        ))
                        found = True

    if not found:
        findings.append(Finding(
            check_id="API3:2023", check_name="Broken Object Property Level Authorization",
            severity="HIGH", status="SAFE",
            endpoint=target, method="-",
            evidence=None,
            remediation="",
            description="No obvious mass assignment or excessive data exposure detected."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 4 - Unrestricted Resource Consumption (Rate Limiting)
# ------------------------------------------------------------------------------

def check_api4_rate_limit(session, target, endpoints, config) -> list:
    findings = []
    N_REQUESTS     = 15
    DELAY_BETWEEN  = 0.1
    delay          = config.get("delay", DEFAULT_DELAY)

    # Pick first endpoint with auth_required
    ep = None
    for e in endpoints:
        if e.auth_required:
            ep = e
            break
    if ep is None and endpoints:
        ep = endpoints[0]

    if ep is None:
        findings.append(Finding(
            check_id="API4:2023", check_name="Unrestricted Resource Consumption",
            severity="HIGH", status="SKIPPED",
            endpoint="-", method="GET",
            evidence=None,
            remediation="Provide at least one endpoint to test rate limiting.",
            description="Skipped: no endpoints configured."
        ))
        return findings

    url = target + ep.path.replace("{id}", config.get("user_id", "1"))
    results = []

    for i in range(N_REQUESTS):
        try:
            start = time.time()
            r     = session.get(url, timeout=5, verify=False)
            elapsed = time.time() - start
            rl_headers = {
                k: v for k, v in r.headers.items()
                if "ratelimit" in k.lower() or "retry" in k.lower()
            }
            results.append({"n": i + 1, "status": r.status_code,
                             "time": elapsed, "rate_limit_headers": rl_headers})
        except Exception:
            results.append({"n": i + 1, "status": 0, "time": 0, "rate_limit_headers": {}})
        time.sleep(DELAY_BETWEEN)

    status_codes   = [r["status"] for r in results]
    has_429        = 429 in status_codes
    has_rl_headers = any(r["rate_limit_headers"] for r in results)

    if has_429:
        first_429 = next(i for i, r in enumerate(results) if r["status"] == 429)
        findings.append(Finding(
            check_id="API4:2023", check_name="Unrestricted Resource Consumption",
            severity="HIGH", status="SAFE",
            endpoint=url, method="GET",
            evidence=None,
            remediation="",
            description=f"Rate limiting active - HTTP 429 triggered after {first_429 + 1} requests."
        ))
    elif has_rl_headers:
        findings.append(Finding(
            check_id="API4:2023", check_name="Unrestricted Resource Consumption",
            severity="HIGH", status="SAFE",
            endpoint=url, method="GET",
            evidence=None,
            remediation="",
            description="Rate limiting headers present (X-RateLimit-* or Retry-After)."
        ))
    elif any(c in [503, 429] for c in status_codes):
        findings.append(Finding(
            check_id="API4:2023", check_name="Unrestricted Resource Consumption",
            severity="HIGH", status="SAFE",
            endpoint=url, method="GET",
            evidence=None,
            remediation="",
            description="Throttling detected (503/429 responses)."
        ))
    else:
        notes = f"Sent {N_REQUESTS} requests, all returned {status_codes[0] if status_codes else '?'}. No 429 or RateLimit headers."
        findings.append(Finding(
            check_id="API4:2023", check_name="Unrestricted Resource Consumption",
            severity="HIGH", status="VULNERABLE",
            endpoint=url, method="GET",
            evidence=Evidence(
                request_url=url, request_method="GET",
                request_headers={}, request_body=None,
                response_code=status_codes[-1] if status_codes else 0,
                response_body=notes, response_time=0.0, notes=notes
            ),
            remediation="Implement rate limiting (e.g. token bucket, leaky bucket). Return HTTP 429 with Retry-After header when limits are exceeded. Apply limits per user, per IP, and globally.",
            description=notes
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 5 - Broken Function Level Authorization
# ------------------------------------------------------------------------------

def check_api5_function_auth(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)
    found    = False

    ADMIN_PATHS = [
        "/admin", "/admin/", "/administrator",
        "/management", "/manage", "/manager",
        "/internal", "/private", "/system",
        "/superuser", "/root", "/sudo",
        "/api/admin", "/api/v1/admin", "/api/v2/admin",
        "/api/management", "/api/internal", "/api/system",
        "/dashboard", "/panel", "/cp",
        "/config", "/configuration", "/settings",
        "/debug", "/test", "/dev", "/beta",
        "/api/users",
    ]

    for admin_path in ADMIN_PATHS:
        url = target + admin_path
        r, _ = _safe_request(session, "GET", url, delay=0)
        if r is None:
            continue
        if r.status_code == 200 and len(r.text) > 10:
            ev = _make_evidence(r, url, "GET", notes=f"Admin path {admin_path} returned 200")
            findings.append(Finding(
                check_id="API5:2023", check_name="Broken Function Level Authorization - Admin Access",
                severity="CRITICAL", status="VULNERABLE",
                endpoint=url, method="GET",
                evidence=ev,
                remediation="Implement function-level authorization. Deny access to all admin/management endpoints for non-admin users. Use role-based access control (RBAC).",
                description=f"Admin path accessible to normal user: {admin_path}"
            ))
            found = True
        time.sleep(delay / 4)

    # Test dangerous HTTP methods on user endpoints
    for ep in endpoints:
        if ep.method == "GET":
            url = target + ep.path.replace("{id}", config.get("user_id", "1"))
            r, _ = _safe_request(session, "DELETE", url, delay=delay / 2)
            if r and r.status_code not in [405, 403, 401, 404]:
                ev = _make_evidence(r, url, "DELETE", notes="DELETE not properly restricted")
                findings.append(Finding(
                    check_id="API5:2023", check_name="Broken Function Level Authorization - HTTP Method",
                    severity="HIGH", status="VULNERABLE",
                    endpoint=url, method="DELETE",
                    evidence=ev,
                    remediation="Restrict HTTP methods per endpoint. Return 405 Method Not Allowed for disallowed methods.",
                    description=f"DELETE method accepted on {ep.path} - HTTP {r.status_code}"
                ))
                found = True

    if not found:
        findings.append(Finding(
            check_id="API5:2023", check_name="Broken Function Level Authorization",
            severity="CRITICAL", status="SAFE",
            endpoint=target, method="GET",
            evidence=None,
            remediation="",
            description="Admin paths correctly restricted. No function-level authorization bypass detected."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 6 - Unrestricted Access to Sensitive Business Flows
# ------------------------------------------------------------------------------

def check_api6_business_flows(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)
    found    = False

    SENSITIVE_FLOW_PATTERNS = [
        "/checkout", "/purchase", "/buy", "/order",
        "/transfer", "/payment", "/pay",
        "/vote", "/like", "/follow",
        "/register", "/signup", "/invite",
        "/reset", "/forgot-password", "/send-otp",
        "/verify", "/confirm",
        "/export", "/download", "/bulk",
    ]

    for ep in endpoints:
        path_lower = ep.path.lower()
        for pattern in SENSITIVE_FLOW_PATTERNS:
            if pattern in path_lower:
                url = target + ep.path.replace("{id}", config.get("user_id", "1"))
                results = []
                for _ in range(5):
                    r, _ = _safe_request(session, ep.method, url, delay=0.2, json=ep.body or None)
                    if r:
                        results.append(r.status_code)
                if results and all(c in [200, 201] for c in results):
                    findings.append(Finding(
                        check_id="API6:2023", check_name="Unrestricted Access to Sensitive Business Flows",
                        severity="MEDIUM", status="VULNERABLE",
                        endpoint=url, method=ep.method,
                        evidence=None,
                        remediation="Implement CAPTCHA, rate limiting, or device fingerprinting on sensitive business flows to prevent automated abuse.",
                        description=f"Business flow '{pattern}' accepts 5 consecutive requests without throttling or CAPTCHA challenge."
                    ))
                    found = True
                break

    if not found:
        findings.append(Finding(
            check_id="API6:2023", check_name="Unrestricted Access to Sensitive Business Flows",
            severity="MEDIUM", status="INDETERMINATE",
            endpoint=target, method="-",
            evidence=None,
            remediation="Manually verify that sensitive business flows (checkout, transfer, OTP) have rate limiting, CAPTCHA, or anomaly detection.",
            description="No sensitive business flow endpoints detected automatically. Manual verification required."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 7 - Server Side Request Forgery (SSRF)
# ------------------------------------------------------------------------------

def check_api7_ssrf(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)

    SSRF_PAYLOADS = [
        "http://localhost",
        "http://127.0.0.1",
        "http://169.254.169.254",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal",
        "http://[::1]",
    ]

    URL_PARAM_NAMES = [
        "url", "callback", "webhook", "redirect", "next",
        "target", "dest", "destination", "link", "src",
        "path", "resource", "endpoint", "uri", "href",
        "image", "img", "avatar", "icon", "logo",
    ]

    found = False
    for ep in endpoints:
        all_params = {**ep.params, **ep.body}
        ssrf_params = {
            k: v for k, v in all_params.items()
            if k.lower() in URL_PARAM_NAMES
            or "url" in k.lower()
            or "uri" in k.lower()
        }
        if not ssrf_params:
            continue

        for param_name in ssrf_params:
            for payload in SSRF_PAYLOADS:
                test_params = dict(ep.params)
                test_body   = dict(ep.body)
                if param_name in test_params:
                    test_params[param_name] = payload
                if param_name in test_body:
                    test_body[param_name] = payload

                url = target + ep.path.replace("{id}", config.get("user_id", "1"))
                start = time.time()
                try:
                    r = session.request(
                        ep.method, url,
                        params=test_params if ep.method == "GET" else None,
                        json=test_body if ep.method != "GET" else None,
                        timeout=8, verify=False
                    )
                    elapsed = time.time() - start
                    body_lower = r.text.lower()

                    if any(kw in body_lower for kw in ["ami-id", "instance-id", "metadata", "169.254"]):
                        ev = _make_evidence(r, url, ep.method,
                                            body=json.dumps(test_body) if ep.method != "GET" else None,
                                            notes=f"Cloud metadata returned for param '{param_name}'")
                        findings.append(Finding(
                            check_id="API7:2023", check_name="Server Side Request Forgery (SSRF) - Confirmed",
                            severity="CRITICAL", status="VULNERABLE",
                            endpoint=url, method=ep.method,
                            evidence=ev,
                            remediation="Validate and sanitize all user-supplied URLs. Use an allowlist of permitted domains. Disable unnecessary URL-fetching features. Block access to internal/metadata endpoints.",
                            description=f"SSRF CONFIRMED: Response contains cloud metadata for param '{param_name}' with payload '{payload}'"
                        ))
                        found = True
                    elif elapsed > 5:
                        findings.append(Finding(
                            check_id="API7:2023", check_name="Server Side Request Forgery (SSRF) - Potential",
                            severity="HIGH", status="VULNERABLE",
                            endpoint=url, method=ep.method,
                            evidence=None,
                            remediation="Validate and sanitize all user-supplied URLs. Use an allowlist of permitted domains.",
                            description=f"POTENTIAL SSRF: Slow response ({elapsed:.1f}s) for param '{param_name}' with payload '{payload}'"
                        ))
                        found = True

                except requests.exceptions.Timeout:
                    findings.append(Finding(
                        check_id="API7:2023", check_name="Server Side Request Forgery (SSRF) - Potential",
                        severity="HIGH", status="VULNERABLE",
                        endpoint=url, method=ep.method,
                        evidence=None,
                        remediation="Validate and sanitize all user-supplied URLs.",
                        description=f"POTENTIAL SSRF: Timeout (>8s) for param '{param_name}' with payload '{payload}'"
                    ))
                    found = True
                except Exception:
                    pass
                time.sleep(delay / 4)

    if not found:
        findings.append(Finding(
            check_id="API7:2023", check_name="Server Side Request Forgery (SSRF)",
            severity="HIGH", status="INDETERMINATE",
            endpoint=target, method="-",
            evidence=None,
            remediation="Manually test endpoints that accept URL parameters for SSRF using an out-of-band callback server (e.g. interactsh, Burp Collaborator).",
            description="No URL parameters detected in configured endpoints. SSRF testing requires endpoints with URL-type parameters (url, callback, webhook, redirect, etc.)."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 8 - Security Misconfiguration
# ------------------------------------------------------------------------------

def check_api8_misconfiguration(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)
    url      = target + (endpoints[0].path.replace("{id}", config.get("user_id", "1")) if endpoints else "/")

    # 8a. CORS
    try:
        r = session.get(url, headers={"Origin": "https://evil-attacker.com"}, timeout=10)
        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "").lower()

        if "evil-attacker.com" in acao and acac == "true":
            ev = _make_evidence(r, url, "GET", notes="Arbitrary origin reflected with credentials")
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - CORS Critical",
                severity="CRITICAL", status="VULNERABLE",
                endpoint=url, method="GET",
                evidence=ev,
                remediation="Implement a strict CORS allowlist. Never reflect arbitrary origins. Never combine wildcard origin with credentials.",
                description="CORS: arbitrary origin reflected with credentials allowed - CRITICAL CORS misconfiguration."
            ))
        elif "evil-attacker.com" in acao:
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - CORS High",
                severity="HIGH", status="VULNERABLE",
                endpoint=url, method="GET",
                evidence=None,
                remediation="Implement a strict CORS allowlist based on business requirements.",
                description="CORS: arbitrary origin reflected in Access-Control-Allow-Origin header."
            ))
        elif acao == "*":
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - CORS Wildcard",
                severity="MEDIUM", status="VULNERABLE",
                endpoint=url, method="GET",
                evidence=None,
                remediation="Replace wildcard CORS with a specific allowlist of trusted origins.",
                description="CORS: wildcard origin (*) allowed. Acceptable only for fully public APIs."
            ))
    except Exception:
        pass

    time.sleep(delay / 2)

    # 8b. HTTP methods - TRACE
    try:
        r_trace = requests.request("TRACE", target + "/", timeout=5, verify=False)
        if r_trace.status_code == 200:
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - TRACE Method",
                severity="MEDIUM", status="VULNERABLE",
                endpoint=target + "/", method="TRACE",
                evidence=None,
                remediation="Disable HTTP TRACE method in server configuration.",
                description="HTTP TRACE method enabled - Cross-Site Tracing (XST) risk."
            ))
    except Exception:
        pass

    try:
        r_opts = requests.options(target + "/", timeout=5, verify=False)
        allow  = r_opts.headers.get("Allow", "")
        if "TRACE" in allow or "CONNECT" in allow:
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - Dangerous Methods",
                severity="MEDIUM", status="VULNERABLE",
                endpoint=target + "/", method="OPTIONS",
                evidence=None,
                remediation="Remove dangerous HTTP methods from the Allow header. Restrict to only GET, POST, PUT, PATCH, DELETE as needed.",
                description=f"Dangerous HTTP methods in Allow header: {allow}"
            ))
    except Exception:
        pass

    # 8c. Security headers
    try:
        r_hdr = session.get(target + "/", timeout=10)
        REQUIRED_HEADERS = {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": None,
            "Strict-Transport-Security": None,
            "Content-Security-Policy": None,
        }
        for header, expected in REQUIRED_HEADERS.items():
            if header not in r_hdr.headers:
                findings.append(Finding(
                    check_id="API8:2023", check_name=f"Security Misconfiguration - Missing Header",
                    severity="LOW", status="VULNERABLE",
                    endpoint=target + "/", method="GET",
                    evidence=None,
                    remediation=f"Add the '{header}' response header to all API responses.",
                    description=f"Missing security header: {header}"
                ))
            elif expected and r_hdr.headers[header].lower() != expected.lower():
                findings.append(Finding(
                    check_id="API8:2023", check_name=f"Security Misconfiguration - Header Value",
                    severity="LOW", status="VULNERABLE",
                    endpoint=target + "/", method="GET",
                    evidence=None,
                    remediation=f"Set '{header}' to '{expected}'.",
                    description=f"Security header {header} has unexpected value: {r_hdr.headers[header]}"
                ))

        # 8d. Error disclosure
        url_bad = target + "/api/this_endpoint_does_not_exist_zxqwerty999"
        r_err = session.get(url_bad, timeout=10)
        DISCLOSURE_PATTERNS = [
            "traceback", "stack trace", "exception", "syntax error",
            "sql", "mysql", "postgresql", "mongodb",
            "at line", "file \"", "php error", "warning:",
            "internal server error details",
        ]
        body_lower = r_err.text.lower()
        for pattern in DISCLOSURE_PATTERNS:
            if pattern in body_lower:
                findings.append(Finding(
                    check_id="API8:2023", check_name="Security Misconfiguration - Error Disclosure",
                    severity="MEDIUM", status="VULNERABLE",
                    endpoint=url_bad, method="GET",
                    evidence=None,
                    remediation="Return generic error messages. Never expose stack traces, SQL errors, or internal paths in production.",
                    description=f"Possible error disclosure in 404 response: '{pattern}' found."
                ))
                break

        # 8e. Server version disclosure
        server  = r_hdr.headers.get("Server", "")
        xpowered = r_hdr.headers.get("X-Powered-By", "")
        VERSION_REGEX = re.compile(r"\d+\.\d+")
        if VERSION_REGEX.search(server):
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - Server Version",
                severity="LOW", status="VULNERABLE",
                endpoint=target, method="GET",
                evidence=None,
                remediation="Remove version information from the Server header.",
                description=f"Server version disclosed: {server}"
            ))
        if xpowered:
            findings.append(Finding(
                check_id="API8:2023", check_name="Security Misconfiguration - X-Powered-By",
                severity="LOW", status="VULNERABLE",
                endpoint=target, method="GET",
                evidence=None,
                remediation="Remove the X-Powered-By header.",
                description=f"Technology disclosed in X-Powered-By: {xpowered}"
            ))

    except Exception:
        pass

    # If nothing found so far, add SAFE
    if not findings:
        findings.append(Finding(
            check_id="API8:2023", check_name="Security Misconfiguration",
            severity="HIGH", status="SAFE",
            endpoint=target, method="-",
            evidence=None,
            remediation="",
            description="No obvious security misconfigurations detected."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 9 - Improper Inventory Management
# ------------------------------------------------------------------------------

def check_api9_inventory(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)
    found    = False

    for ep in endpoints:
        version_match = re.search(r"/v(\d+)/", ep.path)
        if version_match:
            current = int(version_match.group(1))
            for v in range(1, current):
                old_path = re.sub(r"/v\d+/", f"/v{v}/", ep.path)
                url = target + old_path.replace("{id}", config.get("user_id", "1"))
                try:
                    r = session.get(url, timeout=5)
                    if r.status_code == 200:
                        ev = _make_evidence(r, url, "GET", notes=f"Legacy v{v} accessible")
                        findings.append(Finding(
                            check_id="API9:2023", check_name="Improper Inventory Management - Legacy Version",
                            severity="HIGH", status="VULNERABLE",
                            endpoint=url, method="GET",
                            evidence=ev,
                            remediation="Decommission old API versions or restrict access. Implement versioning strategy with clear deprecation policies.",
                            description=f"Legacy API version accessible: {old_path} (current is v{current})"
                        ))
                        found = True
                except Exception:
                    pass
                time.sleep(delay / 4)

    DOC_PATHS = [
        "/swagger.json", "/swagger.yaml",
        "/openapi.json", "/openapi.yaml",
        "/api-docs", "/api-docs.json",
        "/swagger-ui", "/swagger-ui.html",
        "/redoc", "/docs",
        "/graphql", "/graphiql",
    ]

    for doc_path in DOC_PATHS:
        url = target + doc_path
        try:
            r = requests.get(url, timeout=5, verify=False)
            if r.status_code == 200 and len(r.text) > 100:
                findings.append(Finding(
                    check_id="API9:2023", check_name="Improper Inventory Management - Docs Exposed",
                    severity="MEDIUM", status="VULNERABLE",
                    endpoint=url, method="GET",
                    evidence=None,
                    remediation="Restrict API documentation to internal networks or authenticated users only. Remove from public-facing deployments.",
                    description=f"API documentation exposed at: {doc_path}"
                ))
                found = True
        except Exception:
            pass
        time.sleep(delay / 8)

    if not found:
        findings.append(Finding(
            check_id="API9:2023", check_name="Improper Inventory Management",
            severity="HIGH", status="SAFE",
            endpoint=target, method="-",
            evidence=None,
            remediation="",
            description="No legacy API versions or exposed documentation detected."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER 10 - Unsafe Consumption of APIs
# ------------------------------------------------------------------------------

def check_api10_unsafe_consumption(session, target, endpoints, config) -> list:
    findings = []
    delay    = config.get("delay", DEFAULT_DELAY)
    found    = False

    INJECTION_PAYLOADS = [
        "<script>alert(1)</script>",
        "'; DROP TABLE users; --",
        "${7*7}",
        "{{7*7}}",
        "../../../etc/passwd",
    ]

    post_endpoints = [ep for ep in endpoints if ep.method in ["POST", "PUT", "PATCH"]]

    if not post_endpoints:
        findings.append(Finding(
            check_id="API10:2023", check_name="Unsafe Consumption of APIs",
            severity="MEDIUM", status="SKIPPED",
            endpoint="-", method="-",
            evidence=None,
            remediation="Add POST/PUT/PATCH endpoints with body parameters to enable injection testing.",
            description="Skipped: no POST/PUT/PATCH endpoints configured."
        ))
        return findings

    for ep in post_endpoints:
        for payload in INJECTION_PAYLOADS:
            test_body = {k: payload for k in ep.body}
            if not test_body:
                test_body = {"input": payload}

            url = target + ep.path.replace("{id}", config.get("user_id", "1"))
            r, _ = _safe_request(session, ep.method, url, delay=delay / 4, json=test_body)
            if r is None:
                continue

            response_text = r.text

            # Reflected payload
            if payload in response_text and payload not in ["${7*7}", "{{7*7}}"]:
                ev = _make_evidence(r, url, ep.method,
                                    body=json.dumps(test_body),
                                    notes=f"Payload reflected: {payload[:40]}")
                findings.append(Finding(
                    check_id="API10:2023", check_name="Unsafe Consumption - Payload Reflection",
                    severity="MEDIUM", status="VULNERABLE",
                    endpoint=url, method=ep.method,
                    evidence=ev,
                    remediation="Validate and sanitize all external data before processing. Use parameterized queries and output encoding.",
                    description=f"Possible injection: payload reflected in response - '{payload[:40]}'"
                ))
                found = True

            # SSTI detection
            if "49" in response_text:
                if payload == "${7*7}":
                    findings.append(Finding(
                        check_id="API10:2023", check_name="Unsafe Consumption - SSTI",
                        severity="HIGH", status="VULNERABLE",
                        endpoint=url, method=ep.method,
                        evidence=None,
                        remediation="Do not render user input in server-side templates. Use static templates with data binding.",
                        description="Server-Side Template Injection: ${7*7} evaluated to 49."
                    ))
                    found = True
                elif payload == "{{7*7}}":
                    findings.append(Finding(
                        check_id="API10:2023", check_name="Unsafe Consumption - SSTI",
                        severity="HIGH", status="VULNERABLE",
                        endpoint=url, method=ep.method,
                        evidence=None,
                        remediation="Do not render user input in server-side templates. Use static templates with data binding.",
                        description="Server-Side Template Injection: {{7*7}} evaluated to 49."
                    ))
                    found = True

    if not found:
        findings.append(Finding(
            check_id="API10:2023", check_name="Unsafe Consumption of APIs",
            severity="MEDIUM", status="SAFE",
            endpoint=target, method="-",
            evidence=None,
            remediation="",
            description="No obvious injection vulnerabilities detected. Manual review recommended for complex business logic."
        ))

    return findings


# ------------------------------------------------------------------------------
# CHECKER REGISTRY
# ------------------------------------------------------------------------------

CHECKERS = {
    "API1":  check_api1_bola,
    "API2":  check_api2_auth,
    "API3":  check_api3_property_auth,
    "API4":  check_api4_rate_limit,
    "API5":  check_api5_function_auth,
    "API6":  check_api6_business_flows,
    "API7":  check_api7_ssrf,
    "API8":  check_api8_misconfiguration,
    "API9":  check_api9_inventory,
    "API10": check_api10_unsafe_consumption,
}

CHECKER_NAMES = {
    "API1":  "Broken Object Level Authorization (BOLA/IDOR)",
    "API2":  "Broken Authentication",
    "API3":  "Broken Object Property Level Authorization",
    "API4":  "Unrestricted Resource Consumption",
    "API5":  "Broken Function Level Authorization",
    "API6":  "Unrestricted Access to Sensitive Business Flows",
    "API7":  "Server Side Request Forgery (SSRF)",
    "API8":  "Security Misconfiguration",
    "API9":  "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
}


# ------------------------------------------------------------------------------
# DISPLAY HELPERS
# ------------------------------------------------------------------------------

SEVERITY_COLOR = {
    "CRITICAL": "bold red",
    "HIGH":     "orange1",
    "MEDIUM":   "yellow",
    "LOW":      "blue",
    "INFO":     "cyan",
}

STATUS_ICON = {
    "VULNERABLE":    "ALERT",
    "SAFE":          "OK",
    "INDETERMINATE": "CHECK",
    "SKIPPED":       "SKIP",
    "ERROR":         "ERROR",
}

STATUS_COLOR = {
    "VULNERABLE":    "red",
    "SAFE":          "green",
    "INDETERMINATE": "yellow",
    "SKIPPED":       "dim",
    "ERROR":         "dim red",
}

GRADE_MAP = [
    (90, "A+", "bright_green"),
    (80, "A",  "green"),
    (70, "B",  "yellow_green"),
    (60, "C",  "yellow"),
    (50, "D",  "orange1"),
    (0,  "F",  "red"),
]


def get_grade(score: float):
    for threshold, grade, color in GRADE_MAP:
        if score >= threshold:
            return grade, color
    return "F", "red"


def print_banner():
    banner = (
        "  +-------------------------------------------------------+\n"
        "  |   APISecTester v1.0                                   |\n"
        "  |   OWASP API Security Top 10 2023 Tester               |\n"
        "  |   50 Cybersecurity Apps in 100 Days                   |\n"
        "  +-------------------------------------------------------+"
    )
    console.print(f"[bold cyan]{banner}[/bold cyan]")


def print_disclaimer():
    console.print(Panel(
        "[bold yellow]LEGAL DISCLAIMER[/bold yellow]\n\n"
        "This tool is for [bold]authorized security testing only[/bold].\n"
        "Use only on APIs you own or have explicit written\n"
        "permission to test. Unauthorized testing is illegal\n"
        "and may result in criminal prosecution.\n\n"
        "[dim]Press Enter to continue or Ctrl+C to abort[/dim]",
        border_style="yellow",
        title="[bold yellow]WARNING[/bold yellow]"
    ))
    input()


def print_finding(f: Finding):
    icon  = STATUS_ICON.get(f.status, "?")
    color = STATUS_COLOR.get(f.status, "white")
    sev_c = SEVERITY_COLOR.get(f.severity, "white")

    if f.status in ["SKIPPED", "ERROR"]:
        console.print(f"  [{color}]{icon} [{f.check_id}] {f.status} - {f.description}[/{color}]")
        return

    console.print(f"  {icon} [{sev_c}][{f.check_id}][/{sev_c}] [{color}]{f.status}[/{color}] - {f.description}")

    if f.status in ["VULNERABLE"] and f.evidence:
        ev = f.evidence
        console.print(f"     [dim]+- {ev.request_method} {ev.request_url} -> HTTP {ev.response_code}[/dim]")
        if ev.notes:
            console.print(f"        [dim]{ev.notes}[/dim]")


def print_summary(findings: list, target: str):
    console.print("\n" + "-" * 60)

    # Summary table
    table = Table(box=box.ASCII, show_header=True, header_style="bold cyan")
    table.add_column("ID",        style="cyan",  no_wrap=True)
    table.add_column("Check",     style="white", max_width=40)
    table.add_column("Severity",  style="white", no_wrap=True)
    table.add_column("Status",    style="white", no_wrap=True)
    table.add_column("Endpoint",  style="dim",   max_width=40)

    for f in findings:
        sev_c  = SEVERITY_COLOR.get(f.severity, "white")
        stat_c = STATUS_COLOR.get(f.status, "white")
        table.add_row(
            f.check_id,
            f.check_name[:40],
            f"[{sev_c}]{f.severity}[/{sev_c}]",
            f"[{stat_c}]{f.status}[/{stat_c}]",
            f.endpoint[:40],
        )

    console.print(table)
    console.print("-" * 60)

    # Stats
    vuln  = sum(1 for f in findings if f.status == "VULNERABLE")
    safe  = sum(1 for f in findings if f.status == "SAFE")
    indet = sum(1 for f in findings if f.status == "INDETERMINATE")
    skip  = sum(1 for f in findings if f.status == "SKIPPED")
    err   = sum(1 for f in findings if f.status == "ERROR")

    by_sev = {}
    for f in findings:
        if f.status == "VULNERABLE":
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1

    critical = by_sev.get("CRITICAL", 0)
    high     = by_sev.get("HIGH", 0)
    medium   = by_sev.get("MEDIUM", 0)
    low      = by_sev.get("LOW", 0)

    console.print(
        f"  [bold red]Critical: {critical}[/bold red]  "
        f"[orange1]High: {high}[/orange1]  "
        f"[yellow]Medium: {medium}[/yellow]  "
        f"[blue]Low: {low}[/blue]  "
        f"[green]Safe: {safe}[/green]"
    )
    console.print(f"  [dim]Skipped: {skip}  Errors: {err}[/dim]")

    # Score
    total_tested = sum(1 for f in findings if f.status not in ["SKIPPED", "ERROR"])
    score = (safe / total_tested * 100) if total_tested > 0 else 0.0
    grade, grade_color = get_grade(score)
    console.print(f"\n  [bold]Score: {score:.0f}/100  Grade: [{grade_color}]{grade}[/{grade_color}][/bold]")
    console.print("-" * 60)


# ------------------------------------------------------------------------------
# EXPORT
# ------------------------------------------------------------------------------

def export_json(findings: list, target: str, label: str) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORTS_DIR / f"apisec_{label}_{_ts()}.json"
    data = {
        "target":         target,
        "timestamp":      datetime.datetime.now().isoformat(),
        "total_findings": len(findings),
        "vulnerable":     sum(1 for f in findings if f.status == "VULNERABLE"),
        "findings":       [asdict(f) for f in findings],
    }
    path.write_text(json.dumps(data, indent=2, default=str))
    console.print(f"  [green]OK[/green] JSON -> {path}")
    return path


def export_html(findings: list, target: str, label: str) -> Path:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    path = REPORTS_DIR / f"apisec_{label}_{_ts()}.html"

    ts_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    total  = len(findings)
    vuln   = sum(1 for f in findings if f.status == "VULNERABLE")
    safe   = sum(1 for f in findings if f.status == "SAFE")
    skip   = sum(1 for f in findings if f.status == "SKIPPED")
    by_sev = {}
    for f in findings:
        if f.status == "VULNERABLE":
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
    critical = by_sev.get("CRITICAL", 0)
    high     = by_sev.get("HIGH", 0)
    medium   = by_sev.get("MEDIUM", 0)
    low_c    = by_sev.get("LOW", 0)
    total_tested = sum(1 for f in findings if f.status not in ["SKIPPED", "ERROR"])
    score    = (safe / total_tested * 100) if total_tested > 0 else 0.0
    grade, _ = get_grade(score)

    # Build findings HTML
    finding_cards = ""
    for f in sorted(findings, key=lambda x: ["CRITICAL","HIGH","MEDIUM","LOW","INFO"].index(x.severity)
                    if x.severity in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"] else 99):
        if f.status != "VULNERABLE":
            continue
        sev_cls = f.severity.lower()
        ev_html = ""
        if f.evidence:
            ev = f.evidence
            ev_html = f"""
            <div class="evidence">
              <div class="ev-row"><span class="ev-label">Request:</span> {ev.request_method} {ev.request_url}</div>
              <div class="ev-row"><span class="ev-label">Response:</span> HTTP {ev.response_code}</div>
              <div class="ev-row"><span class="ev-label">Time:</span> {ev.response_time:.3f}s</div>
              {"<div class='ev-row'><span class='ev-label'>Notes:</span> " + ev.notes + "</div>" if ev.notes else ""}
              <div class="ev-body">{ev.response_body[:300]}</div>
            </div>"""
        finding_cards += f"""
        <div class="finding-card {sev_cls}">
          <div class="finding-header">
            <span class="badge {sev_cls}">{f.severity}</span>
            <span class="check-id">{f.check_id}</span>
            <span class="check-name">{f.check_name}</span>
          </div>
          <div class="finding-endpoint">{f.method} {f.endpoint}</div>
          <div class="finding-desc">{f.description}</div>
          {ev_html}
          <div class="remediation"><strong>Remediation:</strong> {f.remediation}</div>
        </div>"""

    # Build all-findings table
    rows = ""
    for f in findings:
        status_cls = f.status.lower()
        rows += f"<tr class='{status_cls}'><td>{f.check_id}</td><td>{f.check_name}</td><td class='sev-{f.severity.lower()}'>{f.severity}</td><td>{f.status}</td><td>{f.endpoint[:60]}</td></tr>\n"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>APISecTester Report - {target}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;600&family=Syne:wght@400;600;700&display=swap" rel="stylesheet">
<style>
:root {{
  --bg:   #0a0c10;
  --bg2:  #111318;
  --bg3:  #1a1d24;
  --fg:   #e2e8f0;
  --dim:  #64748b;
  --cyan: #22d3ee;
  --red:  #f87171;
  --orange: #fb923c;
  --yellow: #fbbf24;
  --blue: #60a5fa;
  --green: #4ade80;
  --border: #1e2330;
}}
* {{ box-sizing: border-box; margin: 0; padding: 0; }}
body {{ font-family: 'Syne', sans-serif; background: var(--bg); color: var(--fg); padding: 2rem; }}
h1 {{ font-size: 2rem; color: var(--cyan); margin-bottom: 0.25rem; }}
.subtitle {{ color: var(--dim); font-family: 'JetBrains Mono', monospace; font-size: 0.85rem; margin-bottom: 2rem; }}
.meta {{ display: flex; gap: 2rem; margin-bottom: 2rem; flex-wrap: wrap; }}
.meta-item {{ background: var(--bg2); border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem 1.25rem; }}
.meta-label {{ color: var(--dim); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.1em; }}
.meta-value {{ color: var(--fg); font-size: 1.1rem; font-weight: 600; }}
.stats {{ display: flex; gap: 1rem; margin-bottom: 2rem; flex-wrap: wrap; }}
.stat {{ background: var(--bg2); border-radius: 8px; padding: 1rem 1.5rem; text-align: center; border: 1px solid var(--border); min-width: 100px; }}
.stat-number {{ font-size: 2rem; font-weight: 700; }}
.stat-label {{ color: var(--dim); font-size: 0.75rem; text-transform: uppercase; }}
.stat.critical .stat-number {{ color: var(--red); }}
.stat.high .stat-number {{ color: var(--orange); }}
.stat.medium .stat-number {{ color: var(--yellow); }}
.stat.low .stat-number {{ color: var(--blue); }}
.stat.safe .stat-number {{ color: var(--green); }}
.score {{ font-size: 3rem; font-weight: 700; }}
section h2 {{ color: var(--cyan); font-size: 1.2rem; margin: 2rem 0 1rem; border-bottom: 1px solid var(--border); padding-bottom: 0.5rem; }}
.finding-card {{ background: var(--bg2); border-radius: 10px; margin-bottom: 1rem; padding: 1.25rem; border-left: 4px solid var(--border); }}
.finding-card.critical {{ border-left-color: var(--red); }}
.finding-card.high {{ border-left-color: var(--orange); }}
.finding-card.medium {{ border-left-color: var(--yellow); }}
.finding-card.low {{ border-left-color: var(--blue); }}
.finding-header {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 0.5rem; flex-wrap: wrap; }}
.badge {{ font-family: 'JetBrains Mono', monospace; font-size: 0.75rem; padding: 0.2rem 0.6rem; border-radius: 4px; font-weight: 600; }}
.badge.critical {{ background: #3b0f0f; color: var(--red); }}
.badge.high {{ background: #2d1800; color: var(--orange); }}
.badge.medium {{ background: #2d2200; color: var(--yellow); }}
.badge.low {{ background: #0c1f3d; color: var(--blue); }}
.check-id {{ font-family: 'JetBrains Mono', monospace; color: var(--cyan); font-size: 0.9rem; }}
.check-name {{ color: var(--fg); font-weight: 600; }}
.finding-endpoint {{ font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; color: var(--dim); margin: 0.5rem 0; }}
.finding-desc {{ color: var(--fg); margin: 0.5rem 0; }}
.evidence {{ background: var(--bg3); border-radius: 6px; padding: 0.75rem; margin: 0.75rem 0; font-family: 'JetBrains Mono', monospace; font-size: 0.8rem; }}
.ev-row {{ margin-bottom: 0.25rem; }}
.ev-label {{ color: var(--dim); }}
.ev-body {{ color: var(--dim); margin-top: 0.5rem; white-space: pre-wrap; word-break: break-all; max-height: 100px; overflow: hidden; }}
.remediation {{ background: #0a2010; border: 1px solid #1a4020; border-radius: 6px; padding: 0.75rem; margin-top: 0.75rem; font-size: 0.875rem; color: var(--green); }}
table {{ width: 100%; border-collapse: collapse; font-size: 0.875rem; }}
th {{ background: var(--bg3); color: var(--dim); text-transform: uppercase; font-size: 0.75rem; letter-spacing: 0.05em; padding: 0.75rem 1rem; text-align: left; }}
td {{ padding: 0.6rem 1rem; border-bottom: 1px solid var(--border); font-family: 'JetBrains Mono', monospace; }}
tr.vulnerable td {{ color: var(--red); }}
tr.safe td {{ color: var(--green); }}
tr.indeterminate td {{ color: var(--yellow); }}
tr.skipped td, tr.error td {{ color: var(--dim); }}
.sev-critical {{ color: var(--red) !important; }}
.sev-high {{ color: var(--orange) !important; }}
.sev-medium {{ color: var(--yellow) !important; }}
.sev-low {{ color: var(--blue) !important; }}
footer {{ margin-top: 3rem; color: var(--dim); font-size: 0.75rem; text-align: center; }}
</style>
</head>
<body>
<h1> APISecTester v1.0</h1>
<div class="subtitle">OWASP API Security Top 10 2023 - Security Report</div>

<div class="meta">
  <div class="meta-item"><div class="meta-label">Target</div><div class="meta-value">{target}</div></div>
  <div class="meta-item"><div class="meta-label">Generated</div><div class="meta-value">{ts_str}</div></div>
  <div class="meta-item"><div class="meta-label">Score</div><div class="meta-value score">{score:.0f}/100 - {grade}</div></div>
</div>

<div class="stats">
  <div class="stat critical"><div class="stat-number">{critical}</div><div class="stat-label">Critical</div></div>
  <div class="stat high"><div class="stat-number">{high}</div><div class="stat-label">High</div></div>
  <div class="stat medium"><div class="stat-number">{medium}</div><div class="stat-label">Medium</div></div>
  <div class="stat low"><div class="stat-number">{low_c}</div><div class="stat-label">Low</div></div>
  <div class="stat safe"><div class="stat-number">{safe}</div><div class="stat-label">Safe</div></div>
  <div class="stat"><div class="stat-number" style="color:var(--dim)">{skip}</div><div class="stat-label">Skipped</div></div>
</div>

<section>
  <h2>Vulnerabilities Found</h2>
  {finding_cards if finding_cards else '<p style="color:var(--dim)">No vulnerabilities detected.</p>'}
</section>

<section>
  <h2>All Checks</h2>
  <table>
    <thead><tr><th>ID</th><th>Check</th><th>Severity</th><th>Status</th><th>Endpoint</th></tr></thead>
    <tbody>{rows}</tbody>
  </table>
</section>

<footer>
  Generated by APISecTester v1.0 - 100 Cybersecurity Apps in 100 Days - Gonzabot Day 48<br>
  For authorized security testing only.
</footer>
</body>
</html>"""

    path.write_text(html, encoding="utf-8")
    console.print(f"  [green]OK[/green] HTML -> {path}")
    return path


def do_export(findings, fmt, target, label):
    console.print("\n[bold cyan]Exporting reports...[/bold cyan]")
    if fmt in ("json", "all"):
        export_json(findings, target, label)
    if fmt in ("html", "all"):
        export_html(findings, target, label)


def prompt_export(findings, target, label):
    console.print("\n[cyan]Export report?[/cyan] [dim](j=JSON / h=HTML / a=all / n=skip)[/dim] ", end="")
    try:
        choice = input().strip().lower()
        if choice == "j":
            export_json(findings, target, label)
        elif choice == "h":
            export_html(findings, target, label)
        elif choice == "a":
            export_json(findings, target, label)
            export_html(findings, target, label)
    except (KeyboardInterrupt, EOFError):
        pass


# ------------------------------------------------------------------------------
# CONFIG LOADING
# ------------------------------------------------------------------------------

def load_config(path: str):
    with open(path) as f:
        return json.load(f)


def config_from_args(args) -> dict:
    """Build a unified config dict from parsed args."""
    # Auth
    auth_type = args.auth or "none"
    auth = AuthConfig(
        type=auth_type,
        token=args.token or "",
        header=args.apikey_header or "",
        value=args.apikey_value or "",
        username=args.username or "",
        password=args.password or "",
    )

    # Endpoints
    endpoints = []
    if args.endpoint:
        for ep_str in args.endpoint:
            parts = ep_str.split(None, 1)
            if len(parts) == 2:
                method, path = parts
                endpoints.append(Endpoint(method=method.upper(), path=path))

    checks = None
    if args.checks:
        checks = [c.strip().upper() for c in args.checks.split(",")]

    return {
        "target":      args.url or "",
        "auth_config": auth,
        "endpoints":   endpoints,
        "user_id":     args.user_id or "",
        "alt_user_id": args.alt_user_id or "",
        "delay":       args.delay if hasattr(args, "delay") else DEFAULT_DELAY,
        "timeout":     args.timeout if hasattr(args, "timeout") else 10,
        "checks":      checks,
        "export":      args.export or None,
        "output":      args.output or None,
        "quiet":       args.quiet if hasattr(args, "quiet") else False,
        "verbose":     args.verbose if hasattr(args, "verbose") else False,
        "no_disclaimer": args.no_disclaimer if hasattr(args, "no_disclaimer") else False,
    }


def config_from_json(path: str) -> dict:
    data    = load_config(path)
    raw_auth = data.get("auth", {})
    auth    = AuthConfig(
        type=raw_auth.get("type", "none"),
        token=raw_auth.get("token", ""),
        header=raw_auth.get("header", ""),
        value=raw_auth.get("value", ""),
        username=raw_auth.get("username", ""),
        password=raw_auth.get("password", ""),
    )
    endpoints = []
    for ep in data.get("endpoints", []):
        endpoints.append(Endpoint(
            method=ep.get("method", "GET").upper(),
            path=ep.get("path", "/"),
            params=ep.get("params", {}),
            body=ep.get("body", {}),
            auth_required=ep.get("auth_required", True),
            description=ep.get("description", ""),
        ))
    checks = data.get("checks")
    if checks:
        checks = [c.upper() for c in checks]

    return {
        "target":        data.get("target", ""),
        "auth_config":   auth,
        "endpoints":     endpoints,
        "user_id":       data.get("user_id", ""),
        "alt_user_id":   data.get("alt_user_id", ""),
        "delay":         data.get("delay", DEFAULT_DELAY),
        "timeout":       data.get("timeout", 10),
        "checks":        checks,
        "export":        data.get("export"),
        "output":        data.get("output"),
        "quiet":         data.get("quiet", False),
        "verbose":       data.get("verbose", False),
        "no_disclaimer": data.get("no_disclaimer", False),
    }


# ------------------------------------------------------------------------------
# ARG PARSER
# ------------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="apisectester",
        description="APISecTester v1.0 - OWASP API Security Top 10 2023 Tester",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Quick scan with bearer token
  python apisectester.py --url https://api.target.com --auth bearer --token eyJhbG... \\
    --endpoint "GET /api/users/{id}" --user-id 1001 --alt-user-id 1002 --export html

  # From config file
  python apisectester.py --config target.json --export all

  # CI/CD (no prompt, exit code reflects findings)
  python apisectester.py --config ci.json --no-disclaimer --quiet
"""
    )
    p.add_argument("--url",           help="Base URL of the API (e.g. https://api.target.com)")
    p.add_argument("--config",        help="Path to JSON config file")
    p.add_argument("--endpoint",      action="append", metavar="METHOD PATH",
                   help="Endpoint to test, e.g. 'GET /api/users/{id}'. Can be used multiple times.")
    p.add_argument("--auth",          choices=["bearer","apikey","basic","none"], default="none")
    p.add_argument("--token",         help="Bearer token (JWT or opaque)")
    p.add_argument("--apikey-header", help="API key header name (default: X-API-Key)", dest="apikey_header")
    p.add_argument("--apikey-value",  help="API key value", dest="apikey_value")
    p.add_argument("--username",      help="Username for basic auth")
    p.add_argument("--password",      help="Password for basic auth")
    p.add_argument("--user-id",       help="ID of the authenticated user (for BOLA testing)", dest="user_id")
    p.add_argument("--alt-user-id",   help="ID of a different user (for BOLA testing)", dest="alt_user_id")
    p.add_argument("--checks",        help="Comma-separated checks to run (default: all). E.g. API1,API4,API8")
    p.add_argument("--delay",         type=float, default=DEFAULT_DELAY, help="Delay between requests in seconds")
    p.add_argument("--timeout",       type=int,   default=10, help="Request timeout in seconds")
    p.add_argument("--no-verify",     action="store_true", dest="no_verify", help="Skip SSL certificate verification")
    p.add_argument("--export",        choices=["json","html","all"], help="Export report format")
    p.add_argument("--output",        help="Output directory for reports (default: reports/)")
    p.add_argument("--quiet",         action="store_true", help="Suppress banner and non-essential output")
    p.add_argument("--verbose",       action="store_true", help="Show full request/response details")
    p.add_argument("--no-disclaimer", action="store_true", dest="no_disclaimer", help="Skip legal disclaimer (for CI/CD)")
    return p


# ------------------------------------------------------------------------------
# CONNECTIVITY CHECK
# ------------------------------------------------------------------------------

def check_connectivity(target: str) -> bool:
    try:
        r = requests.get(target + "/", timeout=5, verify=False)
        console.print(f"  [green]OK[/green] Connected: HTTP {r.status_code}")
        return True
    except Exception as e:
        console.print(f"  [red]ERROR Cannot reach {target}: {e}[/red]")
        return False


# ------------------------------------------------------------------------------
# MAIN
# ------------------------------------------------------------------------------

def run(config: dict) -> list:
    target    = config["target"]
    auth      = config["auth_config"]
    endpoints = config["endpoints"]
    delay     = config.get("delay", DEFAULT_DELAY)
    selected  = config.get("checks") or list(CHECKERS.keys())

    session = setup_auth(auth)

    # Build unified config dict for checkers
    checker_config = {
        "user_id":     config.get("user_id", ""),
        "alt_user_id": config.get("alt_user_id", ""),
        "delay":       delay,
        "timeout":     config.get("timeout", 10),
        "auth_config": auth,
    }

    all_findings = []

    console.print(f"\n  [bold]Target:[/bold] {target}  |  "
                  f"[bold]Auth:[/bold] {auth.type}  |  "
                  f"[bold]Endpoints:[/bold] {len(endpoints)}  |  "
                  f"[bold]Checks:[/bold] {len(selected)}")

    if not check_connectivity(target):
        sys.exit(2)

    console.print(f"\n  [bold cyan]> Running {len(selected)} OWASP API Security checks...[/bold cyan]\n")

    for check_id, check_fn in CHECKERS.items():
        if check_id not in selected:
            continue
        console.print(f"  [dim]  [{check_id}:2023] Testing {CHECKER_NAMES[check_id]}...[/dim]")
        try:
            results = check_fn(session, target, endpoints, checker_config)
            all_findings.extend(results)
            for f in results:
                print_finding(f)
        except Exception as e:
            console.print(f"  [red]  [{check_id}:2023] ERROR: {e}[/red]")
            all_findings.append(Finding(
                check_id=f"{check_id}:2023",
                check_name=CHECKER_NAMES.get(check_id, check_id),
                severity="INFO", status="ERROR",
                endpoint=target, method="-",
                evidence=None, remediation="",
                description=f"Checker crashed: {str(e)[:100]}"
            ))
        time.sleep(delay)

    return all_findings


def main():
    parser = build_parser()
    args   = parser.parse_args()

    # Load config
    if args.config:
        config = config_from_json(args.config)
        # CLI flags can override JSON
        if args.url:        config["target"]      = args.url
        if args.export:     config["export"]      = args.export
        if args.no_disclaimer: config["no_disclaimer"] = True
        if args.quiet:      config["quiet"]       = True
    else:
        if not args.url:
            parser.error("Either --url or --config is required.")
        config = config_from_args(args)

    # Banner
    if not config.get("quiet"):
        print_banner()

    # Disclaimer
    if not config.get("no_disclaimer"):
        print_disclaimer()

    # Run
    findings = run(config)

    # Summary
    print_summary(findings, config["target"])

    # Export
    label = _label(config["target"])
    if config.get("export"):
        do_export(findings, config["export"], config["target"], label)
    else:
        prompt_export(findings, config["target"], label)

    # Exit code
    has_vuln = any(f.status == "VULNERABLE" for f in findings)
    sys.exit(1 if has_vuln else 0)


if __name__ == "__main__":
    main()
