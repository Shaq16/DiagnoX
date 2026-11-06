"""
HTTPClientTool - HTTPX-based HTTP client for API security testing.

Provides low-level HTTP request capabilities plus specialised methods
for SQL injection testing, IDOR checks, authentication bypass,
security header analysis, CORS testing, and cookie inspection.
"""

from __future__ import annotations

import logging
import time
from typing import Any, Optional
from urllib.parse import urlencode, urljoin, urlparse, parse_qs

import httpx

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# SQL injection payloads
# ---------------------------------------------------------------------------
SQL_INJECTION_PAYLOADS: list[str] = [
    "' OR 1=1--",
    "' OR '1'='1",
    "'; DROP TABLE users--",
    '" OR ""="',
    "1' ORDER BY 1--",
    "1' UNION SELECT NULL--",
    "1 OR 1=1",
    "' AND 1=1--",
    "admin'--",
    "' OR 'x'='x",
    "1; WAITFOR DELAY '0:0:5'--",
    "1' AND (SELECT COUNT(*) FROM information_schema.tables)>0--",
]

SQL_ERROR_PATTERNS: list[str] = [
    "sql syntax",
    "mysql",
    "sqlite",
    "postgresql",
    "ora-",
    "microsoft sql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "you have an error in your sql",
    "warning: mysql",
    "syntax error",
    "sqlstate",
    "pg_query",
    "unterminated string",
    "unrecognized token",
]

# ---------------------------------------------------------------------------
# Common API paths to probe
# ---------------------------------------------------------------------------
COMMON_API_PATHS: list[str] = [
    "/api",
    "/api/v1",
    "/api/v2",
    "/api/v3",
    "/graphql",
    "/swagger",
    "/swagger.json",
    "/swagger/v1/swagger.json",
    "/openapi.json",
    "/api-docs",
    "/docs",
    "/redoc",
    "/health",
    "/healthz",
    "/status",
    "/info",
    "/version",
    "/metrics",
    "/actuator",
    "/actuator/health",
    "/.well-known/openid-configuration",
    "/rest",
    "/ws",
]

# ---------------------------------------------------------------------------
# Security headers we expect
# ---------------------------------------------------------------------------
EXPECTED_SECURITY_HEADERS: dict[str, str] = {
    "strict-transport-security": "Enforces HTTPS connections (HSTS).",
    "content-security-policy": "Controls resources the browser is allowed to load (CSP).",
    "x-content-type-options": "Prevents MIME-sniffing (should be 'nosniff').",
    "x-frame-options": "Prevents clickjacking (DENY or SAMEORIGIN).",
    "x-xss-protection": "Legacy XSS filter header.",
    "referrer-policy": "Controls Referer header behaviour.",
    "permissions-policy": "Controls browser features / permissions.",
    "cross-origin-opener-policy": "Isolates browsing context.",
    "cross-origin-resource-policy": "Restricts cross-origin resource loading.",
    "cross-origin-embedder-policy": "Requires CORP/CORS for sub-resources.",
}

#: The subset of headers treated as *critical* defensive controls. A finding is
#: only raised when critical headers are absent, so an application that sets the
#: modern essentials (but not every optional/legacy header) is not flagged.
CRITICAL_SECURITY_HEADERS: set[str] = {
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
}


class HTTPClientTool:
    """HTTPX-based async HTTP client for API-level security testing.

    All public methods return plain dicts suitable for JSON serialisation
    so they can be stored in AgentState directly.
    """

    def __init__(
        self,
        timeout: int = 10,
        max_redirects: int = 5,
        headers: Optional[dict[str, str]] = None,
    ) -> None:
        default_headers = {
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 (KHTML, like Gecko) "
                "Chrome/120.0.0.0 Safari/537.36"
            ),
            "Accept": "*/*",
        }
        if headers:
            default_headers.update(headers)
        self.client = httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=True,
            max_redirects=max_redirects,
            verify=False,
            headers=default_headers,
        )

    # ------------------------------------------------------------------
    # Core request helpers
    # ------------------------------------------------------------------

    async def request(self, method: str, url: str, **kwargs: Any) -> dict:
        """Make an HTTP request and return a standardised response dict.

        Returns:
            dict with keys: status, headers, body, cookies, elapsed, error.
        """
        try:
            start = time.monotonic()
            resp = await self.client.request(method, url, **kwargs)
            elapsed = round(time.monotonic() - start, 3)
            return {
                "status": resp.status_code,
                "headers": dict(resp.headers),
                "body": resp.text[:50_000],  # cap body size
                "cookies": {c.name: c.value for c in resp.cookies.jar},
                "elapsed": elapsed,
                "error": None,
            }
        except httpx.TimeoutException:
            logger.warning("Request to %s timed out", url)
            return self._error_response(url, "Timeout")
        except httpx.TooManyRedirects:
            logger.warning("Too many redirects for %s", url)
            return self._error_response(url, "Too many redirects")
        except Exception as exc:
            logger.error("Request %s %s failed: %s", method, url, exc)
            return self._error_response(url, str(exc))

    async def get(self, url: str, **kwargs: Any) -> dict:
        """Convenience GET request."""
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> dict:
        """Convenience POST request."""
        return await self.request("POST", url, **kwargs)

    # ------------------------------------------------------------------
    # API discovery
    # ------------------------------------------------------------------

    async def discover_api_endpoints(self, base_url: str) -> list[dict]:
        """Probe common API paths and return those that respond.

        Returns:
            list of dicts with keys: endpoint, status, content_type, snippet.
        """
        discovered: list[dict] = []
        base = base_url.rstrip("/")

        for path in COMMON_API_PATHS:
            full_url = f"{base}{path}"
            resp = await self.get(full_url)
            status = resp.get("status", 0)

            if status and status < 500 and status != 404:
                ct = resp.get("headers", {}).get("content-type", "")
                discovered.append({
                    "endpoint": full_url,
                    "method": "GET",
                    "status": status,
                    "content_type": ct,
                    "snippet": (resp.get("body") or "")[:500],
                })
                logger.info("API endpoint found: %s (%s)", full_url, status)

        return discovered

    # ------------------------------------------------------------------
    # SQL injection
    # ------------------------------------------------------------------

    async def test_sql_injection(self, url: str, params: dict) -> list[dict]:
        """Test URL parameters for SQL injection with common payloads.

        For each parameter in *params*, each payload is injected and the
        response is inspected for SQL error signatures and behavioural
        differences.

        Returns:
            list of finding dicts.
        """
        findings: list[dict] = []

        # Baseline request
        baseline = await self.get(url, params=params)
        baseline_status = baseline.get("status", 0)
        baseline_len = len(baseline.get("body", ""))

        for param_name in params:
            for payload in SQL_INJECTION_PAYLOADS:
                test_params = dict(params)
                test_params[param_name] = payload
                resp = await self.get(url, params=test_params)

                body_lower = (resp.get("body") or "").lower()
                status = resp.get("status", 0)
                body_len = len(resp.get("body", ""))

                # Detect SQL errors in response
                error_matches = [p for p in SQL_ERROR_PATTERNS if p in body_lower]

                # Heuristic: significant body-length change may indicate injection
                length_change = abs(body_len - baseline_len) > (baseline_len * 0.3) if baseline_len else False

                likely = bool(error_matches) or (
                    status == baseline_status and length_change and "OR" in payload.upper()
                )

                evidence_parts: list[str] = []
                if error_matches:
                    evidence_parts.append(f"SQL error patterns found: {error_matches}")
                if length_change:
                    evidence_parts.append(
                        f"Body length changed significantly ({baseline_len} → {body_len})"
                    )

                findings.append({
                    "payload": payload,
                    "param": param_name,
                    "response_snippet": (resp.get("body") or "")[:300],
                    "status": status,
                    "likely_vulnerable": likely,
                    "evidence": "; ".join(evidence_parts) if evidence_parts else "No indicators",
                })

        return findings

    # ------------------------------------------------------------------
    # IDOR
    # ------------------------------------------------------------------

    async def test_idor(self, url: str, param_name: str, valid_id: str) -> list[dict]:
        """Test for Insecure Direct Object Reference (IDOR).

        Attempts sequential and adjacent IDs around *valid_id* and checks
        whether the server returns accessible resources.

        Returns:
            list of result dicts.
        """
        findings: list[dict] = []

        # Objects are usually addressed by a trailing numeric *path* segment
        # (e.g. /api/notes/1). Detect that and walk the path id; otherwise fall
        # back to mutating a query parameter.
        import re as _re

        path_match = _re.search(r"/(\d+)(/?)$", url)
        path_mode = path_match is not None
        base_id = path_match.group(1) if path_mode else valid_id

        def _req(obj_id: str):
            if path_mode:
                mutated = _re.sub(r"/(\d+)/?$", "/" + obj_id + (path_match.group(2) or ""), url)
                return self.get(mutated)
            return self.get(url, params={param_name: obj_id})

        baseline = await _req(base_id)
        baseline_status = baseline.get("status", 0)

        # Generate neighbouring IDs to probe
        test_ids: list[str] = []
        try:
            numeric = int(base_id)
            test_ids = [str(numeric + 1), str(numeric - 1), str(numeric + 100), "0", "999999"]
        except ValueError:
            test_ids = ["1", "0", "admin", "test", str(base_id) + "1"]

        baseline_body = baseline.get("body") or ""
        for tid in test_ids:
            resp = await _req(tid)
            status = resp.get("status", 0)
            body = resp.get("body") or ""

            # A true IDOR requires that a *different* identifier returns a
            # *different* substantive record (i.e. another user's object),
            # not merely any HTTP 200. An endpoint that returns the same body
            # regardless of id (or that returns non-sensitive public data) is
            # not evidence of a broken object-level access control.
            distinct_record = bool(body) and body != baseline_body
            accessible = (
                status == 200
                and len(body) > 50
                and status == baseline_status
                and distinct_record
            )

            evidence = ""
            if accessible:
                evidence = (
                    f"Object id={tid} returned HTTP {status} with a different record "
                    f"({len(body)} bytes vs baseline {len(baseline_body)} bytes) "
                    f"— cross-object access without authorization."
                )

            findings.append({
                "tested_id": tid,
                "status": status,
                "accessible": accessible,
                "evidence": evidence,
            })

        return findings

    # ------------------------------------------------------------------
    # Auth bypass
    # ------------------------------------------------------------------

    async def test_auth_bypass(self, protected_url: str) -> list[dict]:
        """Attempt several authentication bypass techniques.

        Returns:
            list of test result dicts.
        """
        findings: list[dict] = []

        # 1. Direct access without credentials
        resp = await self.get(protected_url)
        findings.append({
            "technique": "Direct access (no auth headers)",
            "status": resp.get("status"),
            "accessible": resp.get("status") == 200,
            "evidence": f"HTTP {resp.get('status')}",
        })

        # 2. Try different HTTP methods
        for method in ("POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"):
            resp = await self.request(method, protected_url)
            status = resp.get("status", 0)
            if status not in (401, 403, 405, 0):
                findings.append({
                    "technique": f"HTTP method override ({method})",
                    "status": status,
                    "accessible": True,
                    "evidence": f"{method} returned HTTP {status}",
                })

        # 3. Path traversal variations
        parsed = urlparse(protected_url)
        path = parsed.path
        traversal_variants = [
            path + "/",
            path + "/.",
            path + "/%2e",
            path + ";",
            path + "..;/",
            "/" + path.lstrip("/").replace("/", "//"),
            path + "?",
            path + "#",
            path + "%00",
        ]
        for variant in traversal_variants:
            test_url = f"{parsed.scheme}://{parsed.netloc}{variant}"
            resp = await self.get(test_url)
            status = resp.get("status", 0)
            if status == 200:
                findings.append({
                    "technique": f"Path traversal: {variant}",
                    "status": status,
                    "accessible": True,
                    "evidence": f"Variant '{variant}' returned HTTP {status}",
                })

        # 4. Header-based bypass
        bypass_headers = [
            {"X-Original-URL": parsed.path},
            {"X-Rewrite-URL": parsed.path},
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"X-Forwarded-Host": "localhost"},
        ]
        for hdr in bypass_headers:
            resp = await self.request("GET", protected_url, headers=hdr)
            status = resp.get("status", 0)
            if status == 200:
                findings.append({
                    "technique": f"Header bypass: {list(hdr.keys())[0]}",
                    "status": status,
                    "accessible": True,
                    "evidence": f"With header {hdr}, returned HTTP {status}",
                })

        return findings

    # ------------------------------------------------------------------
    # Security headers
    # ------------------------------------------------------------------

    async def check_security_headers(self, url: str) -> dict:
        """Analyse HTTP security headers for *url*.

        Returns:
            dict with keys: present, missing, score, recommendations.
        """
        resp = await self.get(url)
        headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}

        present: dict[str, str] = {}
        missing: list[str] = []
        recommendations: list[str] = []

        for hdr_name, description in EXPECTED_SECURITY_HEADERS.items():
            if hdr_name in headers:
                present[hdr_name] = headers[hdr_name]
            else:
                missing.append(hdr_name)
                recommendations.append(f"Add '{hdr_name}' header – {description}")

        total = len(EXPECTED_SECURITY_HEADERS)
        score = round((len(present) / total) * 100) if total else 100
        missing_critical = [h for h in missing if h in CRITICAL_SECURITY_HEADERS]

        return {
            "present": present,
            "missing": missing,
            "missing_critical": missing_critical,
            "score": score,
            "recommendations": recommendations,
        }

    # ------------------------------------------------------------------
    # CORS
    # ------------------------------------------------------------------

    async def check_cors(self, url: str) -> dict:
        """Test CORS configuration for *url*.

        Sends requests with various ``Origin`` headers and checks for
        overly permissive ``Access-Control-Allow-Origin`` responses.

        Returns:
            dict with keys: cors_enabled, allow_origin, allow_credentials,
            misconfigured, details.
        """
        test_origins = [
            "https://evil.com",
            "null",
            "https://attacker.example.com",
        ]
        details: list[dict] = []
        misconfigured = False

        for origin in test_origins:
            resp = await self.request(
                "OPTIONS",
                url,
                headers={
                    "Origin": origin,
                    "Access-Control-Request-Method": "GET",
                },
            )
            resp_headers = {k.lower(): v for k, v in resp.get("headers", {}).items()}
            acao = resp_headers.get("access-control-allow-origin", "")
            acac = resp_headers.get("access-control-allow-credentials", "")

            reflected = acao == origin
            wildcard = acao == "*"

            if reflected or (wildcard and acac.lower() == "true"):
                misconfigured = True

            details.append({
                "tested_origin": origin,
                "acao": acao,
                "acac": acac,
                "reflected": reflected,
                "wildcard": wildcard,
            })

        # Simple GET-based check as well
        resp = await self.get(url, headers={"Origin": "https://evil.com"})
        cors_enabled = "access-control-allow-origin" in {
            k.lower() for k in resp.get("headers", {})
        }

        return {
            "cors_enabled": cors_enabled,
            "misconfigured": misconfigured,
            "details": details,
        }

    # ------------------------------------------------------------------
    # Cookies
    # ------------------------------------------------------------------

    async def check_cookies(self, url: str) -> dict:
        """Analyse cookie security attributes for *url*.

        Returns:
            dict with keys: cookies (list of analysis dicts), issues, score.
        """
        resp = await self.get(url)
        raw_headers = resp.get("headers", {})

        # httpx merges set-cookie; use the raw response to inspect
        # We'll make a separate low-level request to capture set-cookie
        try:
            raw_resp = await self.client.get(url)
            set_cookie_headers = raw_resp.headers.get_list("set-cookie") if hasattr(raw_resp.headers, "get_list") else []
            if not set_cookie_headers:
                # Fallback: use the single header
                sc = raw_resp.headers.get("set-cookie", "")
                set_cookie_headers = [sc] if sc else []
        except Exception:
            set_cookie_headers = []

        cookie_analysis: list[dict] = []
        issues: list[str] = []

        for sc_header in set_cookie_headers:
            if not sc_header:
                continue

            parts = [p.strip() for p in sc_header.split(";")]
            name_value = parts[0] if parts else ""
            name = name_value.split("=", 1)[0] if "=" in name_value else name_value

            flags_lower = [p.lower() for p in parts[1:]]
            has_secure = any("secure" == f for f in flags_lower)
            has_httponly = any("httponly" == f for f in flags_lower)
            has_samesite = any(f.startswith("samesite") for f in flags_lower)
            samesite_value = ""
            for f in flags_lower:
                if f.startswith("samesite="):
                    samesite_value = f.split("=", 1)[1]

            cookie_issues: list[str] = []
            if not has_secure:
                cookie_issues.append("Missing 'Secure' flag")
            if not has_httponly:
                cookie_issues.append("Missing 'HttpOnly' flag")
            if not has_samesite:
                cookie_issues.append("Missing 'SameSite' attribute")
            elif samesite_value.lower() == "none" and not has_secure:
                cookie_issues.append("SameSite=None without Secure flag")

            if cookie_issues:
                issues.extend([f"Cookie '{name}': {i}" for i in cookie_issues])

            cookie_analysis.append({
                "name": name,
                "secure": has_secure,
                "httponly": has_httponly,
                "samesite": samesite_value or "not set",
                "issues": cookie_issues,
            })

        total_checks = max(len(cookie_analysis) * 3, 1)
        passed = sum(
            int(c["secure"]) + int(c["httponly"]) + int(c["samesite"] != "not set")
            for c in cookie_analysis
        )
        score = round((passed / total_checks) * 100) if cookie_analysis else 100

        return {
            "cookies": cookie_analysis,
            "issues": issues,
            "score": score,
        }

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    async def close(self) -> None:
        """Close the underlying HTTPX client."""
        try:
            await self.client.aclose()
            logger.info("HTTPClientTool closed.")
        except Exception as exc:
            logger.warning("Error closing HTTPClientTool: %s", exc)

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    async def __aenter__(self) -> "HTTPClientTool":
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _error_response(url: str, error: str) -> dict:
        return {
            "status": 0,
            "headers": {},
            "body": "",
            "cookies": {},
            "elapsed": 0.0,
            "error": error,
        }
