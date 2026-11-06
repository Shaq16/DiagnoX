"""
Specialized security checks for DiagnoX.

Executes non-destructive, targeted security tests against target URLs:
- Directory listing
- Default credential probes
- Error handling / verbose stack trace probing
- HTTP method tampering (PUT/DELETE/TRACE)
- Exposed sensitive files (.env, .git, config, backups)
- Session token quality checks
"""

import logging
from typing import Any, Optional
from urllib.parse import urljoin

logger = logging.getLogger("diagno_x.tools.security_checks")


class SecurityChecks:
    """Targeted security verification checks powered by HTTPClientTool."""

    def __init__(self, http_client):
        """Initialize with an instance of HTTPClientTool."""
        self.http = http_client

    async def check_directory_listing(self, base_url: str) -> dict[str, Any]:
        """Check if web server directory browsing is enabled on common paths."""
        common_dirs = ["/static/", "/uploads/", "/images/", "/assets/", "/backup/", "/files/"]
        findings = []

        for path in common_dirs:
            target = urljoin(base_url, path)
            resp = await self.http.get(target)
            if resp.get("status") == 200:
                body = resp.get("body", "").lower()
                indicators = ["index of /", "parent directory", "<title>directory listing", "last modified"]
                if any(ind in body for ind in indicators):
                    findings.append({
                        "url": target,
                        "status": 200,
                        "issue": "Directory Listing Enabled",
                        "severity": "medium",
                        "evidence": f"Found directory indexing signature on {target}"
                    })

        return {
            "check": "directory_listing",
            "vulnerable": len(findings) > 0,
            "findings": findings
        }

    async def check_sensitive_files(self, base_url: str) -> list[dict[str, Any]]:
        """Probe for exposed sensitive configuration and backup files."""
        sensitive_paths = [
            ("/.env", "Environment Variables File", "high"),
            ("/.git/HEAD", "Exposed Git Repository", "high"),
            ("/config.json", "Exposed JSON Configuration", "medium"),
            ("/web.config", "Exposed IIS Configuration", "medium"),
            ("/database.sqlite", "Exposed SQLite Database", "critical"),
            ("/backup.sql", "Exposed SQL Dump", "critical"),
            ("/robots.txt", "Robots Exclusion File", "informational"),
            ("/debug", "Exposed Debug Endpoint", "high"),
            ("/phpinfo.php", "Exposed PHP Info", "medium"),
        ]
        results = []

        for path, description, severity in sensitive_paths:
            target = urljoin(base_url, path)
            resp = await self.http.get(target)
            status = resp.get("status", 0)
            body = resp.get("body", "")

            # Heuristics for real match vs custom 404 page returning 200
            is_valid = False
            if status == 200:
                if path == "/.env" and ("=" in body or "KEY" in body or "SECRET" in body):
                    is_valid = True
                elif path == "/.git/HEAD" and "ref: refs/" in body:
                    is_valid = True
                elif path == "/debug" and ("{" in body or "version" in body or "debug" in body):
                    is_valid = True
                elif path == "/robots.txt" and ("user-agent:" in body.lower() or "disallow:" in body.lower()):
                    is_valid = True
                elif len(body) > 0 and "<html" not in body.lower() and status == 200:
                    is_valid = True

            if is_valid:
                results.append({
                    "path": path,
                    "url": target,
                    "description": description,
                    "severity": severity,
                    "status_code": status,
                    "sample": body[:120].strip()
                })

        return results

    async def check_default_credentials(self, login_url: str) -> list[dict[str, Any]]:
        """Test common default credentials against authentication endpoints."""
        defaults = [
            ("admin", "admin"),
            ("admin", "admin123"),
            ("admin", "password"),
            ("user1", "password"),
            ("test", "test"),
        ]
        results = []

        for username, password in defaults:
            resp = await self.http.post(
                login_url,
                data={"username": username, "password": password},
                headers={"Content-Type": "application/x-www-form-urlencoded"}
            )
            # Check for login success signatures (session cookie set, 302 redirect to dashboard)
            status = resp.get("status", 0)
            headers = resp.get("headers", {})
            location = headers.get("location", "")
            cookies = resp.get("cookies", {})

            success = False
            if status in (302, 303) and ("dashboard" in location.lower() or "profile" in location.lower() or "admin" in location.lower()):
                success = True
            elif status == 200 and ("logout" in resp.get("body", "").lower() or "welcome" in resp.get("body", "").lower()):
                success = True
            elif any("session" in k.lower() for k in cookies.keys()):
                success = True

            if success:
                results.append({
                    "username": username,
                    "password": password,
                    "status": status,
                    "redirect": location,
                    "severity": "critical",
                    "evidence": f"Successful login using default credentials '{username}:{password}'"
                })
                break  # Stop after finding working credentials

        return results

    async def check_error_handling(self, base_url: str) -> dict[str, Any]:
        """Trigger application errors and observe if stack traces or server paths leak."""
        test_paths = [
            urljoin(base_url, "/non-existent-page-diagnox-404-test"),
            urljoin(base_url, "/api/user/999999999"),
            urljoin(base_url, "/api/notes/invalid_string"),
            urljoin(base_url, "/?test='\"<>&"),
        ]
        leaks = []

        for test_url in test_paths:
            resp = await self.http.get(test_url)
            body = resp.get("body", "")
            signatures = [
                "traceback (most recent call last):",
                "syntaxerror:",
                "sqlite3.operationalerror",
                "exception in",
                "werkzeug debugger",
                "django.core.exceptions",
                "at org.apache.",
                "fatal error:",
            ]
            for sig in signatures:
                if sig in body.lower():
                    leaks.append({
                        "url": test_url,
                        "status": resp.get("status"),
                        "signature_matched": sig,
                        "evidence": body[:200].strip(),
                        "severity": "medium"
                    })
                    break

        return {
            "check": "verbose_error_handling",
            "vulnerable": len(leaks) > 0,
            "findings": leaks
        }

    async def check_http_methods(self, url: str) -> dict[str, Any]:
        """Test allowed HTTP methods and detect dangerous methods like PUT, DELETE, TRACE."""
        methods_to_test = ["OPTIONS", "PUT", "DELETE", "TRACE"]
        allowed = []
        suspicious = []

        for m in methods_to_test:
            resp = await self.http.request(m, url)
            status = resp.get("status", 0)
            if status in (200, 204):
                allowed.append(m)
                if m in ("PUT", "DELETE", "TRACE"):
                    suspicious.append(m)

        return {
            "url": url,
            "allowed_methods": allowed,
            "suspicious_methods": suspicious,
            "vulnerable": len(suspicious) > 0,
            "severity": "low" if len(suspicious) > 0 else "none"
        }

    async def check_session_management(self, url: str) -> dict[str, Any]:
        """Analyze session cookie security flags (Secure, HttpOnly, SameSite)."""
        resp = await self.http.get(url)
        cookies = resp.get("cookies", {})
        headers = resp.get("headers", {})
        set_cookie = headers.get("set-cookie", "")

        weaknesses = []
        if set_cookie:
            sc_lower = set_cookie.lower()
            if "httponly" not in sc_lower:
                weaknesses.append("Missing HttpOnly flag (cookie accessible via JS)")
            if "secure" not in sc_lower:
                weaknesses.append("Missing Secure flag (cookie transmitted over plaintext HTTP)")
            if "samesite" not in sc_lower:
                weaknesses.append("Missing SameSite attribute (CSRF risk)")

        return {
            "url": url,
            "cookies_found": list(cookies.keys()),
            "set_cookie_header": set_cookie,
            "weaknesses": weaknesses,
            "vulnerable": len(weaknesses) > 0,
            "severity": "medium" if len(weaknesses) > 0 else "none"
        }

    async def run_all_checks(self, base_url: str) -> dict[str, Any]:
        """Execute full suite of custom security checks."""
        dir_listing = await self.check_directory_listing(base_url)
        sens_files = await self.check_sensitive_files(base_url)
        errors = await self.check_error_handling(base_url)
        methods = await self.check_http_methods(base_url)
        session = await self.check_session_management(base_url)

        return {
            "directory_listing": dir_listing,
            "sensitive_files": sens_files,
            "error_handling": errors,
            "http_methods": methods,
            "session_management": session,
        }

