"""
Static code analysis tool for DiagnoX.

Analyzes source code repositories for security flaws using Semgrep (if installed)
and fallback AST / regex pattern matching for hardcoded secrets, SQL injection,
unsafe functions, and information exposure.
"""

import json
import logging
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("diagno_x.tools.code_scanner")


class CodeScanner:
    """Static code scanner for discovering vulnerabilities in application source code."""

    def __init__(self, source_path: str):
        """Initialize the scanner with a directory path or file path."""
        self.source_path = Path(source_path).resolve()
        self.semgrep_available = shutil.which("semgrep") is not None

    def scan_for_hardcoded_secrets(self) -> list[dict[str, Any]]:
        """Scan source files for hardcoded passwords, tokens, API keys, and secret keys."""
        findings = []
        secret_patterns = [
            (r'(?i)(?:password|passwd|pwd|secret|api_key|apikey|token|auth_token)\s*=\s*["\']([^"\']{4,})["\']', "Hardcoded Credential / Secret"),
            (r'AKIA[0-9A-Z]{16}', "Hardcoded AWS Access Key"),
            (r'(?i)bearer\s+[a-zA-Z0-9_\-\.]{20,}', "Exposed Bearer Token"),
            (r'AIza[0-9A-Za-z-_]{35}', "Google API Key"),
            (r'-----BEGIN (?:RSA )?PRIVATE KEY-----', "Exposed Private Key"),
        ]

        if not self.source_path.exists():
            return findings

        for root, _, files in os.walk(self.source_path):
            if any(p in root for p in [".git", "__pycache__", "venv", "node_modules", ".venv"]):
                continue
            for file in files:
                if not file.endswith((".py", ".js", ".ts", ".html", ".env", ".json", ".yaml", ".yml")):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_num, line in enumerate(f, 1):
                            for pattern, desc in secret_patterns:
                                match = re.search(pattern, line)
                                if match:
                                    rel_path = str(file_path.relative_to(self.source_path))
                                    matched_val = match.group(1) if match.groups() else match.group(0)
                                    masked = matched_val[:3] + "..." + matched_val[-2:] if len(matched_val) > 5 else "***"
                                    findings.append({
                                        "file": rel_path,
                                        "line": line_num,
                                        "type": "hardcoded_secret",
                                        "description": desc,
                                        "snippet": line.strip()[:120],
                                        "masked_value": masked,
                                        "severity": "high",
                                    })
                except Exception as e:
                    logger.warning(f"Error reading {file_path}: {e}")
        return findings

    def scan_for_sql_injection_patterns(self) -> list[dict[str, Any]]:
        """Scan source files for string formatted or concatenated SQL queries."""
        findings = []
        sqli_patterns = [
            (r'(?i)(?:select|insert|update|delete)\s+.*(?:%s|\+.*(?:\'|\")).*(?:from|into|where)', "Unsafe SQL String Concatenation"),
            (r'(?i)f["\'].*(?:select|insert|update|delete|where).*{.+}.*["\']', "F-string Embedded SQL Query"),
            (r'(?i)\.execute\s*\(\s*f["\']', "Direct f-string in cursor.execute"),
            (r'(?i)\.execute\s*\(\s*["\'].*%s.*["\']\s*%', "Old-style %-format in SQL execute"),
            (r'(?i)\.raw\s*\(\s*f["\']', "Raw SQL with f-string interpolation"),
        ]

        if not self.source_path.exists():
            return findings

        for root, _, files in os.walk(self.source_path):
            if any(p in root for p in [".git", "__pycache__", "venv", "node_modules", ".venv"]):
                continue
            for file in files:
                if not file.endswith((".py", ".js", ".ts", ".php")):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_num, line in enumerate(f, 1):
                            for pattern, desc in sqli_patterns:
                                if re.search(pattern, line):
                                    rel_path = str(file_path.relative_to(self.source_path))
                                    findings.append({
                                        "file": rel_path,
                                        "line": line_num,
                                        "type": "sql_injection_risk",
                                        "description": desc,
                                        "snippet": line.strip()[:140],
                                        "severity": "high",
                                    })
                except Exception as e:
                    logger.warning(f"Error scanning {file_path}: {e}")
        return findings

    def scan_for_unsafe_functions(self) -> list[dict[str, Any]]:
        """Scan for dangerous sinks such as eval, exec, os.system, pickle.loads."""
        findings = []
        dangerous_sinks = [
            (r'(?i)\beval\s*\(', "Use of eval() function"),
            (r'(?i)\bexec\s*\(', "Use of exec() function"),
            (r'(?i)os\.system\s*\(', "Command injection risk via os.system"),
            (r'(?i)subprocess\.Popen\s*\(.*shell\s*=\s*True', "Subprocess with shell=True"),
            (r'(?i)pickle\.loads?\s*\(', "Insecure deserialization via pickle"),
            (r'(?i)yaml\.load\s*\([^,)]*\)', "Unsafe yaml.load() without Loader=SafeLoader"),
        ]

        if not self.source_path.exists():
            return findings

        for root, _, files in os.walk(self.source_path):
            if any(p in root for p in [".git", "__pycache__", "venv", "node_modules"]):
                continue
            for file in files:
                if not file.endswith((".py", ".js")):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_num, line in enumerate(f, 1):
                            for pattern, desc in dangerous_sinks:
                                if re.search(pattern, line):
                                    rel_path = str(file_path.relative_to(self.source_path))
                                    findings.append({
                                        "file": rel_path,
                                        "line": line_num,
                                        "type": "unsafe_sink",
                                        "description": desc,
                                        "snippet": line.strip()[:140],
                                        "severity": "high",
                                    })
                except Exception as e:
                    logger.warning(f"Error reading {file_path}: {e}")
        return findings

    def scan_for_info_exposure(self) -> list[dict[str, Any]]:
        """Scan for debug modes, stack traces, and verbose error handlers."""
        findings = []
        patterns = [
            (r'(?i)app\.run\s*\(.*debug\s*=\s*True', "Flask debug mode enabled in production code"),
            (r'(?i)DEBUG\s*=\s*True', "Django/General DEBUG mode flag enabled"),
            (r'(?i)traceback\.print_exc\s*\(', "Potential raw stack trace logging"),
            (r'(?i)cors.*allow_origins\s*=\s*\[?["\']\*["\']', "Wildcard CORS origin configured"),
        ]

        if not self.source_path.exists():
            return findings

        for root, _, files in os.walk(self.source_path):
            if any(p in root for p in [".git", "__pycache__", "venv"]):
                continue
            for file in files:
                if not file.endswith((".py", ".json", ".yaml", ".yml", ".env")):
                    continue
                file_path = Path(root) / file
                try:
                    with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                        for line_num, line in enumerate(f, 1):
                            for pattern, desc in patterns:
                                if re.search(pattern, line):
                                    rel_path = str(file_path.relative_to(self.source_path))
                                    findings.append({
                                        "file": rel_path,
                                        "line": line_num,
                                        "type": "info_exposure",
                                        "description": desc,
                                        "snippet": line.strip()[:140],
                                        "severity": "medium",
                                    })
                except Exception as e:
                    logger.warning(f"Error checking {file_path}: {e}")
        return findings

    def scan_with_semgrep(self) -> list[dict[str, Any]]:
        """Execute Semgrep CLI if available."""
        if not self.semgrep_available or not self.source_path.exists():
            return []

        try:
            cmd = ["semgrep", "--config=auto", "--json", str(self.source_path)]
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if result.returncode in (0, 1) and result.stdout:
                data = json.loads(result.stdout)
                results = []
                for item in data.get("results", []):
                    results.append({
                        "file": item.get("path"),
                        "line": item.get("start", {}).get("line"),
                        "type": "semgrep_rule_match",
                        "check_id": item.get("check_id"),
                        "description": item.get("extra", {}).get("message"),
                        "severity": item.get("extra", {}).get("severity", "medium").lower(),
                    })
                return results
        except Exception as e:
            logger.warning(f"Semgrep execution failed or timed out: {e}")
        return []

    def run_full_scan(self) -> dict[str, Any]:
        """Consolidate all static analysis passes into a single structured report."""
        secrets = self.scan_for_hardcoded_secrets()
        sqli = self.scan_for_sql_injection_patterns()
        sinks = self.scan_for_unsafe_functions()
        info_exposure = self.scan_for_info_exposure()
        semgrep_findings = self.scan_with_semgrep()

        total = len(secrets) + len(sqli) + len(sinks) + len(info_exposure) + len(semgrep_findings)
        return {
            "source_path": str(self.source_path),
            "semgrep_available": self.semgrep_available,
            "total_findings": total,
            "secrets": secrets,
            "sql_injection_risks": sqli,
            "unsafe_sinks": sinks,
            "info_exposure": info_exposure,
            "semgrep_findings": semgrep_findings,
        }

