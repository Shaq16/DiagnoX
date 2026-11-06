"""
Safety guardrails for the DiagnoX agent.

These are enforced at runtime (not merely documented):

1. Authorization gate — DiagnoX must only assess targets the operator is
   authorised to test. By default only loopback / private-range hosts are
   auto-authorised; any public host must be explicitly allow-listed via the
   ``DIAGNOX_AUTHORIZED_HOSTS`` environment variable (comma separated) or the
   scan config ``authorized: true`` acknowledgement.

2. Non-destructive default — tests flagged ``destructive`` are skipped unless
   ``destructive_testing`` is explicitly enabled in configuration.

3. Human-in-the-loop — when ``require_approval`` is enabled, destructive or
   high-risk actions require an approval token before they execute.
"""

from __future__ import annotations

import ipaddress
import os
from urllib.parse import urlparse

from diagno_x.config import settings

_PRIVATE_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


def _is_private_host(host: str) -> bool:
    """Return True for loopback / private-range hosts that are safe to test."""
    if not host:
        return False
    host = host.split(":")[0]
    if host in _PRIVATE_HOSTS:
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback
    except ValueError:
        return False


def authorized_hosts() -> set[str]:
    """Operator-provided allow-list of public hosts cleared for assessment."""
    raw = os.environ.get("DIAGNOX_AUTHORIZED_HOSTS", "")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def check_authorization(target_url: str, scan_config: dict | None = None) -> dict:
    """Decide whether the target is authorised for assessment.

    Returns a dict: {authorized: bool, reason: str, host: str}.
    """
    scan_config = scan_config or {}
    host = urlparse(target_url).netloc.lower()
    bare = host.split(":")[0]

    if _is_private_host(host):
        return {"authorized": True, "reason": "Loopback/private-range target (auto-authorised).", "host": host}
    if bare in authorized_hosts():
        return {"authorized": True, "reason": "Host present in DIAGNOX_AUTHORIZED_HOSTS allow-list.", "host": host}
    if scan_config.get("authorized") is True:
        return {"authorized": True, "reason": "Operator acknowledged explicit authorisation for this scan.", "host": host}
    return {
        "authorized": False,
        "reason": (
            "Public host not authorised. Add it to DIAGNOX_AUTHORIZED_HOSTS or pass "
            "scan_config.authorized=true to confirm you have written permission to test it."
        ),
        "host": host,
    }


def test_is_allowed(test: dict, scan_config: dict | None = None) -> dict:
    """Apply non-destructive + human-approval guardrails to a single planned test.

    Returns {allowed: bool, reason: str}.
    """
    scan_config = scan_config or {}
    destructive = bool(test.get("destructive", False))

    if not destructive:
        return {"allowed": True, "reason": "Non-destructive test — permitted by default policy."}

    if not settings.destructive_testing:
        return {"allowed": False, "reason": "Destructive test blocked: destructive_testing disabled in config."}

    require_approval = scan_config.get("require_approval", settings.require_approval)
    if require_approval and not scan_config.get("approved"):
        return {"allowed": False, "reason": "Destructive test requires human approval (none recorded)."}

    return {"allowed": True, "reason": "Destructive test permitted (explicitly enabled and approved)."}
