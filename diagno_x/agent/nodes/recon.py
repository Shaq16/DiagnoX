"""
Reconnaissance Node for DiagnoX LangGraph agent.

Discovers endpoints, forms, API routes, and detects the application technology stack.
Supports both local testbeds and arbitrary live hosted web applications (crawls DOM and links).
Integrates static code analysis if source code is provided.
"""

import logging
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

from diagno_x.agent.safety import check_authorization
from diagno_x.agent.state import AgentState
from diagno_x.tools.code_scanner import CodeScanner
from diagno_x.tools.http_client import HTTPClientTool

logger = logging.getLogger("diagno_x.agent.nodes.recon")


async def recon_node(state: AgentState) -> dict[str, Any]:
    """Execute target reconnaissance and attack surface discovery on local or live hosted URLs."""
    scan_id = state["scan_id"]
    target_url = state["target_url"].strip()
    source_code_path = state.get("source_code_path")
    scan_config = state.get("scan_config", {})
    trace = list(state.get("trace", []))

    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    parsed_target = urlparse(target_url)
    target_netloc = parsed_target.netloc

    # --- Guardrail: authorization gate (enforced, not just documented) ---
    auth = check_authorization(target_url, scan_config)
    trace.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "recon",
        "action": "authorization_check",
        "input_summary": f"Target host: {auth['host']}",
        "output_summary": f"authorized={auth['authorized']}",
        "decision": auth["reason"],
    })
    if not auth["authorized"]:
        logger.warning(f"[{scan_id}] Authorization denied for {target_url}: {auth['reason']}")
        return {
            "discovered_pages": [], "discovered_apis": [], "discovered_forms": [],
            "tech_stack": {}, "attack_surface": [], "current_plan": [],
            "should_continue": False, "current_phase": "reporting",
            "errors": list(state.get("errors", [])) + [f"Authorization denied: {auth['reason']}"],
            "trace": trace,
        }

    logger.info(f"[{scan_id}] Starting Reconnaissance on target: {target_url}")

    http_client = HTTPClientTool()

    discovered_pages: list[dict[str, Any]] = []
    discovered_apis: list[dict[str, Any]] = []
    discovered_forms: list[dict[str, Any]] = []
    visited_urls: set[str] = set()
    tech_stack = {"server": "Unknown", "framework": "Unknown", "headers": {}}

    try:
        # 1. Probe base URL
        base_resp = await http_client.get(target_url)
        headers = base_resp.get("headers", {})
        server_banner = headers.get("server", "Unknown")
        tech_stack["headers"] = {k: v for k, v in headers.items() if k.lower() in ("server", "x-powered-by", "content-type", "via")}
        tech_stack["server"] = server_banner

        # Heuristic framework detection
        body_sample = base_resp.get("body", "").lower()
        if "flask" in server_banner.lower() or "werkzeug" in server_banner.lower():
            tech_stack["framework"] = "Flask / Python"
        elif "express" in server_banner.lower() or "node" in server_banner.lower():
            tech_stack["framework"] = "Express.js / Node"
        elif "django" in body_sample:
            tech_stack["framework"] = "Django / Python"
        elif "next" in body_sample or "nextjs" in body_sample:
            tech_stack["framework"] = "Next.js / React"
        elif "spring" in server_banner.lower():
            tech_stack["framework"] = "Spring Boot / Java"

        visited_urls.add(target_url)
        base_body = base_resp.get("body", "")

        discovered_pages.append({
            "url": target_url,
            "status": base_resp.get("status", 0),
            "title": "Home / Root",
            "has_form": "<form" in base_body.lower(),
            "length": len(base_body),
        })

        # 2. Dynamic DOM link and form spidering for any live hosted web app
        candidate_urls: list[str] = []
        if base_body:
            try:
                soup = BeautifulSoup(base_body, "html.parser")

                # Extract forms
                for form in soup.find_all("form"):
                    action = form.get("action") or ""
                    method = form.get("method", "GET").upper()
                    full_action_url = urljoin(target_url, action)

                    # Extract input field names
                    inputs = [i.get("name") for i in form.find_all(["input", "textarea", "select"]) if i.get("name")]

                    discovered_forms.append({
                        "url": full_action_url,
                        "action": action,
                        "method": method,
                        "fields": inputs,
                    })
                    candidate_urls.append(full_action_url)

                # Extract anchor links on same domain
                for a in soup.find_all("a", href=True):
                    href = a["href"].strip()
                    if not href or href.startswith(("#", "javascript:", "mailto:", "tel:")):
                        continue
                    full_href = urljoin(target_url, href)
                    parsed_href = urlparse(full_href)

                    # Restrict crawl to same host/domain
                    if parsed_href.netloc == target_netloc:
                        candidate_urls.append(full_href)

                # Extract script tags / API paths
                for script in soup.find_all("script", src=True):
                    src = script["src"].strip()
                    full_src = urljoin(target_url, src)
                    if urlparse(full_src).netloc == target_netloc:
                        candidate_urls.append(full_src)

            except Exception as parse_err:
                logger.debug(f"HTML parsing notice: {parse_err}")

        # 3. Add standard security and API route candidates
        common_paths = [
            "/login",
            "/admin",
            "/search",
            "/api",
            "/api/v1",
            "/api/users",
            "/api/products",
            "/api/notes/1",
            "/api/user/1",
            "/profile",
            "/dashboard",
            "/debug",
            "/status",
            "/health",
            "/docs",
            "/openapi.json",
            "/swagger.json",
        ]
        for p in common_paths:
            candidate_urls.append(urljoin(target_url, p))

        # 4. Probe discovered candidates (deduplicated)
        unique_candidates = list(dict.fromkeys(candidate_urls))
        for url in unique_candidates[:25]:  # Bounded discovery check
            if url in visited_urls:
                continue
            visited_urls.add(url)

            try:
                resp = await http_client.get(url)
                status = resp.get("status", 0)
                body = resp.get("body", "")

                if status in (200, 201, 301, 302, 401, 403, 500):
                    is_api = "application/json" in resp.get("headers", {}).get("content-type", "").lower() or "/api" in url
                    if is_api:
                        discovered_apis.append({
                            "endpoint": url,
                            "method": "GET",
                            "status": status,
                        })
                    else:
                        has_form = "<form" in body.lower()
                        discovered_pages.append({
                            "url": url,
                            "status": status,
                            "has_form": has_form,
                            "length": len(body),
                        })
                        if has_form and not any(f["url"] == url for f in discovered_forms):
                            discovered_forms.append({
                                "url": url,
                                "action": urlparse(url).path,
                                "method": "POST" if 'method="post"' in body.lower() else "GET",
                                "fields": re.findall(r'name=["\']([^"\']+)["\']', body)[:5],
                            })
            except Exception:
                continue

        # 4b. Playwright browser pass: render the root page with a real browser
        #     to capture JS-injected forms/links the static HTTPX+BS4 crawl can
        #     miss. Degrades gracefully if the browser is unavailable.
        try:
            from diagno_x.tools.browser import BrowserTool

            async with BrowserTool(headless=True) as browser:
                rendered = await browser.get_page_content(target_url)
            browser_used = not rendered.get("error")
            new_forms = 0
            for form in rendered.get("forms", []):
                action = form.get("action") or target_url
                if action not in {f.get("action") for f in discovered_forms}:
                    discovered_forms.append({
                        "url": target_url, "action": action,
                        "method": form.get("method", "GET"),
                        "fields": [fld.get("name") for fld in form.get("fields", [])],
                    })
                    new_forms += 1
            new_links = 0
            for link in rendered.get("links", []):
                if urlparse(link).netloc == target_netloc and link not in visited_urls:
                    visited_urls.add(link)
                    discovered_pages.append({"url": link, "status": 0, "title": "", "forms": [], "links": []})
                    new_links += 1
            trace.append({
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "node": "recon",
                "action": "tool_call_playwright_render",
                "input_summary": f"Headless Chromium render of {target_url}",
                "output_summary": (
                    f"Rendered DOM: +{new_forms} forms, +{new_links} links beyond static crawl."
                    if browser_used else "Browser unavailable; relied on HTTPX+BS4 static crawl."
                ),
                "decision": "Merged browser-rendered DOM into reconnaissance surface.",
            })
        except Exception as e:
            logger.info(f"[{scan_id}] Playwright pass skipped ({e}); using static HTTPX crawl.")

        # 5. Optional Static Code Analysis if repository path supplied
        if source_code_path:
            scanner = CodeScanner(source_code_path)
            code_findings = scanner.run_full_scan()
            tech_stack["source_analysis"] = code_findings

    except Exception as e:
        logger.error(f"Reconnaissance error: {e}")
        state["errors"].append(f"Recon error: {str(e)}")
    finally:
        await http_client.close()

    trace.append({
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "node": "recon",
        "action": "discover_endpoints",
        "input_summary": f"Target: {target_url}",
        "output_summary": f"Discovered {len(discovered_pages)} pages, {len(discovered_apis)} API endpoints, {len(discovered_forms)} forms. Tech: {tech_stack.get('framework')}",
        "decision": "Proceed to attack surface mapping.",
    })

    return {
        "discovered_pages": discovered_pages,
        "discovered_apis": discovered_apis,
        "discovered_forms": discovered_forms,
        "tech_stack": tech_stack,
        "current_phase": "mapping",
        "trace": trace,
    }
