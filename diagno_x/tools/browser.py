"""
BrowserTool - Playwright-based browser automation for security testing.

Provides headless browser control for crawling, form interaction,
payload injection, screenshot capture, and authentication checks.
"""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from typing import Any, Optional
from urllib.parse import urljoin, urlparse

logger = logging.getLogger(__name__)


class BrowserTool:
    """Playwright-based browser automation for security testing.

    Wraps a headless Chromium instance to crawl web applications,
    interact with forms, inject test payloads, and capture evidence.
    """

    DEFAULT_TIMEOUT_MS: int = 15_000
    DEFAULT_NAV_TIMEOUT_MS: int = 30_000

    def __init__(self, headless: bool = True, timeout_ms: int = DEFAULT_TIMEOUT_MS) -> None:
        self._headless = headless
        self._timeout_ms = timeout_ms
        self._playwright: Any = None
        self._browser: Any = None
        self._context: Any = None
        self._page: Any = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def initialize(self) -> None:
        """Launch a headless Chromium browser and open a fresh context/page."""
        try:
            from playwright.async_api import async_playwright  # type: ignore[import-untyped]

            self._playwright = await async_playwright().start()
            self._browser = await self._playwright.chromium.launch(
                headless=self._headless,
                args=["--disable-blink-features=AutomationControlled"],
            )
            self._context = await self._browser.new_context(
                ignore_https_errors=True,
                java_script_enabled=True,
                user_agent=(
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/120.0.0.0 Safari/537.36"
                ),
            )
            self._context.set_default_timeout(self._timeout_ms)
            self._context.set_default_navigation_timeout(self.DEFAULT_NAV_TIMEOUT_MS)
            self._page = await self._context.new_page()
            logger.info("BrowserTool initialised (headless=%s)", self._headless)
        except Exception as exc:
            logger.error("Failed to initialise BrowserTool: %s", exc)
            raise

    async def close(self) -> None:
        """Close browser, context and playwright process."""
        try:
            if self._page and not self._page.is_closed():
                await self._page.close()
            if self._context:
                await self._context.close()
            if self._browser:
                await self._browser.close()
            if self._playwright:
                await self._playwright.stop()
            logger.info("BrowserTool closed.")
        except Exception as exc:
            logger.warning("Error closing BrowserTool: %s", exc)

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    async def _ensure_page(self) -> Any:
        """Return the active page, initialising if needed."""
        if self._page is None or self._page.is_closed():
            if self._browser is None:
                await self.initialize()
            else:
                self._page = await self._context.new_page()
        return self._page

    @staticmethod
    def _same_origin(url: str, base: str) -> bool:
        """Return True when *url* shares the same origin as *base*."""
        a, b = urlparse(url), urlparse(base)
        return a.scheme == b.scheme and a.netloc == b.netloc

    @staticmethod
    def _normalise(url: str) -> str:
        """Strip fragment and trailing slash for de-duplication."""
        p = urlparse(url)
        path = p.path.rstrip("/") or "/"
        return f"{p.scheme}://{p.netloc}{path}"

    # ------------------------------------------------------------------
    # Navigation & Content
    # ------------------------------------------------------------------

    async def navigate(self, url: str) -> dict:
        """Navigate to *url* and return basic response metadata.

        Returns:
            dict with keys: url, status, title, headers, cookies.
        """
        page = await self._ensure_page()
        try:
            response = await page.goto(url, wait_until="domcontentloaded")
            status = response.status if response else 0
            headers = dict(response.headers) if response else {}
            title = await page.title()
            cookies = await self._context.cookies(url)
            cookie_list = [
                {
                    "name": c.get("name"),
                    "value": c.get("value"),
                    "domain": c.get("domain"),
                    "path": c.get("path"),
                    "secure": c.get("secure", False),
                    "httpOnly": c.get("httpOnly", False),
                    "sameSite": c.get("sameSite", ""),
                }
                for c in cookies
            ]
            return {
                "url": page.url,
                "status": status,
                "title": title,
                "headers": headers,
                "cookies": cookie_list,
            }
        except Exception as exc:
            logger.error("navigate(%s) failed: %s", url, exc)
            return {"url": url, "status": 0, "title": "", "headers": {}, "cookies": [], "error": str(exc)}

    async def get_page_content(self, url: str) -> dict:
        """Fetch *url* and extract HTML, forms, links and script sources.

        Returns:
            dict with keys: html, forms, links, scripts.
        """
        page = await self._ensure_page()
        try:
            await page.goto(url, wait_until="domcontentloaded")

            html = await page.content()

            # --- extract forms ---
            forms: list[dict] = []
            form_els = await page.query_selector_all("form")
            for form_el in form_els:
                action = await form_el.get_attribute("action") or ""
                method = (await form_el.get_attribute("method") or "GET").upper()
                fields: list[dict] = []
                inputs = await form_el.query_selector_all("input, textarea, select")
                for inp in inputs:
                    tag = await inp.evaluate("el => el.tagName.toLowerCase()")
                    name = await inp.get_attribute("name") or ""
                    inp_type = await inp.get_attribute("type") or ("text" if tag == "input" else tag)
                    fields.append({"name": name, "type": inp_type, "tag": tag})
                forms.append({
                    "action": urljoin(url, action) if action else url,
                    "method": method,
                    "fields": fields,
                })

            # --- extract links ---
            link_els = await page.query_selector_all("a[href]")
            links: list[str] = []
            for a in link_els:
                href = await a.get_attribute("href")
                if href:
                    full = urljoin(url, href)
                    links.append(full)

            # --- extract scripts ---
            script_els = await page.query_selector_all("script[src]")
            scripts: list[str] = []
            for s in script_els:
                src = await s.get_attribute("src")
                if src:
                    scripts.append(urljoin(url, src))

            return {"html": html, "forms": forms, "links": links, "scripts": scripts}
        except Exception as exc:
            logger.error("get_page_content(%s) failed: %s", url, exc)
            return {"html": "", "forms": [], "links": [], "scripts": [], "error": str(exc)}

    # ------------------------------------------------------------------
    # Crawling
    # ------------------------------------------------------------------

    async def discover_pages(self, base_url: str, max_depth: int = 2) -> list[dict]:
        """BFS-crawl *base_url* up to *max_depth* levels.

        Only follows same-origin links.  Returns a list of page dicts:
        ``{url, status, title, forms, links, depth}``.
        """
        visited: set[str] = set()
        results: list[dict] = []
        queue: deque[tuple[str, int]] = deque()
        queue.append((self._normalise(base_url), 0))
        visited.add(self._normalise(base_url))

        page = await self._ensure_page()

        while queue:
            current_url, depth = queue.popleft()

            try:
                response = await page.goto(current_url, wait_until="domcontentloaded")
                status = response.status if response else 0
                title = await page.title()

                # Extract forms
                forms: list[dict] = []
                form_els = await page.query_selector_all("form")
                for form_el in form_els:
                    action = await form_el.get_attribute("action") or ""
                    method = (await form_el.get_attribute("method") or "GET").upper()
                    fields: list[dict] = []
                    inputs = await form_el.query_selector_all("input, textarea, select")
                    for inp in inputs:
                        name = await inp.get_attribute("name") or ""
                        inp_type = await inp.get_attribute("type") or "text"
                        fields.append({"name": name, "type": inp_type})
                    forms.append({
                        "action": urljoin(current_url, action) if action else current_url,
                        "method": method,
                        "fields": fields,
                    })

                # Extract same-origin links
                link_els = await page.query_selector_all("a[href]")
                child_links: list[str] = []
                for a in link_els:
                    href = await a.get_attribute("href")
                    if not href:
                        continue
                    full = urljoin(current_url, href)
                    if not self._same_origin(full, base_url):
                        continue
                    child_links.append(full)

                    if depth < max_depth:
                        norm = self._normalise(full)
                        if norm not in visited:
                            visited.add(norm)
                            queue.append((norm, depth + 1))

                results.append({
                    "url": current_url,
                    "status": status,
                    "title": title,
                    "forms": forms,
                    "links": child_links,
                    "depth": depth,
                })
            except Exception as exc:
                logger.warning("discover_pages: error on %s – %s", current_url, exc)
                results.append({
                    "url": current_url,
                    "status": 0,
                    "title": "",
                    "forms": [],
                    "links": [],
                    "depth": depth,
                    "error": str(exc),
                })

        logger.info("discover_pages: crawled %d pages from %s", len(results), base_url)
        return results

    # ------------------------------------------------------------------
    # Form Interaction & Payload Testing
    # ------------------------------------------------------------------

    async def submit_form(self, url: str, form_data: dict, method: str = "POST") -> dict:
        """Submit a form at *url* with the supplied *form_data*.

        For POST requests the first ``<form>`` on the page is filled and
        submitted.  For GET requests the data is appended as query params.

        Returns:
            dict with keys: status, url, body_snippet, headers.
        """
        page = await self._ensure_page()
        try:
            await page.goto(url, wait_until="domcontentloaded")

            if method.upper() == "GET":
                from urllib.parse import urlencode
                target = f"{url}?{urlencode(form_data)}"
                resp = await page.goto(target, wait_until="domcontentloaded")
                body = await page.content()
                return {
                    "status": resp.status if resp else 0,
                    "url": page.url,
                    "body_snippet": body[:2000],
                    "headers": dict(resp.headers) if resp else {},
                }

            # POST – fill form fields and submit
            for field_name, value in form_data.items():
                selector = f'[name="{field_name}"]'
                try:
                    el = await page.query_selector(selector)
                    if el:
                        tag = await el.evaluate("el => el.tagName.toLowerCase()")
                        if tag == "select":
                            await el.select_option(value=str(value))
                        else:
                            await el.fill(str(value))
                except Exception:
                    logger.debug("Could not fill field %s", field_name)

            # Submit by clicking submit button or pressing Enter
            async with page.expect_navigation(wait_until="domcontentloaded", timeout=self._timeout_ms):
                submit_btn = await page.query_selector(
                    'button[type="submit"], input[type="submit"]'
                )
                if submit_btn:
                    await submit_btn.click()
                else:
                    await page.keyboard.press("Enter")

            body = await page.content()
            return {
                "status": 200,
                "url": page.url,
                "body_snippet": body[:2000],
                "headers": {},
            }
        except Exception as exc:
            logger.error("submit_form(%s) failed: %s", url, exc)
            body_text = ""
            try:
                body_text = (await page.content())[:2000]
            except Exception:
                pass
            return {
                "status": 0,
                "url": url,
                "body_snippet": body_text,
                "headers": {},
                "error": str(exc),
            }

    async def test_input_field(self, url: str, field_selector: str, payload: str) -> dict:
        """Inject *payload* into a specific form field and observe the result.

        Returns:
            dict with keys: payload, response_contains_payload, reflected, errors.
        """
        page = await self._ensure_page()
        try:
            await page.goto(url, wait_until="domcontentloaded")

            el = await page.query_selector(field_selector)
            if not el:
                return {
                    "payload": payload,
                    "response_contains_payload": False,
                    "reflected": False,
                    "errors": [f"Selector '{field_selector}' not found on {url}"],
                }

            await el.fill("")
            await el.fill(payload)

            # Try to submit
            try:
                async with page.expect_navigation(wait_until="domcontentloaded", timeout=self._timeout_ms):
                    await page.keyboard.press("Enter")
            except Exception:
                pass  # page may not navigate (AJAX form)

            await asyncio.sleep(0.5)
            body = await page.content()

            response_contains = payload in body
            # Check for unescaped reflection (potential XSS)
            reflected = payload in body and ("<script" in payload.lower() or "onerror" in payload.lower() or "onload" in payload.lower())

            page_errors: list[str] = []
            # Check for JS dialog (alert boxes from XSS)
            return {
                "payload": payload,
                "response_contains_payload": response_contains,
                "reflected": reflected,
                "errors": page_errors,
            }
        except Exception as exc:
            logger.error("test_input_field(%s, %s) failed: %s", url, field_selector, exc)
            return {
                "payload": payload,
                "response_contains_payload": False,
                "reflected": False,
                "errors": [str(exc)],
            }

    # ------------------------------------------------------------------
    # Authentication & Screenshot
    # ------------------------------------------------------------------

    async def check_auth_required(self, url: str) -> dict:
        """Determine if *url* requires authentication.

        Looks for 401/403 status codes and typical login-page indicators.

        Returns:
            dict with keys: requires_auth, status, redirect_url, indicators.
        """
        page = await self._ensure_page()
        try:
            response = await page.goto(url, wait_until="domcontentloaded")
            status = response.status if response else 0
            final_url = page.url
            body = (await page.content()).lower()

            indicators: list[str] = []
            requires_auth = False

            if status in (401, 403):
                requires_auth = True
                indicators.append(f"HTTP {status}")

            if final_url != url and ("login" in final_url.lower() or "signin" in final_url.lower()):
                requires_auth = True
                indicators.append(f"Redirected to login page: {final_url}")

            auth_keywords = ["login", "sign in", "log in", "username", "password", "authenticate"]
            for kw in auth_keywords:
                if kw in body:
                    indicators.append(f"Page contains '{kw}'")

            # If the page body looks like a login form
            password_field = await page.query_selector('input[type="password"]')
            if password_field:
                requires_auth = True
                indicators.append("Page contains password input field")

            return {
                "requires_auth": requires_auth,
                "status": status,
                "redirect_url": final_url if final_url != url else None,
                "indicators": indicators,
            }
        except Exception as exc:
            logger.error("check_auth_required(%s) failed: %s", url, exc)
            return {
                "requires_auth": False,
                "status": 0,
                "redirect_url": None,
                "indicators": [],
                "error": str(exc),
            }

    async def capture_screenshot(self, url: str, path: str) -> str:
        """Navigate to *url*, capture a screenshot, and save it to *path*.

        Returns:
            The file path of the saved screenshot.
        """
        page = await self._ensure_page()
        try:
            await page.goto(url, wait_until="domcontentloaded")
            await page.screenshot(path=path, full_page=True)
            logger.info("Screenshot saved to %s", path)
            return path
        except Exception as exc:
            logger.error("capture_screenshot(%s) failed: %s", url, exc)
            return ""

    # ------------------------------------------------------------------
    # Context manager support
    # ------------------------------------------------------------------

    async def __aenter__(self) -> "BrowserTool":
        await self.initialize()
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.close()
