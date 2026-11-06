# Security Misconfiguration Guide

Security misconfigurations are the most common vulnerabilities across enterprise and cloud architectures. They occur when security controls are inaccurately configured, left at default values, or completely missing.

## 1. Missing HTTP Security Headers
Modern web browsers enforce defense-in-depth security policies dictated by HTTP response headers. The absence of these headers leaves users vulnerable to framing, MIME sniffing, and cross-site scripting.

### Crucial Headers & Standards:
- `Content-Security-Policy` (CSP): Restricts origins from which scripts, styles, and media can execute. Defends against XSS and data exfiltration.
- `Strict-Transport-Security` (HSTS): Enforces that all future connections to the domain must occur over HTTPS.
- `X-Frame-Options` (`DENY` or `SAMEORIGIN`): Prevents the web page from being rendered inside an `<iframe>`, preventing Clickjacking attacks.
- `X-Content-Type-Options` (`nosniff`): Instructs browsers not to sniff MIME types, mitigating drive-by script execution from uploaded media.
- `Referrer-Policy` (`no-referrer` or `strict-origin-when-cross-origin`): Controls what information is sent in the `Referer` header to external destinations.

### Scoring Metric:
- 0/5 headers present: High misconfiguration risk (Score 0)
- 1-2 headers present: Medium risk (Score 20-40)
- 3-4 headers present: Low risk (Score 60-80)
- 5/5 headers present: Hardened (Score 100)

## 2. Directory Listing
Web server engines (Apache, Nginx, IIS) with directory browsing enabled will automatically generate an index page containing all file paths if no index file (`index.html`) is present.
- Enables enumeration of source code backups, uploads, and private data.
- Detectable via `Index of /` in the response HTML.

## 3. Dangerous HTTP Methods
Certain HTTP methods (`PUT`, `DELETE`, `TRACE`) should be disabled on standard web endpoints unless explicitly required.
- `TRACE` facilitates Cross-Site Tracing (XST) by reflecting back request headers including credentials.
- `PUT` may allow unauthenticated file uploads if authorization checks are absent.

## 4. Remediation Recommendations
- Configure reverse proxies (Nginx/Cloudflare) or application middleware to inject standard security headers on every response.
- Explicitly disable directory listing in web server configurations (`Options -Indexes` in Apache, `autoindex off;` in Nginx).
- Restrict permitted HTTP methods in application routing to only those required (`GET`, `POST`, `OPTIONS`).

