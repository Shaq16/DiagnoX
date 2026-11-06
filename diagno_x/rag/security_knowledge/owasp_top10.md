# OWASP Top 10 Security Reference (2021)

The Open Web Application Security Project (OWASP) Top 10 provides the industry standard baseline for critical web application security risks. DiagnoX leverages this knowledge to form testing hypotheses, guide tool invocation, and verify security posture.

## A01:2021 – Broken Access Control
Applications often fail to properly enforce access limitations between tenants or roles. Insecure Direct Object References (IDOR), unauthorized parameter manipulation, and missing function-level access control enable unauthenticated or low-privilege actors to read, modify, or delete sensitive objects belonging to others. Testing requires manipulating identifier parameters (`/api/notes/2` vs `/api/notes/1`) and accessing administrative endpoints directly (`/admin`).

## A02:2021 – Cryptographic Failures
Exposure of sensitive data (passwords in cleartext, unencrypted traffic, default secret keys, weak hashing like MD5). Testing focuses on sniffing insecure cookies (missing `Secure` attribute), analyzing API responses for leaked passwords or tokens, and reviewing cryptographic keys in source code.

## A03:2021 – Injection
Untrusted input passed directly into interpreters without parameterization or escaping. SQL injection enables attackers to bypass login screens (`' OR 1=1--`), dump database tables, or execute arbitrary queries. Command injection and Reflected/Stored Cross-Site Scripting (XSS) allow script execution in victims' browsers. Testing requires injecting boundary break characters (`'`, `"`, `<script>`, `{{7*7}}`) and observing parser reactions.

## A04:2021 – Insecure Design
Architectural flaws such as missing rate limits, lack of business-logic verification, or improper trust assumptions. Testing involves brute-forcing authentication routes and testing unrestricted batch operations.

## A05:2021 – Security Misconfiguration
Default configurations, unnecessary features enabled, debug endpoints left open (`/debug`, `/console`), verbose error pages disclosing system paths and stack traces, and absent HTTP security headers (`Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options`). Testing scans headers, probes standard debug routes, and generates intentional 404/500 errors.

## A06:2021 – Vulnerable and Outdated Components
Applications utilizing packages with known CVEs or unmaintained dependencies. Testing analyzes header banners (`Server: Werkzeug/2.0.1`) and static dependency manifests (`requirements.txt`, `package.json`).

## A07:2021 – Identification and Authentication Failures
Weak password enforcement, lack of multi-factor authentication, predictable session identifiers, failure to invalidate sessions upon logout, and vulnerability to credential stuffing. Testing attempts standard default credentials (`admin:admin`, `admin:admin123`) and assesses session cookie entropy.

## A08:2021 – Software and Data Integrity Failures
Insecure deserialization (e.g., Python `pickle`, Java deserialization) and unverified software updates. Testing targets serialized payloads in cookies or request bodies.

## A09:2021 – Security Logging and Monitoring Failures
Insufficient audit logging, enabling breaches to remain undetected. Verification reviews if failed login bursts trigger security alerts.

## A10:2021 – Server-Side Request Forgery (SSRF)
Fetching remote resources without validating user-supplied URLs, potentially reaching cloud metadata (`http://169.254.169.254/`) or internal microservices. Testing injects loopback and private IP endpoints into URL fields.

