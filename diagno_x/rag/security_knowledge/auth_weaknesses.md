# Authentication and Session Weaknesses Guide

Authentication mechanisms establish the identity of actors interacting with a web application. Failures in authentication and session management allow attackers to hijack accounts, impersonate administrators, and compromise data.

## 1. Default and Weak Credentials
Many administrative interfaces and developer portals are deployed with default or weak credentials that are never altered.

### Common Targets & Payloads:
- Targets: `/login`, `/admin/login`, `/signin`, `/api/auth`
- Common defaults:
  - `admin` : `admin`
  - `admin` : `admin123`
  - `admin` : `password`
  - `user1` : `password`
  - `test` : `test`

### Testing Approach:
1. Identify login endpoints using HTML form analysis or API discovery.
2. Submit structured POST requests with known default combinations.
3. Observe if response sets a session token or redirects (302/303) into privileged dashboards.
4. Mark verified default credentials as **CRITICAL**.

## 2. Insecure Session Token Attributes
Session cookies authenticate subsequent requests and must be defended against network interception and client-side exfiltration.

### Critical Flags:
- `HttpOnly`: Mitigates XSS-based session theft by preventing JavaScript from accessing `document.cookie`.
- `Secure`: Ensures session tokens are strictly transmitted over TLS (HTTPS), stopping plaintext traffic sniffing.
- `SameSite` (`Strict` or `Lax`): Restricts whether cookies are dispatched with cross-site requests, mitigating Cross-Site Request Forgery (CSRF).

### Testing Methodology:
1. Perform authentication or access session-initiating endpoints.
2. Read the `Set-Cookie` HTTP header.
3. Evaluate the presence of `HttpOnly; Secure; SameSite=Lax`.
4. If missing, flag as **MEDIUM** severity session misconfiguration.

## 3. Session Fixation and Missing Expiration
- Failure to issue a new session token upon successful login allows attackers who fixed an identifier to retain access.
- Inactive sessions remaining valid indefinitely increases the exposure window of stolen credentials.

## 4. Remediation Recommendations
- Hash all passwords with modern adaptive hashing algorithms: bcrypt, Argon2, or PBKDF2 with sufficient salt and work factor.
- Always apply `HttpOnly; Secure; SameSite=Strict` flags to sensitive cookies.
- Invalidate old session identifiers on the server upon both login and logout (`session.clear()`).
- Implement account lockout or exponential backoff after multiple failed login attempts.

