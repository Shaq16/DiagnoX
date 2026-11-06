# Broken Access Control and IDOR Testing Guide

Broken Access Control stands as the #1 vulnerability on the OWASP Top 10. It occurs when authorization boundaries between users, tenants, or roles are insufficiently enforced by the application logic.

## 1. Insecure Direct Object References (IDOR)
IDOR occurs when an application uses user-supplied input to access an object directly in database queries without verifying that the requesting user has permission to access that specific entity.

### Detection Pattern:
- Look for numeric or predictable resource IDs in URL paths or query parameters:
  - `GET /api/notes/2`
  - `GET /api/user/5`
  - `POST /documents/download?doc_id=104`
- If User A creates a resource with ID 2, and User B can access or manipulate ID 1 simply by swapping the integer parameter, the application suffers from IDOR.

### Verification Methodology:
1. Identify resource-identifying parameters.
2. Probe adjacent numeric identifiers (`id - 1`, `id + 1`, `1`, `0`).
3. Check HTTP response codes (200 OK vs 403 Forbidden).
4. Verify whether private user data (names, secret notes, emails) belonging to other identities is returned.
5. If the endpoint returns private record content belonging to another identity, mark finding as **CRITICAL** / **HIGH**.

## 2. Horizontal vs. Vertical Privilege Escalation
- **Horizontal Escalation:** User A accessing another standard user's data (e.g., viewing user B's medical records or notes).
- **Vertical Escalation:** Standard user or unauthenticated guest accessing an administrative function (e.g., navigating directly to `/admin` or `/api/admin/users` without administrative privileges).

### Testing Steps:
1. Make an unauthenticated GET request to administrative routes: `/admin`, `/dashboard/admin`, `/api/v1/users`.
2. Inspect the response body. If the application serves administrative UI or returns database user lists rather than redirecting to `/login` with 302 or returning 401/403, flag **Missing Function-Level Access Control**.
3. Inspect whether HTTP verbs (e.g. `POST` instead of `GET`) bypass authorization filters.

## 3. Remediation Recommendations
- Implement role-based and attribute-based access control (RBAC/ABAC) on every server-side controller.
- Use session user identity (`session['user_id']`) to filter queries rather than trusting user-provided URL parameters:
  - Vulnerable: `SELECT * FROM notes WHERE id = ?`
  - Remediated: `SELECT * FROM notes WHERE id = ? AND user_id = ?`
- Employ randomized, non-enumerable UUIDv4 identifiers instead of sequential auto-incrementing integers.

