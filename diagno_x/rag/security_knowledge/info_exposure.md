# Sensitive Information Exposure Guide

Information exposure occurs when an application discloses sensitive data—such as credentials, API keys, system architecture, internal IPs, or stack traces—to unintended recipients. Attackers weaponize leaked metadata to pivot into deeper attack paths.

## 1. Exposed Debug Endpoints and Framework Consoles
Development frameworks (Flask, Django, Express, Spring Boot Actuator) include diagnostic endpoints designed strictly for local development. Leaving these accessible in staging or production exposes internal state.

### High-Risk Paths:
- `/debug`
- `/console` (Werkzeug interactive debugger)
- `/actuator` or `/actuator/env`
- `/phpinfo.php`
- `/server-status`

### Detection & Risk:
- If a route returns server environment variables, secret keys, or allows interactive code execution, this represents an immediate **CRITICAL** vulnerability.

## 2. Verbose Error Pages & Unhandled Exceptions
When an application encounters an unhandled exception (e.g., database connection error, cast failure), standard development servers output detailed traceback dumps.

### Exposed Details Include:
- Full file system paths (`/var/www/app/routes.py`, `C:\app\views.py`)
- Python or runtime version numbers
- Database schema names and partial queries
- Local variable values during failure

### Remediation:
- Set `debug=False` in production runtime environments.
- Implement global error handlers returning generic error messages (e.g., standard HTTP 500 JSON without stack trace).

## 3. Leaked Credentials in Responses
REST APIs that serialize database models often inadvertently serialize internal columns such as `password_hash`, `salt`, `api_token`, or `ssn` in general user responses.

### Testing Approach:
- Inspect JSON keys in responses for: `password`, `hash`, `token`, `secret`, `credit_card`.
- If an endpoint like `/api/user/1` returns the user's password (plaintext or hash) to an unauthenticated requester, flag as **CRITICAL**.

## 4. Exposed Version Banners & Backup Files
- HTTP response headers containing explicit version information (`Server: Apache/2.4.41`, `X-Powered-By: PHP/7.4.3`) allow automated tools to look up known CVEs.
- Backup files (`.bak`, `.old`, `~`, `.swp`, `database.sqlite`) inadvertently served over HTTP give attackers complete source code access.

