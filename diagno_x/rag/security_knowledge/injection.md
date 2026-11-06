# SQL Injection and Unsafe Input Handling Guide

Injection flaws occur when untrusted data is sent to an interpreter as part of a command or query. The attacker's hostile data tricks the interpreter into executing unintended commands or accessing unauthorized data.

## 1. SQL Injection (SQLi)
SQL injection occurs when user-supplied parameters are concatenated directly into SQL queries rather than being bound as typed parameters.

### Injection Contexts:
- **Search and Filter queries:** `SELECT * FROM items WHERE name LIKE '%` + input + `%'`
- **Authentication bypass:** `SELECT * FROM users WHERE username = '` + user + `' AND password = '` + pass + `'`
- **Numeric IDs:** `SELECT * FROM orders WHERE id = ` + input

### Testing Payloads and Detection:
1. **Syntax Break Characters:**
   - Single quote `'`
   - Double quote `"`
   - Comment sequences: `--`, `/* ... */`, `#`
2. **Boolean-Based Exploitation:**
   - `' OR '1'='1`
   - `' OR 1=1--`
   - `" OR ""="`
   - `admin'--`
3. **Detection Indicators:**
   - **Error-Based:** Response body includes database error strings such as:
     - `sqlite3.OperationalError`
     - `syntax error near`
     - `Unclosed quotation mark`
     - `ODBC SQL Server Driver`
   - **Behavioral / Data Reflection:** The response returns all database rows instead of a filtered list, or authentication succeeds without knowing the password.

## 2. Cross-Site Scripting (Reflected XSS)
Occurs when an application receives user input in an HTTP request and includes that data within the immediate response without adequate validation or HTML encoding.

### Common Vectors:
- Search terms reflected in results page: `<h1>Results for: <script>alert(1)</script></h1>`
- User greeting in profile: `Welcome, <img src=x onerror=alert(1)>`

### Detection Approach:
1. Submit unique canary payloads: `diagnox_xss_<img src=x onerror=console.log(1)>`.
2. Inspect response HTML to check if characters `<` and `>` are reflected without HTML entity encoding (`&lt;` and `&gt;`).

## 3. Remediation Recommendations
- **SQLi:** Use parameterized queries or prepared statements across all queries. Never construct SQL statements via string concatenation, `%` formatting, or f-strings.
  - Vulnerable: `cursor.execute(f"SELECT * FROM users WHERE name='{name}'")`
  - Remediated: `cursor.execute("SELECT * FROM users WHERE name = ?", (name,))`
- **XSS:** Use contextual auto-escaping templating engines (Jinja2 `render_template` instead of `render_template_string` with f-string interpolation) and enforce a strict Content Security Policy (CSP).

