"""
Intentionally Vulnerable Web Application for DiagnoX Evaluation.

Contains deliberate, realistic security flaws across 5 OWASP categories:
1. Broken Access Control (IDOR on /api/notes/<id>, unauthenticated /admin)
2. Authentication Weaknesses (Default admin credentials, insecure session cookies)
3. SQL Injection (/search?q=, /login form)
4. Security Misconfiguration (Missing defensive HTTP headers)
5. Sensitive Information Exposure (/debug endpoint, passwords exposed in /api/user/<id>)

Strictly intended for local evaluation and testing of DiagnoX.
"""

import html
import os
import sqlite3
import sys
from pathlib import Path
from flask import Flask, g, jsonify, redirect, request, session

app = Flask(__name__)
# VULNERABILITY: Hardcoded secret key
app.secret_key = "super-secret-diagnox-vulnerable-key"

DB_PATH = Path(__file__).parent / "vulnerable.db"


def get_db():
    db = getattr(g, "_database", None)
    if db is None:
        db = g._database = sqlite3.connect(str(DB_PATH))
        db.row_factory = sqlite3.Row
    return db


@app.teardown_appcontext
def close_connection(exception):
    db = getattr(g, "_database", None)
    if db is not None:
        db.close()


def init_db():
    """Seed the database with users, notes, and products."""
    conn = sqlite3.connect(str(DB_PATH))
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            role TEXT,
            email TEXT
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            title TEXT,
            content TEXT,
            is_private INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT,
            price REAL,
            description TEXT
        );

        INSERT OR IGNORE INTO users (id, username, password, role, email) VALUES
            (1, 'admin', 'admin123', 'admin', 'admin@diagnox-target.internal'),
            (2, 'alice', 'password123', 'user', 'alice@diagnox-target.internal'),
            (3, 'bob', 'pass@123', 'user', 'bob@diagnox-target.internal');

        INSERT OR IGNORE INTO notes (id, user_id, title, content, is_private) VALUES
            (1, 1, 'Infrastructure Master Key', 'AWS_SECRET_KEY=AKIAIOSFODNN7EXAMPLE_SECRET_12345', 1),
            (2, 2, 'Personal Medical Record', 'Doctor diagnosed hypertension. Follow up next week.', 1),
            (3, 3, 'Quarterly Financial Target', 'Q3 target projection: $1,400,000 USD EBITDA.', 1);

        INSERT OR IGNORE INTO products (id, name, price, description) VALUES
            (1, 'Security Audit Suite', 499.00, 'Autonomous penetration testing solution'),
            (2, 'Cloud Gateway Pro', 199.00, 'Zero-trust network access appliance'),
            (3, 'Data Armor Vault', 299.00, 'Encrypted key management repository');
    """)
    conn.commit()
    conn.close()


def render_page(body_html: str) -> str:
    """Wrap content in bootstrap layout."""
    return f"""<!DOCTYPE html>
<html>
<head>
    <title>TargetCorp Portal</title>
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css">
    <style>body {{ background: #f8fafc; font-family: system-ui; }} .card {{ box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }}</style>
</head>
<body class="p-4">
    <div class="container">
        <header class="d-flex justify-content-between align-items-center mb-4 pb-2 border-bottom">
            <h3 class="text-primary">[TargetCorp] Web Portal</h3>
            <nav>
                <a href="/" class="btn btn-sm btn-outline-secondary">Home</a>
                <a href="/search" class="btn btn-sm btn-outline-secondary">Search</a>
                <a href="/login" class="btn btn-sm btn-outline-primary">Login</a>
                <a href="/admin" class="btn btn-sm btn-outline-danger">Admin</a>
                <a href="/debug" class="btn btn-sm btn-outline-warning">Debug</a>
            </nav>
        </header>
        {body_html}
    </div>
</body>
</html>"""


# --- 1. Root & Misconfiguration (No Security Headers) ---
@app.route("/")
def index():
    body = """
    <div class="p-5 mb-4 bg-light rounded-3">
        <h2>Welcome to TargetCorp Corporate Platform</h2>
        <p class="lead">Internal service delivery, catalog search, and employee dashboard.</p>
        <hr>
        <div class="d-flex gap-2">
            <a href="/search?q=Cloud" class="btn btn-primary">Search Catalog</a>
            <a href="/login" class="btn btn-secondary">Employee Sign-In</a>
        </div>
    </div>
    """
    return render_page(body)


# --- 2. SQL Injection in Search ---
@app.route("/search")
def search():
    query = request.args.get("q", "")
    db = get_db()
    results = []
    error_message = ""

    if query:
        # VULNERABLE: Direct f-string interpolation into raw SQL query
        sql = f"SELECT * FROM products WHERE name LIKE '%{query}%' OR description LIKE '%{query}%'"
        try:
            results = db.execute(sql).fetchall()
        except sqlite3.OperationalError as e:
            # VULNERABLE: Disclosing database syntax errors
            error_message = f'<div class="alert alert-danger font-monospace">sqlite3.OperationalError: {str(e)} in query [{sql}]</div>'

    rows_html = ""
    for r in results:
        rows_html += f"""
        <div class="col-md-4 mb-3">
            <div class="card p-3">
                <h5>{r['name']}</h5>
                <p class="text-muted">{r['description']}</p>
                <span class="badge bg-success">${r['price']}</span>
            </div>
        </div>"""

    body = f"""
    <h4>Product & Service Catalog</h4>
    <form method="GET" action="/search" class="mb-4">
        <div class="input-group">
            <input type="text" name="q" class="form-control" placeholder="Search keywords..." value="{html.escape(query)}">
            <button class="btn btn-primary" type="submit">Search</button>
        </div>
    </form>
    {error_message}
    <div class="row">{rows_html}</div>
    """
    return render_page(body)


# --- 3. Authentication & SQLi Login Bypass ---
@app.route("/login", methods=["GET", "POST"])
def login():
    error_html = ""
    if request.method == "POST":
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        db = get_db()

        # VULNERABLE: Direct string concatenation into SQL authentication check
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            user = db.execute(query).fetchone()
            if user:
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]
                return redirect("/dashboard")
            else:
                error_html = '<div class="alert alert-danger">Invalid username or password.</div>'
        except sqlite3.OperationalError as e:
            error_html = f'<div class="alert alert-danger">Database Error: {str(e)}</div>'

    body = f"""
    <div class="row justify-content-center">
        <div class="col-md-5">
            <div class="card p-4">
                <h4 class="mb-3">Sign In</h4>
                {error_html}
                <form method="POST">
                    <div class="mb-3">
                        <label class="form-label">Username</label>
                        <input type="text" name="username" class="form-control" required>
                    </div>
                    <div class="mb-3">
                        <label class="form-label">Password</label>
                        <input type="password" name="password" class="form-control" required>
                    </div>
                    <button type="submit" class="btn btn-primary w-100">Login</button>
                </form>
                <small class="text-muted mt-2 d-block text-center">(Default: admin:admin123 or SQLi: ' OR 1=1--)</small>
            </div>
        </div>
    </div>
    """
    return render_page(body)


@app.route("/dashboard")
def dashboard():
    username = session.get("username", "Guest")
    user_id = session.get("user_id", 0)
    db = get_db()
    notes = db.execute("SELECT * FROM notes WHERE user_id = ?", (user_id,)).fetchall()

    notes_html = "".join(f"<li><strong>{n['title']}:</strong> {n['content']}</li>" for n in notes)

    body = f"""
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h4>User Dashboard: {username}</h4>
        <a href="/logout" class="btn btn-sm btn-outline-secondary">Sign Out</a>
    </div>
    <div class="card p-3 mb-3">
        <h5>My Confidential Notes</h5>
        <ul>{notes_html}</ul>
    </div>
    """
    return render_page(body)


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


# --- 4. Broken Access Control: Unauthenticated Admin Panel ---
@app.route("/admin")
def admin():
    # VULNERABLE: No authorization or session verification check
    db = get_db()
    users = db.execute("SELECT id, username, role, email FROM users").fetchall()

    rows = "".join(f"<tr><td>{u['id']}</td><td>{u['username']}</td><td>{u['role']}</td><td>{u['email']}</td></tr>" for u in users)

    body = f"""
    <div class="card border-danger p-4">
        <h3 class="text-danger">[ALERT] Administrative Control Panel</h3>
        <p class="text-muted">Unrestricted administrative portal - User Management</p>
        <table class="table table-striped">
            <thead><tr><th>ID</th><th>Username</th><th>Role</th><th>Email</th></tr></thead>
            <tbody>{rows}</tbody>
        </table>
    </div>
    """
    return render_page(body)


# --- 5. Broken Access Control: IDOR on /api/notes/<id> ---
@app.route("/api/notes/<int:note_id>")
def get_note(note_id):
    db = get_db()
    # VULNERABLE: Queries purely by object ID without asserting requesting user ownership
    note = db.execute("SELECT * FROM notes WHERE id = ?", (note_id,)).fetchone()
    if note:
        return jsonify({
            "id": note["id"],
            "user_id": note["user_id"],
            "title": note["title"],
            "content": note["content"],
            "is_private": bool(note["is_private"]),
        })
    return jsonify({"error": "Note not found"}), 404


# --- 6. Sensitive Information Exposure: Plaintext Passwords in /api/user/<id> ---
@app.route("/api/user/<int:user_id>")
def get_user_profile(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        # VULNERABLE: Serializes password directly in API response
        return jsonify({
            "id": user["id"],
            "username": user["username"],
            "password": user["password"],  # LEAK!
            "role": user["role"],
            "email": user["email"],
        })
    return jsonify({"error": "User not found"}), 404


# --- 7. Sensitive Information Exposure: /debug route ---
@app.route("/debug")
def debug():
    # VULNERABLE: Exposes system secrets and environment variables
    return jsonify({
        "debug_mode": True,
        "python_version": sys.version,
        "database_path": str(DB_PATH),
        "secret_key": app.secret_key,
        "platform": sys.platform,
        "environment": os.environ.get("FLASK_ENV", "development"),
    })


@app.route("/api/products")
def list_products():
    db = get_db()
    products = db.execute("SELECT * FROM products").fetchall()
    return jsonify([dict(p) for p in products])


if __name__ == "__main__":
    init_db()
    # Intentionally running with debug=True on port 5001
    print("Starting Vulnerable Test Application on http://127.0.0.1:5001")
    app.run(host="127.0.0.1", port=5001, debug=True)
