"""
Hardened Secure Web Application for DiagnoX Evaluation.

Implements all security mitigations:
- Parameterized SQL queries (prepared statements)
- Role-based authorization & tenancy checks (IDOR mitigation)
- Full HTTP defense security headers
- Sensitive field masking in API responses
- Debug endpoints disabled and generic error handling
"""

import os
import sqlite3
from pathlib import Path
from flask import Flask, g, jsonify, redirect, render_template_string, request, session, abort

app = Flask(__name__)
app.secret_key = os.urandom(32)

DB_PATH = Path(__file__).parent / "secure.db"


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
    conn = sqlite3.connect(str(DB_PATH))
    c = conn.cursor()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password_hash TEXT,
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

        INSERT OR IGNORE INTO users (id, username, password_hash, role, email) VALUES
            (1, 'admin', 'scrypt:32768:8:1$hashed_secure_admin', 'admin', 'admin@secure-target.internal'),
            (2, 'alice', 'scrypt:32768:8:1$hashed_alice_pass', 'user', 'alice@secure-target.internal');

        INSERT OR IGNORE INTO notes (id, user_id, title, content, is_private) VALUES
            (1, 1, 'Admin Notice', 'All systems compliant with ISO 27001.', 1),
            (2, 2, 'Alice Tasks', 'Complete daily security assessment.', 1);

        INSERT OR IGNORE INTO products (id, name, price, description) VALUES
            (1, 'Enterprise Shield', 999.00, 'Comprehensive cyber defense appliance');
    """)
    conn.commit()
    conn.close()


# Defensive HTTP Security Headers
@app.after_request
def apply_security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; object-src 'none';"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.route("/")
def index():
    return "<h1>Secure Portal</h1><p>Defense-in-depth architecture active.</p>"


# Parameterized SQL query: SQL Injection mitigated
@app.route("/search")
def search():
    query = request.args.get("q", "")
    db = get_db()
    # SECURE: Bound parameters
    param = f"%{query}%"
    results = db.execute("SELECT * FROM products WHERE name LIKE ? OR description LIKE ?", (param, param)).fetchall()
    return jsonify([dict(r) for r in results])


# IDOR Mitigated: Asserts session user ownership
@app.route("/api/notes/<int:note_id>")
def get_note(note_id):
    user_id = session.get("user_id")
    if not user_id:
        return jsonify({"error": "Unauthorized"}), 401

    db = get_db()
    # SECURE: Queries strictly within user's tenancy
    note = db.execute("SELECT * FROM notes WHERE id = ? AND user_id = ?", (note_id, user_id)).fetchone()
    if note:
        return jsonify({"id": note["id"], "title": note["title"], "content": note["content"]})
    return jsonify({"error": "Forbidden or Not Found"}), 404


# Access Control: Enforces admin role
@app.route("/admin")
def admin():
    if session.get("role") != "admin":
        abort(403)
    return "<h1>Admin Area</h1>"


# Secure: requires authentication and enforces object-level ownership
# (a user may only read their OWN profile), and excludes the password field.
@app.route("/api/user/<int:user_id>")
def get_user(user_id):
    session_user = session.get("user_id")
    if not session_user:
        return jsonify({"error": "Unauthorized"}), 401
    if session_user != user_id:
        # Object-level access control: no cross-user profile access (prevents IDOR).
        return jsonify({"error": "Forbidden"}), 403
    db = get_db()
    user = db.execute("SELECT id, username, email, role FROM users WHERE id = ?", (user_id,)).fetchone()
    if user:
        return jsonify(dict(user))
    return jsonify({"error": "Not found"}), 404


if __name__ == "__main__":
    init_db()
    print("Starting Secure Application on http://127.0.0.1:5002")
    app.run(host="127.0.0.1", port=5002, debug=False)

