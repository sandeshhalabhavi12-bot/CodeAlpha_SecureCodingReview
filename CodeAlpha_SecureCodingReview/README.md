# CodeAlpha_SecureCodingReview

A comprehensive **Secure Coding Review & Remediation** project demonstrating how to identify, analyze, and fix critical OWASP Top 10 security vulnerabilities in a Python (`Flask` + `SQLite`) web application.

> **Disclaimer:** The vulnerable code in this repository is created strictly for educational and secure code review purposes. Never deploy `vulnerable_app.py` to a public or production environment.

---

## Repository Structure

```text
CodeAlpha_SecureCodingReview/
│
├── vulnerable_app.py   # Deliberately vulnerable Flask app for audit analysis
├── secure_app.py       # Fully remediated and hardened Flask application
├── requirements.txt    # Python dependencies (Flask, Werkzeug)
├── .gitignore          # Git ignore rules for Python cache, venvs, and local DBs
└── README.md           # Complete Secure Coding Review Report & documentation
```

---

## Table of Contents
1. [Application Overview](#1-application-overview)
2. [Vulnerable Application Source Code (`vulnerable_app.py`)](#2-vulnerable-application-source-code-vulnerable_apppy)
3. [Secure Coding Review Report](#3-secure-coding-review-report)
   - [Finding 1: Hardcoded Secrets & Weak Cryptographic Storage](#finding-1-hardcoded-secrets--weak-cryptographic-storage)
   - [Finding 2: SQL Injection (SQLi)](#finding-2-sql-injection-sqli)
   - [Finding 3: Reflected Cross-Site Scripting (XSS)](#finding-3-reflected-cross-site-scripting-xss)
   - [Finding 4: Debug Mode Enabled & Missing Security Controls](#finding-4-debug-mode-enabled--missing-security-controls)
4. [Remediation Summary & Best Practices](#4-remediation-summary--best-practices)
5. [Remediated Application Source Code (`secure_app.py`)](#5-remediated-application-source-code-secure_apppy)
6. [How to Run Locally](#6-how-to-run-locally)

---

## 1. Application Overview

* **Application Name:** Employee Portal & Profile Lookup Service
* **Technology Stack:** Python 3, Flask, SQLite3
* **Core Functionality:**
  * Initializes a local SQLite database (`users.db`) with employee records.
  * Provides a `/login` endpoint to authenticate users against stored credentials.
  * Provides a `/profile` endpoint that accepts a query parameter (`username`) and renders a personalized greeting and profile lookup.
* **Audit Objective:** Identify insecure coding patterns, explain their exploit mechanics line by line, and refactor the application using industry-standard defensive controls.

---

## 2. Vulnerable Application Source Code (`vulnerable_app.py`)

```python
import sqlite3
from flask import Flask, request, render_template_string

app = Flask(__name__)

# [VULN 1] Hardcoded Secret Key
app.config["SECRET_KEY"] = "super_secret_admin_key_12345"

def init_db():
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    # [VULN 1B] Plaintext password storage
    cursor.execute("INSERT OR IGNORE INTO users (id, username, password, role) VALUES (1, 'admin', 'Admin@123', 'Administrator')")
    conn.commit()
    conn.close()

@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()

    # [VULN 2] SQL Injection via string formatting
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    user = cursor.fetchone()
    conn.close()

    if user:
        return f"Welcome back, {user[1]}! Role: {user[3]}"
    return "Invalid credentials", 401

@app.route("/profile", methods=["GET"])
def profile():
    # [VULN 3] Unsanitized user input rendered directly into HTML template (Reflected XSS)
    username = request.args.get("username", "Guest")
    template = f"""
    <html>
        <body>
            <h2>User Profile</h2>
            <p>Viewing profile for: {username}</p>
        </body>
    </html>
    """
    return render_template_string(template)

if __name__ == "__main__":
    init_db()
    # [VULN 4] Flask Debug Mode enabled in execution entry point
    app.run(host="0.0.0.0", port=5000, debug=True)
```

---

## 3. Secure Coding Review Report

### Finding 1: Hardcoded Secrets & Weak Cryptographic Storage
* **Severity:** High (CWE-798: Use of Hard-coded Credentials / CWE-256: Plaintext Storage of a Password)
* **Affected Lines:**
  * **Line 7:** `app.config["SECRET_KEY"] = "super_secret_admin_key_12345"`
  * **Line 22:** `cursor.execute("INSERT OR IGNORE INTO users ... VALUES (1, 'admin', 'Admin@123', 'Administrator')")`
* **Line-by-Line Explanation:**
  * On **Line 7**, the Flask session signing key is hardcoded directly in source code. Anyone with read access to the repository can forge session cookies and impersonate any user.
  * On **Line 22**, user passwords are stored in **cleartext** inside SQLite. If the database file is exposed via a backup leak or SQL injection, every account password is immediately compromised.
* **Recommended Remediation:**
  * Load `SECRET_KEY` dynamically from environment variables (`os.environ.get("FLASK_SECRET_KEY")`) or generate a cryptographically secure fallback via `secrets.token_hex(32)`.
  * Hash all passwords using a slow, salted hashing algorithm such as `werkzeug.security.generate_password_hash()` (PBKDF2/scrypt) and verify them using `check_password_hash()`.

---

### Finding 2: SQL Injection (SQLi)
* **Severity:** Critical (CWE-89: Improper Neutralization of Special Elements used in an SQL Command)
* **Affected Lines:**
  * **Lines 36–37:**
    ```python
    query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'"
    cursor.execute(query)
    ```
* **Line-by-Line Explanation:**
  * On **Line 36**, user-controlled form inputs (`username` and `password`) are concatenated directly into the SQL query string using a Python f-string.
  * On **Line 37**, SQLite executes the combined string as SQL commands. An attacker submitting `' OR '1'='1' --` as the `username` alters the query logic to `SELECT * FROM users WHERE username = '' OR '1'='1' -- ...`, bypassing authentication completely without knowing a password.
* **Recommended Remediation:**
  * Always use **parameterized queries (prepared statements)** with `?` placeholders (`cursor.execute("SELECT ... WHERE username = ?", (username,))`). This ensures the database engine treats user input strictly as literal data, never as executable SQL syntax.

---

### Finding 3: Reflected Cross-Site Scripting (XSS)
* **Severity:** High (CWE-79: Improper Neutralization of Input During Web Page Generation)
* **Affected Lines:**
  * **Lines 47–56:**
    ```python
    username = request.args.get("username", "Guest")
    template = f"""...<p>Viewing profile for: {username}</p>..."""
    return render_template_string(template)
    ```
* **Line-by-Line Explanation:**
  * On **Line 47**, the `username` parameter is extracted from the URL query string without validation or escaping.
  * On **Line 52**, `{username}` is injected directly into the HTML string *before* Jinja2 parses the template. Because it is already part of the raw template string, Jinja2's automatic HTML escaping is bypassed.
  * An attacker can craft a malicious link such as `/profile?username=<script>alert(document.cookie)</script>` to execute arbitrary JavaScript in a victim's browser.
* **Recommended Remediation:**
  * Pass user data as context variables into Jinja2 (`render_template_string(template, username=username)`) so Jinja2 automatically HTML-encodes special characters (`<`, `>`, `&`, `"`, `'`).
  * Enforce strict input validation (e.g., allowing only alphanumeric characters and underscores via regex) and attach a `Content-Security-Policy` header.

---

### Finding 4: Debug Mode Enabled & Missing Security Headers
* **Severity:** Medium / High (CWE-489: Active Debug Code)
* **Affected Lines:**
  * **Line 61:** `app.run(host="0.0.0.0", port=5000, debug=True)`
* **Line-by-Line Explanation:**
  * Enabling `debug=True` exposes the interactive **Werkzeug debugger** in the browser whenever an unhandled exception occurs. On a network-accessible host (`0.0.0.0`), external attackers can trigger an error and execute arbitrary Python code on the server.
  * Additionally, the application lacks defensive HTTP response headers (`Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`).
* **Recommended Remediation:**
  * Disable debug mode (`debug=False`) by default and bind to `127.0.0.1` unless explicitly configured via environment variables.
  * Inject standard security headers on every response using an `@app.after_request` hook.

---

## 4. Remediation Summary & Best Practices

| Vulnerability | Insecure Pattern | Secure Coding Fix |
| :--- | :--- | :--- |
| **Hardcoded Secrets** | `SECRET_KEY = "super_secret..."` | Load from `os.environ` or `secrets.token_hex(32)` |
| **Plaintext Passwords** | Storing `'Admin@123'` raw in DB | Hash with `generate_password_hash()` & verify with `check_password_hash()` |
| **SQL Injection** | `f"SELECT ... '{username}'"` | Parameterized queries: `cursor.execute("... WHERE username = ?", (username,))` |
| **Reflected XSS** | `f"<p>{username}</p>"` in template | Jinja2 context binding (`{{ username }}`) + regex input validation |
| **Debug Exposure** | `app.run(host="0.0.0.0", debug=True)` | Set `debug=False`, bind `127.0.0.1`, and add HTTP security headers |

---

## 5. Remediated Application Source Code (`secure_app.py`)

```python
import os
import re
import secrets
import sqlite3
from flask import Flask, request, render_template_string
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)

# [FIX 1A] Load secret key from environment variable with a cryptographically random fallback
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# Strict allowlist pattern for usernames (3-20 alphanumeric/underscore chars)
USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_]{3,20}$")


def get_db_connection():
    conn = sqlite3.connect("users_secure.db")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)
    # [FIX 1B] Store salted cryptographic password hashes instead of plaintext
    initial_password = os.environ.get("INITIAL_ADMIN_PASS") or "ChangeMe#2026!"
    hashed_pw = generate_password_hash(initial_password)
    cursor.execute(
        "INSERT OR IGNORE INTO users (id, username, password_hash, role) VALUES (?, ?, ?, ?)",
        (1, "admin", hashed_pw, "Administrator"),
    )
    conn.commit()
    conn.close()


# [FIX 4B] Apply defensive HTTP security headers to all responses
@app.after_request
def set_security_headers(response):
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    if not USERNAME_REGEX.match(username) or not password:
        return "Invalid input format", 400

    conn = get_db_connection()
    cursor = conn.cursor()

    # [FIX 2] Parameterized query prevents SQL Injection
    cursor.execute(
        "SELECT username, password_hash, role FROM users WHERE username = ?",
        (username,),
    )
    user = cursor.fetchone()
    conn.close()

    # Constant-time hash verification prevents timing attacks and plaintext exposure
    if user and check_password_hash(user["password_hash"], password):
        return f"Welcome back, {user['username']}! Role: {user['role']}", 200

    # Generic error message prevents username enumeration
    return "Invalid username or password", 401


@app.route("/profile", methods=["GET"])
def profile():
    raw_username = request.args.get("username", "Guest").strip()

    # [FIX 3A] Validate input against strict allowlist
    if not USERNAME_REGEX.match(raw_username):
        return "Invalid username parameter", 400

    # [FIX 3B] Pass data as a Jinja2 context variable so automatic HTML escaping is enforced
    template = """
    <!DOCTYPE html>
    <html lang="en">
        <head><meta charset="UTF-8"><title>User Profile</title></head>
        <body>
            <h2>User Profile</h2>
            <p>Viewing profile for: {{ username }}</p>
        </body>
    </html>
    """
    return render_template_string(template, username=raw_username)


if __name__ == "__main__":
    init_db()
    # [FIX 4A] Disable debug mode in production and bind to localhost by default
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(host="127.0.0.1", port=5000, debug=debug_mode)
```

---

## 6. How to Run Locally

```bash
# 1. Clone the repository
git clone https://github.com/<your-username>/CodeAlpha_SecureCodingReview.git
cd CodeAlpha_SecureCodingReview

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the secured application
python secure_app.py
```
