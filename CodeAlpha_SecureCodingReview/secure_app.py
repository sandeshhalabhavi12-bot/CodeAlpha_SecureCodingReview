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
