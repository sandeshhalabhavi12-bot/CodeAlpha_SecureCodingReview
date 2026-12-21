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
    cursor.execute(
        "INSERT OR IGNORE INTO users (id, username, password, role) VALUES (1, 'admin', 'Admin@123', 'Administrator')"
    )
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
