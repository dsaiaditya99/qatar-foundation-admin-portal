import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import Flask, jsonify, request, send_from_directory, session
from werkzeug.security import check_password_hash, generate_password_hash


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SKY_DIR = os.path.join(BASE_DIR, "sky")
DATABASE = os.path.join(BASE_DIR, "admin_portal.db")
CATEGORY_VALUES = {"Technology", "Business", "Design", "Marketing", "Data Science", "Other"}
RESET_SUCCESS_MESSAGE = "If an account exists for that email, a password reset link has been generated."

app = Flask(__name__, static_folder=SKY_DIR, static_url_path="")
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", secrets.token_hex(32))
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(days=30)


def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_id INTEGER NOT NULL,
                token TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS opportunities (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                admin_id INTEGER NOT NULL,
                name TEXT NOT NULL,
                duration TEXT NOT NULL,
                start_date TEXT NOT NULL,
                description TEXT NOT NULL,
                skills TEXT NOT NULL,
                category TEXT NOT NULL,
                future_opportunities TEXT NOT NULL,
                max_applicants INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (admin_id) REFERENCES admins(id) ON DELETE CASCADE
            );
            """
        )


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def parse_iso(value):
    return datetime.fromisoformat(value)


def normalize_email(email):
    return (email or "").strip().lower()


def valid_email(email):
    return bool(re.match(r"^[^\s@]+@[^\s@]+\.[^\s@]+$", email or ""))


def current_admin():
    admin_id = session.get("admin_id")
    if not admin_id:
        return None
    with get_db() as db:
        return db.execute(
            "SELECT id, full_name, email FROM admins WHERE id = ?", (admin_id,)
        ).fetchone()


def require_auth(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_admin():
            return jsonify({"error": "Authentication required"}), 401
        return fn(*args, **kwargs)

    return wrapper


def admin_payload(admin):
    return {"id": admin["id"], "full_name": admin["full_name"], "email": admin["email"]}


def opportunity_payload(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "duration": row["duration"],
        "start_date": row["start_date"],
        "description": row["description"],
        "skills": [skill.strip() for skill in row["skills"].split(",") if skill.strip()],
        "category": row["category"],
        "future_opportunities": row["future_opportunities"],
        "max_applicants": row["max_applicants"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def validate_opportunity(data):
    required = [
        "name",
        "duration",
        "start_date",
        "description",
        "skills",
        "category",
        "future_opportunities",
    ]
    missing = [field for field in required if not str(data.get(field, "")).strip()]
    if missing:
        return f"Missing required field: {missing[0]}"

    category = str(data["category"]).strip()
    if category not in CATEGORY_VALUES:
        return "Invalid category"

    max_applicants = data.get("max_applicants")
    if max_applicants not in (None, ""):
        try:
            if int(max_applicants) < 0:
                return "Maximum applicants must be zero or greater"
        except ValueError:
            return "Maximum applicants must be a number"

    return None


@app.route("/")
def index():
    return send_from_directory(SKY_DIR, "admin.html")


@app.route("/<path:path>")
def static_files(path):
    return send_from_directory(SKY_DIR, path)


@app.post("/api/auth/signup")
def signup():
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("full_name", "")).strip()
    email = normalize_email(data.get("email"))
    password = str(data.get("password", ""))
    confirm_password = str(data.get("confirm_password", ""))

    if not full_name or not email or not password or not confirm_password:
        return jsonify({"error": "All fields are required"}), 400
    if not valid_email(email):
        return jsonify({"error": "Please enter a valid email address"}), 400
    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters"}), 400
    if password != confirm_password:
        return jsonify({"error": "Passwords do not match"}), 400

    try:
        with get_db() as db:
            db.execute(
                """
                INSERT INTO admins (full_name, email, password_hash, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (full_name, email, generate_password_hash(password), now_iso()),
            )
    except sqlite3.IntegrityError:
        return jsonify({"error": "An account with this email already exists"}), 409

    return jsonify({"message": "Account created successfully"}), 201


@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = normalize_email(data.get("email"))
    password = str(data.get("password", ""))
    remember = bool(data.get("remember"))

    with get_db() as db:
        admin = db.execute("SELECT * FROM admins WHERE email = ?", (email,)).fetchone()

    if not admin or not check_password_hash(admin["password_hash"], password):
        return jsonify({"error": "Invalid email or password"}), 401

    session.clear()
    session["admin_id"] = admin["id"]
    session.permanent = remember
    return jsonify({"message": "Login successful", "admin": admin_payload(admin)})


@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify({"message": "Signed out successfully"})


@app.get("/api/auth/me")
def me():
    admin = current_admin()
    if not admin:
        return jsonify({"authenticated": False}), 401
    return jsonify({"authenticated": True, "admin": admin_payload(admin)})


@app.post("/api/auth/forgot-password")
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = normalize_email(data.get("email"))

    if not email or not valid_email(email):
        return jsonify({"error": "Please enter a valid email address"}), 400

    with get_db() as db:
        admin = db.execute("SELECT id, email FROM admins WHERE email = ?", (email,)).fetchone()
        if admin:
            token = secrets.token_urlsafe(32)
            expires_at = datetime.now(timezone.utc) + timedelta(hours=1)
            db.execute(
                """
                INSERT INTO password_resets (admin_id, token, expires_at, created_at)
                VALUES (?, ?, ?, ?)
                """,
                (admin["id"], token, expires_at.isoformat(), now_iso()),
            )
            reset_link = f"{request.host_url.rstrip('/')}/reset-password/{token}"
            app.logger.info("Password reset link for %s: %s", admin["email"], reset_link)

    return jsonify({"message": RESET_SUCCESS_MESSAGE})


@app.get("/reset-password/<token>")
def reset_password_link(token):
    with get_db() as db:
        row = db.execute(
            "SELECT expires_at, used_at FROM password_resets WHERE token = ?", (token,)
        ).fetchone()

    if not row:
        return "This password reset link is invalid.", 404
    if row["used_at"]:
        return "This password reset link has already been used.", 400
    if parse_iso(row["expires_at"]) < datetime.now(timezone.utc):
        return "This password reset link has expired. Please request a new one.", 400
    return "This password reset link is valid. Password update form is not required for this task."


@app.get("/api/opportunities")
@require_auth
def list_opportunities():
    admin = current_admin()
    with get_db() as db:
        rows = db.execute(
            "SELECT * FROM opportunities WHERE admin_id = ? ORDER BY created_at DESC",
            (admin["id"],),
        ).fetchall()
    return jsonify({"opportunities": [opportunity_payload(row) for row in rows]})


@app.post("/api/opportunities")
@require_auth
def create_opportunity():
    admin = current_admin()
    data = request.get_json(silent=True) or {}
    error = validate_opportunity(data)
    if error:
        return jsonify({"error": error}), 400

    max_applicants = data.get("max_applicants")
    max_applicants = int(max_applicants) if max_applicants not in (None, "") else None
    timestamp = now_iso()
    skills = ", ".join([skill.strip() for skill in str(data["skills"]).split(",") if skill.strip()])

    with get_db() as db:
        cursor = db.execute(
            """
            INSERT INTO opportunities
            (admin_id, name, duration, start_date, description, skills, category,
             future_opportunities, max_applicants, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                admin["id"],
                data["name"].strip(),
                data["duration"].strip(),
                data["start_date"].strip(),
                data["description"].strip(),
                skills,
                data["category"].strip(),
                data["future_opportunities"].strip(),
                max_applicants,
                timestamp,
                timestamp,
            ),
        )
        row = db.execute("SELECT * FROM opportunities WHERE id = ?", (cursor.lastrowid,)).fetchone()

    return jsonify({"opportunity": opportunity_payload(row)}), 201


@app.put("/api/opportunities/<int:opportunity_id>")
@require_auth
def update_opportunity(opportunity_id):
    admin = current_admin()
    data = request.get_json(silent=True) or {}
    error = validate_opportunity(data)
    if error:
        return jsonify({"error": error}), 400

    max_applicants = data.get("max_applicants")
    max_applicants = int(max_applicants) if max_applicants not in (None, "") else None
    skills = ", ".join([skill.strip() for skill in str(data["skills"]).split(",") if skill.strip()])

    with get_db() as db:
        existing = db.execute(
            "SELECT id FROM opportunities WHERE id = ? AND admin_id = ?",
            (opportunity_id, admin["id"]),
        ).fetchone()
        if not existing:
            return jsonify({"error": "Opportunity not found"}), 404

        db.execute(
            """
            UPDATE opportunities
            SET name = ?, duration = ?, start_date = ?, description = ?, skills = ?,
                category = ?, future_opportunities = ?, max_applicants = ?, updated_at = ?
            WHERE id = ? AND admin_id = ?
            """,
            (
                data["name"].strip(),
                data["duration"].strip(),
                data["start_date"].strip(),
                data["description"].strip(),
                skills,
                data["category"].strip(),
                data["future_opportunities"].strip(),
                max_applicants,
                now_iso(),
                opportunity_id,
                admin["id"],
            ),
        )
        row = db.execute("SELECT * FROM opportunities WHERE id = ?", (opportunity_id,)).fetchone()

    return jsonify({"opportunity": opportunity_payload(row)})


@app.delete("/api/opportunities/<int:opportunity_id>")
@require_auth
def delete_opportunity(opportunity_id):
    admin = current_admin()
    with get_db() as db:
        cursor = db.execute(
            "DELETE FROM opportunities WHERE id = ? AND admin_id = ?",
            (opportunity_id, admin["id"]),
        )
        if cursor.rowcount == 0:
            return jsonify({"error": "Opportunity not found"}), 404

    return jsonify({"message": "Opportunity deleted successfully"})


init_db()


if __name__ == "__main__":
    app.run(debug=True)
