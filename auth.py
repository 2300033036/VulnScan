"""User accounts for VulnScan: register / login / logout, hashed passwords,
sessions, brute-force lockout and per-user scan ownership.

Hooked into app.py with one line:   setup_auth(app, db)
"""
import os
import re
import secrets
import smtplib
import hashlib
import logging
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from flask import Blueprint, current_app, jsonify, request, session
from werkzeug.security import check_password_hash, generate_password_hash

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")

ALLOW_REGISTER = os.environ.get("ALLOW_REGISTER", "1") == "1"
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.@-]{3,40}$")
MAX_FAILS, WINDOW = 5, 600          # 5 wrong passwords per 10 minutes, per IP + username
FAILS = {}                          # (ip, username) -> [timestamps]
_DUMMY = generate_password_hash("not-a-real-password")   # keeps timing equal for unknown users
_db = None


def current_user_id():
    return session.get("uid")


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _secret_key(base_dir):
    """SECRET_KEY from the environment, else a random one saved next to the app."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    path = os.path.join(base_dir, ".secret_key")
    if not os.path.exists(path):
        with open(path, "w") as f:
            f.write(secrets.token_hex(32))
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return open(path).read().strip()


def _locked(key):
    now = time.time()
    FAILS[key] = [t for t in FAILS.get(key, []) if now - t < WINDOW]
    return len(FAILS[key]) >= MAX_FAILS


def setup_auth(app, db):
    """Create tables, configure sessions, register routes and the global login guard."""
    global _db
    _db = db
    base = os.path.dirname(os.path.abspath(__file__))
    app.config.update(
        SECRET_KEY=_secret_key(base),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=os.environ.get("SESSION_SECURE", "0") == "1",   # set to 1 behind HTTPS
        PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    )
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS user(
            user_id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL, role TEXT DEFAULT 'user', created_at TEXT, last_login TEXT, email TEXT UNIQUE COLLATE NOCASE)""")
        user_cols = [r[1] for r in c.execute("PRAGMA table_info(user)")]
        if "email" not in user_cols:
            c.execute("ALTER TABLE user ADD COLUMN email TEXT")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_user_email ON user(email) WHERE email IS NOT NULL")
        c.execute("""CREATE TABLE IF NOT EXISTS password_reset(
            reset_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            token_hash TEXT UNIQUE NOT NULL,
            expires_at TEXT NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES user(user_id))""")
        cols = [r[1] for r in c.execute("PRAGMA table_info(scan_run)")]
        if "user_id" not in cols:                       # upgrade an existing database
            c.execute("ALTER TABLE scan_run ADD COLUMN user_id INTEGER")
    app.register_blueprint(auth_bp)

    @app.before_request
    def guard():
        p = request.path
        if not p.startswith("/api/"):
            return None                                  # pages, static files, demo target stay public
        # CSRF defence: browsers cannot add this header on cross-site form posts
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.headers.get("X-Requested-With") != "fetch":
            return jsonify(error="Bad request."), 400
        if p.startswith("/api/auth/") or p == "/api/config":
            return None
        uid = session.get("uid")
        if not uid:
            return jsonify(error="Please sign in."), 401
        m = re.match(r"^/api/scans/([0-9a-f]+)", p)      # a user may only touch their own scans
        if m:
            conn = db()
            row = conn.execute("SELECT user_id FROM scan_run WHERE scan_id=?", (m.group(1),)).fetchone()
            conn.close()
            if row is not None and row["user_id"] != uid:
                return jsonify(error="Not found."), 404
        return None


# ---------------------------------------------------------------- routes
@auth_bp.get("/me")
def me():
    uid = session.get("uid")
    user = None
    if uid:
        conn = _db()
        r = conn.execute("SELECT user_id, username, role FROM user WHERE user_id=?", (uid,)).fetchone()
        conn.close()
        if r:
            user = {"id": r["user_id"], "username": r["username"], "role": r["role"]}
        else:
            session.clear()
    return jsonify(user=user, allow_register=ALLOW_REGISTER)


@auth_bp.post("/register")
def register():
    if not ALLOW_REGISTER:
        return jsonify(error="Registration is disabled on this server."), 403
    b = request.get_json(silent=True) or {}
    username, password = (b.get("username") or "").strip(), b.get("password") or ""
    email = (b.get("email") or "").strip().lower()
    if not USERNAME_RE.match(username):
        return jsonify(error="Username must be 3-40 characters: letters, numbers, . _ - @"), 400
    if not email:
        return jsonify(error="Email address is required."), 400
    if len(email) > 254 or not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return jsonify(error="Enter a valid email address."), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify(error="Password must be 8-128 characters."), 400
    if password.lower() == username.lower() or password.isdigit() or password.isalpha():
        return jsonify(error="Use a stronger password: mix letters and numbers, and do not reuse your username."), 400
    with _db() as c:
        if c.execute("SELECT 1 FROM user WHERE username=?", (username,)).fetchone():
            return jsonify(error="That username is already taken."), 409
        if c.execute("SELECT 1 FROM user WHERE email=?", (email,)).fetchone():
            return jsonify(error="That email address is already in use."), 409
        first = c.execute("SELECT COUNT(*) FROM user").fetchone()[0] == 0
        cur = c.execute("INSERT INTO user(username,password_hash,role,created_at,last_login,email) VALUES(?,?,?,?,?,?)",
                        (username, generate_password_hash(password), "admin" if first else "user", _now(), _now(), email))
        uid = cur.lastrowid
        if first:                                        # the first account adopts scans made before logins existed
            c.execute("UPDATE scan_run SET user_id=? WHERE user_id IS NULL", (uid,))
    session.clear()
    session.permanent = True
    session["uid"] = uid
    return jsonify(user={"id": uid, "username": username, "role": "admin" if first else "user"}), 201


@auth_bp.post("/login")
def login():
    b = request.get_json(silent=True) or {}
    username, password = (b.get("username") or "").strip(), b.get("password") or ""
    key = (request.remote_addr, username.lower())
    if _locked(key):
        return jsonify(error="Too many failed attempts. Try again in 10 minutes."), 429
    conn = _db()
    r = conn.execute("SELECT * FROM user WHERE username=?", (username,)).fetchone()
    ok = check_password_hash(r["password_hash"] if r else _DUMMY, password) and r is not None
    if not ok:
        FAILS.setdefault(key, []).append(time.time())
        conn.close()
        return jsonify(error="Invalid username or password."), 401   # same message either way
    FAILS.pop(key, None)
    conn.execute("UPDATE user SET last_login=? WHERE user_id=?", (_now(), r["user_id"]))
    conn.commit()
    conn.close()
    session.clear()                                      # new session id on login (prevents fixation)
    session.permanent = True
    session["uid"] = r["user_id"]
    return jsonify(user={"id": r["user_id"], "username": r["username"], "role": r["role"]})


@auth_bp.post("/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


def _send_reset_email(email, token, username):
    host = os.environ.get("SMTP_HOST")
    if not host:
        raise RuntimeError("Email reset is not configured.")
    port = int(os.environ.get("SMTP_PORT", "587"))
    sender = os.environ.get("SMTP_FROM", os.environ.get("SMTP_USER", "no-reply@localhost"))
    base_url = os.environ.get("PUBLIC_BASE_URL", request.host_url.rstrip("/"))
    reset_url = f"{base_url}/#/reset-password/{token}"
    msg = EmailMessage()
    msg["Subject"] = "Reset your VulnScan password"
    msg["From"] = sender
    msg["To"] = email
    msg.set_content(
        f"Hi {username},\n\n"
        "Use this link to reset your VulnScan password:\n"
        f"{reset_url}\n\n"
        "This link expires in 30 minutes. If you did not request it, ignore this email.\n"
    )
    use_ssl = os.environ.get("SMTP_USE_SSL", "0") == "1"
    smtp_class = smtplib.SMTP_SSL if use_ssl else smtplib.SMTP
    with smtp_class(host, port, timeout=10) as smtp:
        if not use_ssl and os.environ.get("SMTP_TLS", "1") == "1":
            smtp.starttls()
        user = os.environ.get("SMTP_USER")
        password = os.environ.get("SMTP_PASSWORD")
        if user:
            smtp.login(user, password or "")
        smtp.send_message(msg)


def _smtp_error_message(exc):
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return "SMTP login failed. Check SMTP_USER and SMTP_PASSWORD; for Gmail, use a Google App Password."
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return "The email server rejected the destination address. Check the recipient and email provider settings."
    if isinstance(exc, smtplib.SMTPSenderRefused):
        return "The email server rejected SMTP_FROM. Use an address allowed by your email provider."
    if isinstance(exc, (TimeoutError, ConnectionError, OSError)):
        return "Could not connect to the SMTP server. Check SMTP_HOST, SMTP_PORT, firewall access, and TLS settings."
    if isinstance(exc, smtplib.SMTPResponseException):
        response = exc.smtp_error
        if isinstance(response, bytes):
            response = response.decode("utf-8", errors="replace")
        detail = " ".join(str(response).split())[:180]
        return f"SMTP server rejected the message (code {exc.smtp_code}): {detail}"
    if isinstance(exc, RuntimeError) and str(exc) == "Email reset is not configured.":
        return "Password reset email is not configured on this server."
    if isinstance(exc, ValueError):
        return "SMTP_PORT must be a valid port number."
    return "Could not send the reset email. Check the SMTP settings and server log."


@auth_bp.post("/forgot-password")
def forgot_password():
    b = request.get_json(silent=True) or {}
    email = (b.get("email") or "").strip().lower()
    message = "If that email address is registered, a password reset link has been sent."
    if not os.environ.get("SMTP_HOST"):
        return jsonify(error="Password reset email is not configured on this server."), 503
    if email:
        conn = _db()
        r = conn.execute("SELECT user_id, username, email FROM user WHERE email=?", (email,)).fetchone()
        if r:
            token = secrets.token_urlsafe(32)
            token_hash = hashlib.sha256(token.encode()).hexdigest()
            expires = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(timespec="seconds")
            conn.execute("UPDATE password_reset SET used_at=? WHERE user_id=? AND used_at IS NULL", (_now(), r["user_id"]))
            conn.execute(
                "INSERT INTO password_reset(user_id,token_hash,expires_at,created_at) VALUES(?,?,?,?)",
                (r["user_id"], token_hash, expires, _now()),
            )
            conn.commit()
            try:
                _send_reset_email(r["email"], token, r["username"])
            except (OSError, RuntimeError, ValueError, smtplib.SMTPException) as exc:
                conn.execute("UPDATE password_reset SET used_at=? WHERE token_hash=?", (_now(), token_hash))
                conn.commit()
                current_app.logger.exception("Could not send password reset email.")
                conn.close()
                return jsonify(error=_smtp_error_message(exc)), 503
        conn.close()
    return jsonify(message=message)


@auth_bp.post("/reset-password")
def reset_password():
    b = request.get_json(silent=True) or {}
    token = (b.get("token") or "").strip()
    password = b.get("password") or ""
    if not token:
        return jsonify(error="Reset link is invalid."), 400
    if len(password) < 8 or len(password) > 128:
        return jsonify(error="Password must be 8-128 characters."), 400
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    conn = _db()
    r = conn.execute(
        "SELECT reset_id,user_id,expires_at FROM password_reset WHERE token_hash=? AND used_at IS NULL",
        (token_hash,),
    ).fetchone()
    if not r or r["expires_at"] < _now():
        if r:
            conn.execute("UPDATE password_reset SET used_at=? WHERE reset_id=?", (_now(), r["reset_id"]))
            conn.commit()
        conn.close()
        return jsonify(error="Reset link is invalid or has expired."), 400
    u = conn.execute("SELECT username FROM user WHERE user_id=?", (r["user_id"],)).fetchone()
    if not u:
        conn.close()
        return jsonify(error="Reset link is invalid."), 400
    if password.lower() == u["username"].lower() or password.isdigit() or password.isalpha():
        conn.close()
        return jsonify(error="Use a stronger password: mix letters and numbers, and do not reuse your username."), 400
    with conn:
        conn.execute("UPDATE user SET password_hash=? WHERE user_id=?",
                     (generate_password_hash(password), r["user_id"]))
        conn.execute("UPDATE password_reset SET used_at=? WHERE reset_id=?", (_now(), r["reset_id"]))
        conn.execute("UPDATE password_reset SET used_at=? WHERE user_id=? AND used_at IS NULL",
                     (_now(), r["user_id"]))
    conn.close()
    session.clear()
    return jsonify(message="Password updated. You can now sign in.")