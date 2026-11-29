import os, re, secrets, time
from datetime import timedelta
from functools import wraps

import click
from flask import (Flask, flash, g, redirect, render_template, request,
                   session, url_for)
from flask_wtf.csrf import CSRFProtect

import crypto_utils as cu
import db
import audit
import keystore
from auth_utils import login_required
from documents import bp as documents_bp, list_documents
from admin import bp as admin_bp

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,32}$")
MIN_PW, MAX_PW = 10, 128
MAX_ATTEMPTS, LOCK_SECONDS = 5, 300

csrf = CSRFProtect()

APP_NAME = "Saferoxa"      # <- the product name shown everywhere in the UI

def _filesize(n):
    n = float(n)
    if n < 1024:
        return f"{int(n)} B"
    for unit in ("KB", "MB", "GB"):
        n /= 1024
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}"

def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    os.makedirs(app.instance_path, exist_ok=True)

    # Secret key lives in instance/ (git-ignored), never in source code.
    key_file = os.path.join(app.instance_path, "secret_key")
    if not os.path.exists(key_file):
        with open(key_file, "wb") as f:
            f.write(secrets.token_bytes(32))
        os.chmod(key_file, 0o600)
    with open(key_file, "rb") as f:
        secret = f.read()

    app.config.update(
        SECRET_KEY=secret,
        DATABASE=os.path.join(app.instance_path, "securedocs.sqlite"),
        STORAGE_DIR=os.path.join(app.instance_path, "storage"),
        AUDIT_KEY=audit.load_or_create_key(os.path.join(app.instance_path, "audit_key")),
        AUDIT_HEAD_FILE=os.path.join(app.instance_path, "audit_head.txt"),
        SESSION_COOKIE_HTTPONLY=True,      # JS cannot read the cookie
        SESSION_COOKIE_SAMESITE="Lax",     # basic CSRF defence-in-depth
        SESSION_COOKIE_SECURE=False,       # set True when served over HTTPS
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,
        TEMPLATES_AUTO_RELOAD=True,        # pick up template edits without a restart
    )
    if test_config:
        app.config.update(test_config)

    csrf.init_app(app)
    os.makedirs(app.config["STORAGE_DIR"], exist_ok=True)
    app.register_blueprint(documents_bp)
    app.register_blueprint(admin_bp)
    app.jinja_env.filters["filesize"] = _filesize

    @app.context_processor
    def inject_brand():
        exp = keystore.expires_at(session.get("sid", "")) if session.get("sid") else None
        return {"APP_NAME": APP_NAME,
                "KEY_SECONDS_LEFT": max(0, int(exp - time.time())) if exp else None}
    app.teardown_appcontext(db.close_db)
    with app.app_context():
        db.init_db()

    @app.before_request
    def load_user():
        uid = session.get("uid")
        g.user = None
        if uid is not None and keystore.get(session.get("sid", "")) is None:
            session.clear()          # key expired / server restarted: log in again
            uid = None
        if uid is not None:
            g.user = db.get_db().execute(
                "SELECT id, username, role, public_key, disabled FROM users WHERE id = ?",
                (uid,)).fetchone()
            if g.user is None or g.user["disabled"]:   # deleted/disabled: kill session now
                g.user = None
                keystore.drop(session.get("sid", ""))
                session.clear()

    @app.after_request
    def security_headers(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'self'"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    # ---------------------------------------------------------------- routes
    @app.route("/")
    def index():
        if g.user:
            return redirect(url_for("dashboard"))
        return render_template("landing.html")      # public home page

    @app.route("/register", methods=["GET", "POST"])
    def register():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            pw = request.form.get("password", "")
            pw2 = request.form.get("confirm", "")
            error = None
            if not USERNAME_RE.fullmatch(username):
                error = "Username must be 3-32 characters: letters, digits, underscore."
            elif not (MIN_PW <= len(pw) <= MAX_PW):
                error = f"Password must be {MIN_PW}-{MAX_PW} characters."
            elif pw != pw2:
                error = "Passwords do not match."
            if error is None:
                pub, salt, wrapped = cu.generate_user_keys(pw)
                try:
                    conn = db.get_db()
                    cur = conn.execute(
                        "INSERT INTO users (username, password_hash, public_key,"
                        " kek_salt, wrapped_private_key, created_at)"
                        " VALUES (?,?,?,?,?,?)",
                        (username, cu.hash_password(pw), pub, salt, wrapped, time.time()))
                    conn.commit()
                    audit.log("register", user_id=cur.lastrowid, username=username)
                    flash("Account created. Please log in.", "ok")
                    return redirect(url_for("login"))
                except Exception:   # UNIQUE violation
                    error = "That username is unavailable."
            flash(error, "error")
        return render_template("register.html")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "POST":
            username = request.form.get("username", "").strip()
            pw = request.form.get("password", "")[:MAX_PW]
            conn = db.get_db()
            user = conn.execute("SELECT * FROM users WHERE username = ?",
                                (username,)).fetchone()
            now = time.time()
            if user and user["locked_until"] > now:
                audit.log("login", "denied", user_id=user["id"], username=username, detail="account locked")
                flash("Too many failed attempts. Try again later.", "error")
                return render_template("login.html")
            # Always run a hash verification so timing doesn't reveal valid usernames.
            ok = cu.verify_password(user["password_hash"] if user else cu.DUMMY_HASH, pw)
            if user and ok and not user["disabled"]:
                conn.execute("UPDATE users SET failed_attempts=0, locked_until=0"
                             " WHERE id=?", (user["id"],))
                conn.commit()
                session.clear()                 # new session on login (fixation defence)
                session.permanent = True
                session["uid"] = user["id"]
                try:   # unlock the private key ONCE; keep it only in server memory
                    key = cu.unlock_private_key(pw, user["kek_salt"], user["wrapped_private_key"])
                except Exception:
                    session.clear()
                    flash("Could not unlock your encryption key.", "error")
                    return render_template("login.html")
                sid = secrets.token_urlsafe(32)
                keystore.put(sid, key)
                session["sid"] = sid
                audit.log("login", user_id=user["id"], username=username)
                return redirect(url_for("dashboard"))
            if user:
                attempts = user["failed_attempts"] + 1
                locked = now + LOCK_SECONDS if attempts >= MAX_ATTEMPTS else 0
                conn.execute("UPDATE users SET failed_attempts=?, locked_until=?"
                             " WHERE id=?",
                             (0 if locked else attempts, locked, user["id"]))
                conn.commit()
            audit.log("login", "fail", user_id=user["id"] if user else None,
                      username=username if USERNAME_RE.fullmatch(username) else "<invalid>",
                      detail="bad credentials or disabled account")
            flash("Invalid username or password.", "error")   # same message either way
        return render_template("login.html")

    @app.route("/logout", methods=["POST"])
    def logout():
        if g.user is not None:
            audit.log("logout")
        keystore.drop(session.get("sid", ""))
        session.clear()
        return redirect(url_for("login"))

    @app.route("/dashboard")
    @login_required
    def dashboard():
        return render_template("dashboard.html",
                               fingerprint=g.user["public_key"].hex()[:16],
                               docs=list_documents())

    # ------------------------------------------------------------------ CLI
    @app.cli.command("make-admin")
    @click.argument("username")
    def make_admin(username):
        """Promote an existing user to admin (done out-of-band, not via the web)."""
        conn = db.get_db()
        cur = conn.execute("UPDATE users SET role='admin' WHERE username=?", (username,))
        conn.commit()
        click.echo("Done." if cur.rowcount else "No such user.")

    @app.cli.command("audit-verify")
    def audit_verify():
        """Check the audit log hash chain and external anchor."""
        ok, msg, n = audit.verify(db.get_db(), app.config["AUDIT_KEY"], app.config["AUDIT_HEAD_FILE"])
        click.echo(("OK: " if ok else "TAMPERING DETECTED: ") + msg + f" ({n} entries)")

    return app

if __name__ == "__main__":
    create_app().run(debug=False)
