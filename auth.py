import re
import sqlite3
import bcrypt
import base64
import hashlib
import io
import secrets
from time import time

import pyotp
import qrcode
from functools import wraps

from flask import (
    Blueprint,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    session,
    abort,
    current_app
)

from db import get_db, utcnow_str, client_ip
from audit import log_event
from ratelimit import limiter, is_locked, register_failure, reset_failures


# Create the authentication blueprint
auth_bp = Blueprint("auth", __name__)


# Username validation pattern
USERNAME_PATTERN = re.compile(r"[A-Za-z0-9_]{3,30}")

def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")

    if len(password_bytes) > 72:
        raise ValueError("Password exceeds bcrypt's byte limit.")

    return bcrypt.hashpw(
        password_bytes,
        bcrypt.gensalt()
    ).decode("utf-8")


def check_password(password: str, password_hash: str) -> bool:
    password_bytes = password.encode("utf-8")

    if len(password_bytes) > 72:
        return False

    try:
        return bcrypt.checkpw(
            password_bytes,
            password_hash.encode("utf-8")
        )
    except ValueError:
        return False
    # Protect routes that require authentication
def login_required(view):

    @wraps(view)
    def wrapped_view(*args, **kwargs):

        # Check whether the user is authenticated
        if session.get("user_id") is None:

            flash("Please log in to continue.", "warning")

            return redirect(url_for("auth.login"))

        # Execute the original route
        return view(*args, **kwargs)

    return wrapped_view
@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per minute", per_method=False)
def register():

    if request.method in ("GET", "HEAD"):
        return render_template("register.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    confirm_password = request.form.get("confirm_password", "")

    # Validate username
    if not USERNAME_PATTERN.fullmatch(username):
        flash(
            "Username must contain 3 to 30 letters, digits or underscores.",
            "error"
        )
        return render_template("register.html"), 400

    # Validate minimum password length
    if len(password) < 10:
        flash(
            "Password must contain at least 10 characters.",
            "error"
        )
        return render_template("register.html"), 400

    # Enforce bcrypt's maximum password length
    password_bytes = password.encode("utf-8")

    if len(password_bytes) > 72:
        flash(
            "Password must not exceed 72 UTF-8 bytes.",
            "error"
        )
        return render_template("register.html"), 400

    # Verify password confirmation
    if password != confirm_password:
        flash("Passwords do not match.", "error")
        return render_template("register.html"), 400

 # Generate a salted bcrypt password hash
    password_hash = hash_password(password)

    db = get_db()

    try:
        # Insert user using a parameterized SQL query
        db.execute(
            """
            INSERT INTO users (
                username,
                password_hash,
                created_at
            )
            VALUES (?, ?, ?)
            """,
            (username, password_hash, utcnow_str())
        )

        db.commit()

    except sqlite3.IntegrityError:
        db.rollback()

        flash(
            "Unable to create account with the provided details.",
            "error"
        )

        return render_template("register.html"), 400

    flash("Account created successfully. You can now log in.", "success")

    # Login route will be implemented in Step 2
    return redirect(url_for("auth.login"))


def _reject_login():
    # Global authentication events must not be attributed to document owners.
    log_event(None, "FAILED", client_ip(), detail="login rejected")
    flash("Invalid credentials, or the account is temporarily locked.", "error")
    return render_template("login.html"), 401


TOTP_DIGITS = 6
TOTP_INTERVAL = 30
TOTP_VALID_WINDOW = 1
PENDING_LOGIN_SECONDS = 300
TOTP_ISSUER = "Secure Document Drop"


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def build_totp_qr(secret: str, username: str) -> bytes:
    uri = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_INTERVAL).provisioning_uri(
        name=username, issuer_name=TOTP_ISSUER
    )
    with io.BytesIO() as output:
        qrcode.make(uri).save(output, format="PNG")
        return output.getvalue()


def _matched_step(secret: str, code: str) -> int | None:
    if not isinstance(code, str) or not re.fullmatch(r"[0-9]{6}", code):
        return None
    try:
        totp = pyotp.TOTP(secret, digits=TOTP_DIGITS, interval=TOTP_INTERVAL)
        step = int(time()) // TOTP_INTERVAL
        # Prefer the newest matching step in the rare event of a collision.
        for candidate in range(step + TOTP_VALID_WINDOW, step - TOTP_VALID_WINDOW - 1, -1):
            if candidate >= 0 and secrets.compare_digest(totp.generate_otp(candidate), code):
                return candidate
    except (ValueError, TypeError, AttributeError):
        return None
    return None


def verify_totp(secret: str, code: str) -> bool:
    return _matched_step(secret, code) is not None


def _credential_stamp(user) -> str:
    # Invalidate an outstanding challenge if the password or enrolled secret changes.
    material = repr((user["password_hash"], user["totp_enabled"], user["totp_secret"]))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _user(db, user_id):
    return db.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()


def _token_hash(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _challenge(db, kind, user_id):
    token = session.get(f"{kind}_challenge")
    if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        return None
    return db.execute(
        "SELECT * FROM auth_challenges WHERE token_hash = ? AND kind = ? "
        "AND user_id = ? AND expires_at > ?",
        (_token_hash(token), kind, user_id, int(time())),
    ).fetchone()


def _delete_challenge(db, kind):
    token = session.get(f"{kind}_challenge")
    if isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        db.execute("DELETE FROM auth_challenges WHERE token_hash = ? AND kind = ?",
                   (_token_hash(token), kind))


def _clear_challenges(db):
    for kind in ("login", "setup"):
        _delete_challenge(db, kind)
    db.commit()
    session.clear()


def _create_challenge(db, kind, user, enrollment_secret=None):
    now = int(time())
    token = secrets.token_urlsafe(32)
    db.execute("DELETE FROM auth_challenges WHERE expires_at <= ?", (now,))
    _delete_challenge(db, kind)
    # One live challenge of each kind per account; a new login invalidates old ones.
    db.execute("DELETE FROM auth_challenges WHERE user_id = ? AND kind = ?",
               (user["id"], kind))
    db.execute(
        "INSERT INTO auth_challenges (token_hash, user_id, kind, credential_stamp, "
        "enrollment_secret, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        (_token_hash(token), user["id"], kind, _credential_stamp(user),
         enrollment_secret, now + PENDING_LOGIN_SECONDS),
    )
    db.commit()
    session[f"{kind}_challenge"] = token
    return now


def _pending_invalid():
    _clear_challenges(get_db())
    flash("Please log in again to continue.", "warning")
    return redirect(url_for("auth.login"))


def _finish_login(db, user_id):
    # Called inside a related BEGIN IMMEDIATE authorization transaction.
    # reset_failures commits; audit commits too. No unrelated writes are pending.
    reset_failures(db, user_id)
    log_event(None, "LOGIN", client_ip(), detail="login successful")
    session.clear()
    session["user_id"] = user_id
    return redirect(url_for("dashboard"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", per_method=False)
def login():
    if request.method in ("GET", "HEAD"):
        return render_template("login.html")
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    db = get_db()
    try:
        _clear_challenges(db)
        user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        if user is None or is_locked(user):
            return _reject_login()
        if not check_password(password, user["password_hash"]):
            register_failure(db, user["id"])
            return _reject_login()
        db.execute("BEGIN IMMEDIATE")
        fresh = _user(db, user["id"])
        if fresh is None or fresh["password_hash"] != user["password_hash"] or is_locked(fresh):
            db.rollback()
            return _reject_login()
        if fresh["totp_enabled"]:
            if not fresh["totp_secret"]:
                db.rollback()
                return _reject_login()
            # Do not reset failures or log LOGIN at the password-only stage.
            session["pending_user_id"] = fresh["id"]
            session["pending_login_at"] = _create_challenge(db, "login", fresh)
            return redirect(url_for("auth.login_2fa"))
        return _finish_login(db, fresh["id"])
    except Exception:
        db.rollback()
        session.clear()
        current_app.logger.error("Authentication processing failed")
        abort(500)


@auth_bp.route("/login/2fa", methods=["GET", "POST"])
@limiter.limit("10 per minute", per_method=False)
def login_2fa():
    db = get_db()
    user_id = session.get("pending_user_id")
    if session.get("user_id") is not None:
        return redirect(url_for("dashboard"))
    if type(user_id) is not int:
        return _pending_invalid()
    try:
        if request.method == "POST":
            db.execute("BEGIN IMMEDIATE")
        user = _user(db, user_id)
        challenge = _challenge(db, "login", user_id)
        if (user is None or challenge is None or not user["totp_enabled"]
                or not user["totp_secret"] or is_locked(user)
                or challenge["credential_stamp"] != _credential_stamp(user)):
            db.rollback()
            return _pending_invalid()
        if request.method in ("GET", "HEAD"):
            return render_template("2fa_login.html")
        step = _matched_step(user["totp_secret"], request.form.get("code", ""))
        if step is None or (user["totp_last_step"] is not None and step <= user["totp_last_step"]):
            # The helper commits the failure transaction. No unrelated writes exist.
            register_failure(db, user_id)
            log_event(None, "FAILED", client_ip(), detail="totp")
            if is_locked(_user(db, user_id)):
                _clear_challenges(db)
                return render_template("login.html"), 401
            flash("Invalid or already used verification code.", "error")
            return render_template("2fa_login.html"), 401
        db.execute("UPDATE users SET totp_last_step = ? WHERE id = ?", (step, user_id))
        db.execute("DELETE FROM auth_challenges WHERE user_id = ? AND kind = 'login'", (user_id,))
        return _finish_login(db, user_id)
    except Exception:
        db.rollback()
        session.clear()
        current_app.logger.error("Second-factor authentication failed")
        abort(500)


def _setup_page(user, challenge, status=200):
    secret = challenge["enrollment_secret"]
    qr = base64.b64encode(build_totp_qr(secret, user["username"])).decode("ascii")
    return render_template("2fa_setup.html", secret=secret, qr=qr), status


@auth_bp.route("/2fa/setup", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per minute", per_method=False)
def setup_2fa():
    db = get_db()
    user_id = session["user_id"]
    try:
        user = _user(db, user_id)
        if user is None or is_locked(user):
            return _pending_invalid()
        if user["totp_enabled"]:
            flash("Two-factor authentication is already enabled.", "warning")
            return redirect(url_for("dashboard"))
        if request.method in ("GET", "HEAD"):
            if request.method == "HEAD":
                return "", 200
            db.execute("BEGIN IMMEDIATE")
            user = _user(db, user_id)
            if user is None or user["totp_enabled"] or is_locked(user):
                db.rollback()
                return redirect(url_for("dashboard"))
            challenge = _challenge(db, "setup", user_id)
            if challenge is None or challenge["credential_stamp"] != _credential_stamp(user):
                _create_challenge(db, "setup", user, generate_totp_secret())
                challenge = _challenge(db, "setup", user_id)
            else:
                db.commit()
            return _setup_page(user, challenge)
        password_ok = check_password(request.form.get("password", ""), user["password_hash"])
        db.execute("BEGIN IMMEDIATE")
        fresh = _user(db, user_id)
        challenge = _challenge(db, "setup", user_id)
        if (fresh is None or fresh["totp_enabled"] or is_locked(fresh) or challenge is None
                or challenge["credential_stamp"] != _credential_stamp(fresh)
                or user["password_hash"] != fresh["password_hash"]):
            db.rollback()
            flash("Enrollment expired or unavailable. Please start again.", "warning")
            return redirect(url_for("auth.setup_2fa"))
        step = _matched_step(challenge["enrollment_secret"], request.form.get("code", ""))
        if not password_ok or step is None:
            register_failure(db, user_id)
            log_event(None, "FAILED", client_ip(), detail="totp setup")
            if is_locked(_user(db, user_id)):
                _clear_challenges(db)
                return render_template("login.html"), 401
            flash("Invalid password or verification code.", "error")
            return _setup_page(fresh, challenge, 401)
        db.execute("UPDATE users SET totp_secret = ?, totp_enabled = 1, totp_last_step = ? WHERE id = ?",
                   (challenge["enrollment_secret"], step, user_id))
        db.execute("DELETE FROM auth_challenges WHERE user_id = ?", (user_id,))
        reset_failures(db, user_id)
        session.pop("setup_challenge", None)
        flash("Two-factor authentication enabled. Keep your authenticator available.", "success")
        return redirect(url_for("dashboard"))
    except Exception:
        db.rollback()
        current_app.logger.error("Two-factor enrollment failed")
        abort(500)


@auth_bp.route("/2fa/disable", methods=["GET", "POST"])
@login_required
@limiter.limit("10 per minute", per_method=False)
def disable_2fa():
    db = get_db()
    user_id = session["user_id"]
    try:
        user = _user(db, user_id)
        if user is None or is_locked(user):
            return _pending_invalid()
        if not user["totp_enabled"]:
            return redirect(url_for("dashboard"))
        if request.method in ("GET", "HEAD"):
            return render_template("2fa_disable.html")
        password_ok = check_password(request.form.get("password", ""), user["password_hash"])
        db.execute("BEGIN IMMEDIATE")
        fresh = _user(db, user_id)
        if (fresh is None or not fresh["totp_enabled"] or is_locked(fresh)
                or _credential_stamp(fresh) != _credential_stamp(user)):
            db.rollback()
            return _pending_invalid()
        step = _matched_step(fresh["totp_secret"], request.form.get("code", ""))
        if (not password_ok or step is None or
                (fresh["totp_last_step"] is not None and step <= fresh["totp_last_step"])):
            register_failure(db, user_id)
            log_event(None, "FAILED", client_ip(), detail="totp disable")
            if is_locked(_user(db, user_id)):
                _clear_challenges(db)
                return render_template("login.html"), 401
            flash("Invalid password or verification code.", "error")
            return render_template("2fa_disable.html"), 401
        db.execute("UPDATE users SET totp_enabled = 0, totp_secret = NULL, totp_last_step = NULL WHERE id = ?",
                   (user_id,))
        db.execute("DELETE FROM auth_challenges WHERE user_id = ?", (user_id,))
        reset_failures(db, user_id)
        session.pop("setup_challenge", None)
        flash("Two-factor authentication disabled.", "success")
        return redirect(url_for("dashboard"))
    except Exception:
        db.rollback()
        current_app.logger.error("Two-factor disabling failed")
        abort(500)


@auth_bp.route("/logout", methods=["POST"])
def logout():
    _clear_challenges(get_db())
    return redirect(url_for("home"))


@auth_bp.after_app_request
def protect_auth_response(response):
    if request.blueprint == "auth":
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
    return response
