import re
import sqlite3
import bcrypt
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


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute", per_method=False)
def login():
    if request.method in ("GET", "HEAD"):
        return render_template("login.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    session.clear()
    db = get_db()

    try:
        user = db.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        if user is None or is_locked(user):
            return _reject_login()

        if not check_password(password, user["password_hash"]):
            # The helper atomically counts failures and commits its own update.
            register_failure(db, user["id"])
            return _reject_login()

        # Serialize the final authorization decision against concurrent failures.
        # bcrypt has already run, so the SQLite write reservation stays short.
        db.execute("BEGIN IMMEDIATE")
        fresh = db.execute(
            "SELECT * FROM users WHERE id = ?", (user["id"],)
        ).fetchone()

        if (fresh is None or fresh["password_hash"] != user["password_hash"]
                or is_locked(fresh)):
            db.rollback()
            return _reject_login()

        # This helper commits the RELATED authorization transaction. There is
        # no unrelated database work pending on this request's connection.
        reset_failures(db, fresh["id"])
        log_event(None, "LOGIN", client_ip(), detail="login successful")

    except Exception:
        db.rollback()
        current_app.logger.error("Authentication processing failed")
        abort(500)

    # Week 3 will introduce the TOTP challenge before session establishment.
    session["user_id"] = fresh["id"]
    return redirect(url_for("dashboard"))


@auth_bp.route("/logout", methods=["POST"])
def logout():

    # Remove all authentication and session data
    session.clear()

    return redirect(url_for("home"))
