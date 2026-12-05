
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
    session
)

from db import get_db, utcnow_str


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
def register():

    if request.method == "GET":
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


@auth_bp.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    db = get_db()

    # Retrieve the user using a parameterized query
    user = db.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    ).fetchone()

    # HOOK WEEK 2: Check account lockout status

    # Verify the supplied credentials
    if user is None or not check_password(
        password, user["password_hash"]
    ):

        # HOOK WEEK 2: Register failed attempts
        # HOOK WEEK 2: Record failed login in audit log

        flash("Invalid username or password", "error")

        return render_template("login.html"), 401

    # HOOK WEEK 2: Reset failed attempts
    # HOOK WEEK 2: Record successful login
    # HOOK WEEK 3: TOTP verification

    # Session management will be implemented in Step 3

    # Clear previous session data before authentication
    session.clear()

    # Store the authenticated user's ID
    # Store the authenticated user's ID
    session["user_id"] = user["id"]

    return redirect(url_for("dashboard"))
@auth_bp.route("/logout", methods=["POST"])
def logout():

    # Remove all authentication and session data
    session.clear()

    return redirect(url_for("home"))