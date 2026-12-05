import os
import click
from flask import (
    Flask, render_template, session,
    redirect, url_for, request, flash
)
from dotenv import load_dotenv
from db import close_db, init_db, get_db, utcnow_str, client_ip
from auth import auth_bp, login_required
from validation import validate_upload, MIME_TYPES
from crypto_store import save_encrypted, delete_file
from audit import log_event
# Load environment variables from the .env file
load_dotenv()

# Create the Flask application
app = Flask(__name__)

# Retrieve the session signing key
secret_key = os.getenv("SECRET_KEY")

# Prevent application startup if the key is missing
if not secret_key:
    raise RuntimeError("SECRET_KEY is missing. Configure your .env file.")

# Configure the application
app.config["SECRET_KEY"] = secret_key
# Session cookie security configuration
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

# Local development uses HTTP instead of HTTPS
app.config["SESSION_COOKIE_SECURE"] = False
# Maximum HTTP request size: 6 MiB
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
app.config["DATABASE_PATH"] = os.getenv(
    "DATABASE_PATH", "instance/app.db"
)
# Automatically close database connections
app.teardown_appcontext(close_db)
# Register authentication routes
app.register_blueprint(auth_bp)


# Register a database initialization command
@app.cli.command("init-db")
def init_db_command():
    init_db()
    click.echo("Database initialized successfully.")
    # Home page route
@app.route("/")
def home():
    return render_template("home.html")
# Protected user dashboard
@app.route("/dashboard")
@login_required
def dashboard():

    db = get_db()

    # Retrieve the authenticated user's information
    user = db.execute(
        "SELECT id, username FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    # Handle sessions belonging to nonexistent users
    if user is None:
        session.clear()
        return redirect(url_for("auth.login"))

       # Retrieve only documents owned by the authenticated user
    documents = db.execute(
        """
        SELECT id, original_name, mime, size_bytes, created_at
        FROM documents
        WHERE owner_id = ?
        ORDER BY created_at DESC, id DESC
        """,
        (user["id"],)
    ).fetchall()

    return render_template(
        "dashboard.html",
        username=user["username"],
        documents=documents
    )
# Protected document upload route
@app.route("/upload", methods=["GET", "POST"])
@login_required
def upload():

    db = get_db()

    # Verify that the authenticated user still exists
    user = db.execute(
        "SELECT id FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    if user is None:
        session.clear()
        return redirect(url_for("auth.login"))

    if request.method == "GET":
        return render_template("upload.html")

    # Retrieve the uploaded document
    file_storage = request.files.get("document")

    # Validate file content, extension and size
    ok, ext_or_error, data = validate_upload(file_storage)

    if not ok:
        flash(ext_or_error, "error")
        return render_template("upload.html"), 400

    original_name = file_storage.filename

    # Restrict filename length and reject control characters
    if (
        len(original_name) > 255
        or any(ord(char) < 32 or ord(char) == 127
               for char in original_name)
    ):
        flash("Invalid document filename.", "error")
        return render_template("upload.html"), 400

    mime = MIME_TYPES[ext_or_error]

    stored_name = None

    try:

        # Encrypt before writing to permanent storage
        stored_name = save_encrypted(data)

        # Store document metadata using parameterized SQL
        cursor = db.execute(
            """
            INSERT INTO documents (
                owner_id,
                original_name,
                stored_name,
                mime,
                size_bytes,
                created_at
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"],
                original_name,
                stored_name,
                mime,
                len(data),
                utcnow_str()
            )
        )

        document_id = cursor.lastrowid

        # Record upload event and commit the transaction
        log_event(
            None,
            "UPLOAD",
            client_ip(),
            detail=f"document_id={document_id}; owner_id={user['id']}"
        )

    except Exception:

        # Roll back pending database changes
        db.rollback()

        # Remove encrypted file if storage was successful
        if stored_name is not None:
            try:
                delete_file(stored_name)
            except Exception:
                app.logger.exception(
                    "Failed to clean up encrypted upload"
                )

        app.logger.exception("Document upload failed")

        flash(
            "Unable to upload document. Please try again.",
            "error"
        )

        return render_template("upload.html"), 500

    flash("Document uploaded securely.", "success")

    return redirect(url_for("dashboard"))
# Generic HTTP error handlers

@app.errorhandler(403)
def forbidden(error):
    return render_template(
        "error.html",
        code=403,
        heading="Access Denied",
        message="You do not have permission to access this resource."
    ), 403


@app.errorhandler(404)
def not_found(error):
    return render_template(
        "error.html",
        code=404,
        heading="Page Not Found",
        message="The requested resource could not be found."
    ), 404


@app.errorhandler(413)
def content_too_large(error):
    return render_template(
        "error.html",
        code=413,
        heading="File Too Large",
        message="The uploaded request exceeds the allowed size limit."
    ), 413


@app.errorhandler(500)
def internal_server_error(error):
    return render_template(
        "error.html",
        code=500,
        heading="Internal Server Error",
        message="Something went wrong. Please try again later."
    ), 500
