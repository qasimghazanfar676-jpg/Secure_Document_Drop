import os
import io
import click
from werkzeug.datastructures import FileStorage
from flask import (
    Flask, render_template, session,
    redirect, url_for, request, flash,
    Response, abort
)
from dotenv import load_dotenv
from db import close_db, init_db, get_db, utcnow_str, client_ip
from auth import auth_bp, login_required
from validation import validate_upload, MIME_TYPES
from crypto_store import (
    save_encrypted,
    delete_file,
    load_decrypted,
    TamperedFileError
)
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
# Retrieve a document only if it belongs to the authenticated user
def get_owned_document(document_id):

    return get_db().execute(
        """
        SELECT *
        FROM documents
        WHERE id = ? AND owner_id = ?
        """,
        (document_id, session.get("user_id"))
    ).fetchone()


# Protected owner document preview
@app.route("/document/<int:document_id>/preview")
@login_required
def preview_document(document_id):

    document = get_owned_document(document_id)

    if document is None:
        abort(404)

    mime = document["mime"]

    if mime not in MIME_TYPES.values():
        abort(500)

    try:

        # Authenticate and decrypt the document in memory
        data = load_decrypted(document["stored_name"])

        if len(data) != document["size_bytes"]:
            abort(500)

    except TamperedFileError:

        app.logger.warning(
            "Stored document failed integrity verification: ID %s",
            document_id
        )

        abort(500)

    except (OSError, RuntimeError):

        app.logger.exception("Document preview failed")

        abort(500)

    # Revalidate PDFs before returning them to the browser
    if mime == "application/pdf":

        file_storage = FileStorage(
            stream=io.BytesIO(data),
            filename="preview.pdf",
            content_type=mime
        )

        ok, ext_or_error, _ = validate_upload(file_storage)

        if not ok or ext_or_error != "pdf":
            abort(400)

    # Return the decrypted document directly from memory
    response = Response(data, mimetype=mime)

    response.headers["Content-Disposition"] = "inline"

    return response


# Apply security headers to preview responses
@app.after_request
def protect_preview_response(response):

    if request.endpoint == "preview_document":

        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        if response.status_code == 200:
           response.headers["Content-Security-Policy"] = (
                 "sandbox; default-src 'none'; "
                 "frame-ancestors 'none'; base-uri 'none'"
        )
        else:
            response.headers["Content-Security-Policy"] = (
                 "default-src 'none'; style-src 'self'; "
                 "frame-ancestors 'none'; base-uri 'none'; "
                 "form-action 'self'"
          )

    return response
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
@app.errorhandler(400)
def bad_request(error):
    return render_template(
        "error.html",
        code=400,
        heading="Invalid Request",
        message="The requested operation could not be completed."
    ), 400