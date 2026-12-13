import os
import io
import click
import logging
from auth import check_password
from werkzeug.datastructures import FileStorage
from flask import (
    Flask, render_template, session,
    redirect, url_for, request, flash,
    Response, abort
)
from dotenv import load_dotenv
from flask_wtf.csrf import CSRFProtect, CSRFError
from db import close_db, init_db, get_db, utcnow_str, client_ip
from auth import auth_bp, login_required
from validation import validate_upload, MIME_TYPES
from crypto_store import (
    save_encrypted,
    delete_file,
    load_decrypted,
    TamperedFileError
)
from audit import log_event, get_owner_audit_logs, get_owner_alerts
from leak_trace import trace_leak
from ratelimit import limiter, init_limiter
import sqlite3
import secrets

from links import (
    PURPOSES,
    generate_token,
    hash_token,
    new_public_id,
    validate_link_form,
    get_link_status
)
from watermark import apply_watermark

from links import (
    find_link_by_token,
    claim_link_view,
    get_link_audit_detail
)
# Load environment variables from the .env file
load_dotenv()

# Create the Flask application
app = Flask(__name__)

class RecipientAccessLogFilter(logging.Filter):

    def filter(self, record):

        return "/s/" not in record.getMessage()


logging.getLogger("werkzeug").addFilter(
    RecipientAccessLogFilter()
)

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

# Local development uses HTTP; HTTPS deployments must explicitly enable Secure.
secure_cookie = os.getenv("SESSION_COOKIE_SECURE", "false").strip().lower()
if secure_cookie not in ("true", "false"):
    raise RuntimeError("SESSION_COOKIE_SECURE must be true or false.")
app.config["SESSION_COOKIE_SECURE"] = secure_cookie == "true"
app.config["WTF_CSRF_ENABLED"] = True
app.config["WTF_CSRF_TIME_LIMIT"] = 3600
app.config["WTF_CSRF_SSL_STRICT"] = True
# Maximum HTTP request size: 6 MiB
app.config["MAX_CONTENT_LENGTH"] = 6 * 1024 * 1024
app.config["DATABASE_PATH"] = os.getenv(
    "DATABASE_PATH", "instance/app.db"
)
# Automatically close database connections
app.teardown_appcontext(close_db)
# Register authentication routes
init_limiter(app)
csrf = CSRFProtect(app)


@app.errorhandler(CSRFError)
def csrf_rejected(error):
    return render_template(
        "error.html", code=400, heading="Request Verification Failed",
        message="The security token is missing, invalid or expired. Reload the form and try again."
    ), 400


@app.after_request
def security_headers(response):
    # Existing recipient and owner-preview policies remain more restrictive.
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'none'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'; object-src 'none'"
    )
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
        # Flask-WTF checks the HTTPS Referer on POST. Allow it only to this origin.
        if response.mimetype == "text/html":
            response.headers["Referrer-Policy"] = "same-origin"
    if request.endpoint != "static" or response.status_code >= 400:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
    return response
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
        "SELECT id, username, totp_enabled FROM users WHERE id = ?",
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
        documents=documents,
        totp_enabled=bool(user["totp_enabled"]),
        has_owner_alerts=bool(get_owner_alerts(user["id"]))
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


def get_owned_document_or_404(doc_id):
    document = get_owned_document(doc_id)
    if document is None:
        abort(404)
    return document


def get_owned_link_or_404(link_id: int):

    link = get_db().execute(
        """
        SELECT l.*, d.owner_id, d.original_name
        FROM links AS l
        JOIN documents AS d
            ON d.id = l.document_id
        WHERE l.id = ?
          AND d.owner_id = ?
        """,
        (
            link_id,
            session.get("user_id")
        )
    ).fetchone()

    if link is None:
        abort(404)

    return link


@app.route(
    "/links/<int:link_id>/revoke",
    methods=["POST"]
)
@login_required
def revoke_link(link_id):

    db = get_db()

    try:

        db.execute("BEGIN IMMEDIATE")

        link = get_owned_link_or_404(link_id)

        document_id = link["document_id"]

        if link["revoked"]:

            db.rollback()

            flash(
                "This sharing link is already revoked.",
                "success"
            )

            return redirect(
                url_for(
                    "share_document",
                    doc_id=document_id
                )
            )

        db.execute(
            """
            UPDATE links
            SET revoked = 1
            WHERE id = ?
            """,
            (link_id,)
        )

        log_event(
            link_id,
            "REVOKE",
            client_ip(),
            detail=get_link_audit_detail(link)
        )

    except Exception as error:

        db.rollback()

        if getattr(error, "code", None) == 404:
            raise

        app.logger.error("Link revocation failed")

        abort(500)

    flash(
        "Sharing link revoked successfully.",
        "success"
    )

    return redirect(
        url_for(
            "share_document",
            doc_id=document_id
        )
    )


@app.route(
    "/documents/<int:doc_id>/delete",
    methods=["GET", "POST"]
)
@login_required
def delete_document(doc_id):

    db = get_db()

    document = get_owned_document_or_404(doc_id)

    if request.method == "GET":

        link_count = db.execute(
            """
            SELECT COUNT(*) AS total
            FROM links
            WHERE document_id = ?
            """,
            (doc_id,)
        ).fetchone()["total"]

        return render_template(
            "delete_confirm.html",
            document=document,
            link_count=link_count
        )

    if request.method != "POST":
        abort(405)

    if request.form.get("confirm") != "yes":

        flash(
            "Document deletion must be confirmed.",
            "error"
        )

        return redirect(
            url_for(
                "delete_document",
                doc_id=doc_id
            )
        )

    try:

        db.execute("BEGIN IMMEDIATE")

        document = get_owned_document_or_404(doc_id)

        stored_name = document["stored_name"]

        audit_detail = (
            f"document_id={doc_id}; "
            f"owner_id={document['owner_id']}"
        )

        # Remove sharing links before their parent document.
        db.execute(
            """
            DELETE FROM links
            WHERE document_id = ?
            """,
            (doc_id,)
        )

        db.execute(
            """
            DELETE FROM documents
            WHERE id = ?
              AND owner_id = ?
            """,
            (
                doc_id,
                session["user_id"]
            )
        )

        # Invalidate access before removing encrypted storage.
        db.commit()

    except Exception as error:

        db.rollback()

        if getattr(error, "code", None) == 404:
            raise

        app.logger.error(
            "Document database deletion failed"
        )

        abort(500)

    try:

        delete_file(stored_name)

    except Exception:

        app.logger.error(
            "Encrypted storage cleanup failed for document ID %s",
            doc_id
        )

        try:

            log_event(
                None,
                "FAILED",
                client_ip(),
                detail=(
                    f"{audit_detail}; "
                    "reason=storage cleanup failure"
                )
            )

        except Exception:

            db.rollback()

        abort(500)

    try:

        log_event(
            None,
            "DELETE",
            client_ip(),
            detail=audit_detail
        )

    except Exception:

        db.rollback()

        app.logger.error(
            "Document deletion audit failed"
        )

        abort(500)

    flash(
        "Document and associated sharing links deleted.",
        "success"
    )

    return redirect(url_for("dashboard"))


@app.route(
    "/documents/<int:doc_id>/share",
    methods=["GET", "POST"]
)
@login_required
def share_document(doc_id):

    document = get_owned_document_or_404(doc_id)
    db = get_db()

    def show_form(status=200):

        rows = db.execute(
            """
            SELECT
                id,
                public_id,
                recipient,
                purpose,
                expires_at,
                max_views,
                view_count,
                revoked,
                created_at,
                password_hash IS NOT NULL
                    AS password_protected
            FROM links
            WHERE document_id = ?
            ORDER BY created_at DESC, id DESC
            """,
            (doc_id,)
        ).fetchall()

        now = utcnow_str()

        document_links = [
            {
                **dict(row),
                "status": get_link_status(row, now)
            }
            for row in rows
        ]

        form_nonce = secrets.token_urlsafe(24)

        session["share_form_nonce"] = form_nonce

        return render_template(
            "share.html",
            document=document,
            links=document_links,
            purposes=PURPOSES,
            form_nonce=form_nonce
        ), status

    if request.method == "GET":
        return show_form()

    expected_nonce = session.pop(
        "share_form_nonce", None
    )

    supplied_nonce = request.form.get(
        "form_nonce", ""
    )

    if (
        not expected_nonce
        or not secrets.compare_digest(
            expected_nonce,
            supplied_nonce
        )
    ):
        flash(
            "This form has expired. Please try again.",
            "error"
        )
        return show_form(400)

    try:
        values = validate_link_form(request.form)

    except ValueError as error:
        flash(str(error), "error")
        return show_form(400)

    try:

        # Reserve a write transaction before checking IDs.
        db.execute("BEGIN IMMEDIATE")

        if get_owned_document(doc_id) is None:
            db.rollback()
            abort(404)

        for _ in range(10):

            token = generate_token()
            token_hash = hash_token(token)
            public_id = new_public_id()

            try:

                cursor = db.execute(
                    """
                    INSERT INTO links (
                        public_id,
                        document_id,
                        token_hash,
                        recipient,
                        purpose,
                        expires_at,
                        max_views,
                        password_hash,
                        created_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        public_id,
                        doc_id,
                        token_hash,
                        values["recipient"],
                        values["purpose"],
                        values["expires_at"],
                        values["max_views"],
                        values["password_hash"],
                        utcnow_str()
                    )
                )

                break

            except sqlite3.IntegrityError as error:

                if str(error) not in (
                    "UNIQUE constraint failed: links.public_id",
                    "UNIQUE constraint failed: links.token_hash"
                ):
                    raise

        else:
            raise RuntimeError(
                "Unable to generate a unique link."
            )

        link_id = cursor.lastrowid

        log_event(
            link_id,
            "LINK_CREATE",
            client_ip(),
            detail=(
                f"document_id={doc_id}; "
                f"owner_id={document['owner_id']}"
            )
        )

    except Exception as error:

        db.rollback()

        if getattr(error, "code", None) == 404:
            raise

        app.logger.error("Link creation failed")

        abort(500)

    share_url = f"http://127.0.0.1:5000/s/{token}"

    return render_template(
        "share_result.html",
        document=document,
        share_url=share_url,
        public_id=public_id,
        recipient=values["recipient"],
        purpose=values["purpose"],
        expires_at=values["expires_at"],
        max_views=values["max_views"],
        password_protected=(
            values["password_hash"] is not None
        )
    )


@app.after_request
def protect_sharing_response(response):

    if request.endpoint == "share_document":

        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"

    return response
@app.route("/s/<token>", methods=["GET", "POST"])
@limiter.limit("20 per minute", per_method=False)
def recipient_access(token):

    # HEAD requests must not consume views.
    if request.method not in ("GET", "POST"):
        abort(405)

    db = get_db()

    link = find_link_by_token(db, token)

    if link is None:

        log_event(
            None,
            "FAILED",
            client_ip(),
            detail="unknown token"
        )

        abort(404)

    audit_detail = get_link_audit_detail(link)

    # Reject unavailable links before password verification.
    if get_link_status(link, utcnow_str()) != "Active":

        log_event(
            link["id"],
            "FAILED",
            client_ip(),
            detail=f"{audit_detail}; reason=unavailable link"
        )

        abort(410)

    password_hash = link["password_hash"]

    if password_hash is not None:

        # Display the password form without consuming a view.
        if request.method == "GET":

            return render_template(
                "link_password.html",
                error_message=None
            )

        password = request.form.get("password", "")

        password_valid = False

        if password and len(password.encode("utf-8")) <= 72:

            password_valid = check_password(
                password,
                password_hash
            )

        if not password_valid:

            log_event(
                link["id"],
                "FAILED",
                client_ip(),
                detail=f"{audit_detail}; reason=link password"
            )

            return render_template(
                "link_password.html",
                error_message="Invalid link password."
            ), 401

    elif request.method == "POST":

        # Password-free links use ordinary GET access.
        abort(405)

    # Claim a view only after successful authorization.
    if not claim_link_view(
        db,
        link["id"],
        utcnow_str(),
        expected_password_hash=password_hash,
        expected_token_hash=link["token_hash"]
    ):

        log_event(
            link["id"],
            "FAILED",
            client_ip(),
            detail=f"{audit_detail}; reason=view claim rejected"
        )

        abort(410)
    try:

        data = load_decrypted(
            link["stored_name"]
        )

        if len(data) != link["size_bytes"]:

            raise RuntimeError(
                "Document size mismatch"
            )

        info = {
            "purpose": link["purpose"],
            "recipient": link["recipient"],
            "link_public_id": link["public_id"],
            "viewed_at": utcnow_str(),
            "ip": client_ip()
        }

        watermarked_data, output_mime = apply_watermark(
            data,
            link["mime"],
            info
        )

        if (
            output_mime != "image/png"
            or not isinstance(watermarked_data, bytes)
            or not watermarked_data.startswith(
                b"\x89PNG\r\n\x1a\n"
            )
            or watermarked_data == data
        ):

            raise RuntimeError(
                "Invalid watermark output"
            )

        log_event(
            link["id"],
            "VIEW",
            client_ip(),
            detail=audit_detail
        )

    except Exception:

        db.rollback()

        app.logger.error(
            "Recipient document processing failed"
        )

        try:

            log_event(
                link["id"],
                "FAILED",
                client_ip(),
                detail=(
                    f"{audit_detail}; "
                    "reason=document processing failure"
                )
            )

        except Exception:

            db.rollback()

            app.logger.error(
                "Recipient failure audit could not be recorded"
            )

        abort(500)

    response = Response(
        watermarked_data,
        mimetype=output_mime
    )

    response.headers["Content-Disposition"] = "inline"

    return response

@app.route("/leak-trace", methods=["GET", "POST"])
@login_required
def leak_trace():
    user = get_db().execute(
        "SELECT id FROM users WHERE id = ?",
        (session["user_id"],)
    ).fetchone()

    if user is None:
        session.clear()
        return redirect(url_for("auth.login"))

    result = None

    if request.method == "POST":
        try:
            result = trace_leak(
                request.files.get("document"),
                session["user_id"]
            )
        except TypeError:
            app.logger.error("Leak trace processing failed")
            abort(500)

    response = app.make_response(
        render_template("leak_trace.html", result=result)
    )
    response.headers["Cache-Control"] = "no-store"
    return response


@app.after_request
def protect_recipient_response(response):

    if request.endpoint == "leak_trace":
        response.headers["Cache-Control"] = "no-store"

    if request.endpoint == "recipient_access":

        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        if (
            response.status_code == 200
            and response.mimetype == "image/png"
        ):

            response.headers["Content-Security-Policy"] = (
                "sandbox; default-src 'none'; "
                "frame-ancestors 'none'; "
                "base-uri 'none'"
            )

        else:

            response.headers["Content-Security-Policy"] = (
                "default-src 'none'; "
                "style-src 'self'; "
                "frame-ancestors 'none'; "
                "base-uri 'none'; "
                "form-action 'self'"
            )

    return response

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


@app.route("/audit", methods=["GET"])
@login_required
def activity_log():
    user = get_db().execute(
        "SELECT id FROM users WHERE id = ?",
        (session.get("user_id"),)
    ).fetchone()
    if user is None:
        session.clear()
        return redirect(url_for("auth.login"))

    return render_template(
        "audit.html", logs=get_owner_audit_logs(user["id"])
    )


@app.after_request
def protect_audit_response(response):
    if request.endpoint == "activity_log" or response.status_code == 429:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
    return response


@app.errorhandler(429)
def too_many_requests(error):
    return render_template(
        "error.html",
        code=429,
        heading="Too Many Requests",
        message="Too many requests. Please try again later."
    ), 429


# Generic HTTP error handlers
@app.errorhandler(410)
def link_unavailable(error):

    return render_template(
        "error.html",
        code=410,
        heading="Link Unavailable",
        message=(
            "This sharing link is no longer available."
        )
    ), 410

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
