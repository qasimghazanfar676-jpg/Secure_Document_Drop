import os
import click
from flask import Flask, render_template, session, redirect, url_for
from dotenv import load_dotenv
from db import close_db, init_db, get_db
from auth import auth_bp, login_required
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

    return render_template(
        "dashboard.html",
        username=user["username"]
    )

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
