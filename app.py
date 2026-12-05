import os
import click
from flask import Flask, render_template
from dotenv import load_dotenv
from db import close_db, init_db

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

app.config["DATABASE_PATH"] = os.getenv(
    "DATABASE_PATH", "instance/app.db"
)
# Automatically close database connections
app.teardown_appcontext(close_db)


# Register a database initialization command
@app.cli.command("init-db")
def init_db_command():
    init_db()
    click.echo("Database initialized successfully.")
    # Home page route
@app.route("/")
def home():
    return render_template("home.html")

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
