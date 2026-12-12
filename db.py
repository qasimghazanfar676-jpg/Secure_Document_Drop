import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from flask import current_app, g, request


def get_db():
    # Create one database connection per application context
    if "db" not in g:
        db_path = Path(current_app.config["DATABASE_PATH"])
        db_path.parent.mkdir(parents=True, exist_ok=True)

        g.db = sqlite3.connect(db_path)
        g.db.row_factory = sqlite3.Row

        # Enable foreign key enforcement
        g.db.execute("PRAGMA foreign_keys = ON")

    return g.db


def close_db(error=None):
    # Close the connection when the context ends
    db = g.pop("db", None)

    if db is not None:
        db.close()


def init_db():
    db = get_db()

    # Read and execute the database schema
    schema_path = Path(__file__).resolve().parent / "schema.sql"

    db.executescript(schema_path.read_text(encoding="utf-8"))
    # Existing Week 2 databases must retain their rows. Serialize the migration.
    db.execute("BEGIN IMMEDIATE")
    try:
        columns = {row["name"] for row in db.execute("PRAGMA table_info(users)")}
        if "totp_last_step" not in columns:
            db.execute("ALTER TABLE users ADD COLUMN totp_last_step INTEGER")
        db.commit()
    except Exception:
        db.rollback()
        raise


def utcnow_str():
    # Generate a consistent UTC timestamp
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S"
    )


def client_ip():
    # Use the actual connection's IP address
    return request.remote_addr or "unknown"
