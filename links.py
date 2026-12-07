import hashlib
import secrets

from datetime import datetime, timedelta, timezone

from auth import hash_password


PURPOSES = (
    "Hostel admission",
    "Bank account opening",
    "Job application",
    "University admission",
    "Rental agreement",
    "Other",
)

EXPIRY_OPTIONS = {
    "1": 1,
    "24": 24,
    "48": 48,
    "168": 168,
}


def generate_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(
        token.encode("utf-8")
    ).hexdigest()


def new_public_id() -> str:
    return secrets.token_hex(3).upper()


def calculate_expiry(hours: int) -> str:
    return (
        datetime.now(timezone.utc)
        + timedelta(hours=hours)
    ).strftime("%Y-%m-%d %H:%M:%S")


def validate_link_form(form):

    recipient = form.get("recipient", "").strip()
    purpose = form.get("purpose", "")
    expiry = form.get("expiry", "")
    max_views = form.get("max_views", "")
    password = form.get("password", "")

    if not 1 <= len(recipient) <= 60:
        raise ValueError(
            "Recipient must contain 1 to 60 characters."
        )

    if any(ord(char) < 32 or ord(char) == 127
           for char in recipient):
        raise ValueError("Invalid recipient name.")

    if purpose not in PURPOSES:
        raise ValueError("Invalid sharing purpose.")

    if expiry not in EXPIRY_OPTIONS:
        raise ValueError("Invalid expiry duration.")

    if max_views not in ("1", "2"):
        raise ValueError("Maximum views must be 1 or 2.")

    password_hash = None

    if password:
        if len(password) < 6:
            raise ValueError(
                "Link password must contain at least 6 characters."
            )

        if len(password.encode("utf-8")) > 72:
            raise ValueError(
                "Link password exceeds the allowed length."
            )

        password_hash = hash_password(password)

    return {
        "recipient": recipient,
        "purpose": purpose,
        "expires_at": calculate_expiry(
            EXPIRY_OPTIONS[expiry]
        ),
        "max_views": int(max_views),
        "password_hash": password_hash,
    }


def get_link_status(link, now: str) -> str:

    if link["revoked"]:
        return "Revoked"

    if link["expires_at"] <= now:
        return "Expired"

    if link["view_count"] >= link["max_views"]:
        return "Used up"

    return "Active"
def find_link_by_token(db, token: str):

    return db.execute(
        """
        SELECT
            l.*,
            d.owner_id,
            d.stored_name,
            d.mime,
            d.size_bytes
        FROM links AS l
        JOIN documents AS d
            ON d.id = l.document_id
        WHERE l.token_hash = ?
        """,
        (hash_token(token),)
    ).fetchone()


def claim_link_view(
    db,
    link_id: int,
    now: str,
    expected_password_hash: str | None = None,
    expected_token_hash: str | None = None
) -> bool:

    cursor = db.execute(
        """
        UPDATE links
        SET view_count = view_count + 1
        WHERE id = ?
          AND view_count < max_views
          AND revoked = 0
          AND expires_at > ?
          AND password_hash IS ?
          AND token_hash = ?
        """,
        (
            link_id,
            now,
            expected_password_hash,
            expected_token_hash
        )
    )

    db.commit()

    return cursor.rowcount == 1
def get_link_audit_detail(link) -> str:

    return (
        f"document_id={link['document_id']}; "
        f"owner_id={link['owner_id']}"
    )