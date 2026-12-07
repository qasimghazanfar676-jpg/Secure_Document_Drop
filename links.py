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