"""Audit logging and the owner-specific audit query (Person 2).

Public interface (fixed by the Week 2 contract):
    log_event(link_id: int | None, action: str, ip: str, detail: str | None = None) -> None
    check_alert(ip) -> None                          existing stub, automated alerts are Week 3
    get_owner_audit_logs(owner_id: int) -> list[dict]

Ownership metadata
------------------
Document-associated events carry server-generated metadata at the START of detail:

    document_id=<integer>; owner_id=<integer>[; reason=<free text>]

The IDs come from trusted database rows, never from request input. Owner filtering
parses only those first two fields with an exact pattern. It never searches the text
for an owner ID, so owner 1 cannot see owner 11's rows, and a reason that happens to
contain "owner_id=1" cannot forge ownership. Events without this metadata (for example
a failed login or an unknown token) belong to nobody and never appear in an owner view.
Rows are never deleted here, so history survives deleting a document or link.
"""

import re

from db import get_db, utcnow_str

ACTIONS = frozenset(
    {"UPLOAD", "LINK_CREATE", "VIEW", "FAILED", "REVOKE", "DELETE", "LOGIN", "ALERT"}
)

MAX_DETAIL_LENGTH = 500
MAX_IP_LENGTH = 64

# Exactly "document_id=<n>; owner_id=<n>" at the start, then either the end of the text
# or "; " and further fields. [0-9] (not \d) so that non-ASCII digits never match, and no
# leading zeros so that "owner_id=01" is not read as owner 1.
_OWNERSHIP = re.compile(
    r"document_id=(0|[1-9][0-9]{0,17}); owner_id=(0|[1-9][0-9]{0,17})(?:; |\Z)"
)

# Secrets must never reach the log. Instead of trusting every caller, long token-like
# runs (a 43-character link token, a 64-character SHA-256 hex digest, a Fernet or DOC_KEY
# value) and bcrypt hashes are replaced before the row is written.
_SECRET_LIKE = re.compile(r"\$2[abxy]\$[0-9]{2}\$[./A-Za-z0-9]{20,}|[A-Za-z0-9_\-+/=]{32,}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _clean(text, limit):
    text = _CONTROL.sub(" ", text)
    text = _SECRET_LIKE.sub("[redacted]", text)
    return text[:limit]


def log_event(link_id, action, ip, detail=None):
    """Insert one audit_log row (UTC time) and commit. Needs a Flask app context.

    Commits the shared connection, so callers must not rely on an outer transaction
    staying open afterwards. A FAILED event also runs the alert check.
    Raises ValueError for an unknown action or malformed link_id, ip or detail.
    """
    if action not in ACTIONS:
        raise ValueError(f"Unknown audit action: {action!r}")
    if link_id is not None and (isinstance(link_id, bool) or not isinstance(link_id, int)):
        raise ValueError("link_id must be an integer or None")
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError("ip must be a non-empty string")
    if detail is not None and not isinstance(detail, str):
        raise ValueError("detail must be a string or None")

    ip = _clean(ip, MAX_IP_LENGTH)
    if detail is not None:
        detail = _clean(detail, MAX_DETAIL_LENGTH)

    db = get_db()
    db.execute(
        "INSERT INTO audit_log (link_id, action, ip, time, detail) VALUES (?, ?, ?, ?, ?)",
        (link_id, action, ip, utcnow_str(), detail),
    )
    db.commit()
    if action == "FAILED":
        check_alert(ip)


def check_alert(ip):
    """Week 3: raise an ALERT row when one IP has 5 FAILED events in 10 minutes."""
    return None


def _owner_of(detail):
    """The owner_id recorded in detail's ownership metadata, or None if it has none."""
    if not isinstance(detail, str):
        return None
    match = _OWNERSHIP.match(detail)
    return int(match.group(2)) if match else None


def get_owner_audit_logs(owner_id):
    """All audit rows attributed to owner_id, newest first, as plain dicts.

    Each dict has id, link_id, action, ip, time, detail. Needs a Flask app context.
    """
    if isinstance(owner_id, bool) or not isinstance(owner_id, int):
        raise TypeError("owner_id must be an integer")
    rows = get_db().execute(
        # INSTR only narrows the candidates; the exact parse below decides ownership.
        "SELECT id, link_id, action, ip, time, detail FROM audit_log "
        "WHERE INSTR(detail, ?) > 0 ORDER BY id DESC",
        (f"owner_id={owner_id}",),
    ).fetchall()
    return [
        {key: row[key] for key in ("id", "link_id", "action", "ip", "time", "detail")}
        for row in rows
        if _owner_of(row["detail"]) == owner_id
    ]