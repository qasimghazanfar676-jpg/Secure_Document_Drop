"""Audit logging (Person 2).

Contract:  log_event(link_id: int | None, action: str, ip: str, detail: str | None = None) -> None

Week 1 skeleton: log_event already writes the row, because W1-T5 (upload) calls it.
The failed-attempt alert check (a FAILED event runs it) is a Week 3 hook and does nothing yet.
"""

from db import get_db, utcnow_str

ACTIONS = frozenset(
    {"UPLOAD", "LINK_CREATE", "VIEW", "FAILED", "REVOKE", "DELETE", "LOGIN", "ALERT"}
)


def log_event(link_id, action, ip, detail=None):
    """Insert one audit_log row (UTC time). Must run inside a Flask app context."""
    if action not in ACTIONS:
        raise ValueError(f"Unknown audit action: {action!r}")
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
