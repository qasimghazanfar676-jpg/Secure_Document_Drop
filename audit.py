"""Audit logging and the owner-specific audit query (Person 2).

Public interface (fixed by the Week 2 contract; the last two are the Week 3 additions):
    log_event(link_id: int | None, action: str, ip: str, detail: str | None = None) -> None
    check_alert(ip: str) -> None
    get_owner_audit_logs(owner_id: int) -> list[dict]
    get_owner_alerts(owner_id: int) -> list[dict]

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

Failed-attempt alerting (Week 3)
--------------------------------
Five FAILED events from one IP address within 10 minutes raise ALERT rows, written by
check_alert in ONE BEGIN IMMEDIATE transaction (the count, the cooldown test and the
inserts cannot interleave with another request, so concurrent calls give one alert):

    global alert   detail "scope=global; failed_events=<n>; window_minutes=10", no owner
                   metadata, so it never appears in any owner's view. Failed logins and
                   unknown tokens stay global and their details are never shown to owners.
    owner alert    one per owner that has a document-attributed FAILED event from that IP
                   inside the window. Detail is fixed text behind the trusted ownership
                   prefix: "document_id=<n>; owner_id=<n>; reason=repeated failed attempts
                   from one IP". It carries no count and nothing taken from the failures.

Each IP has a 10-minute cooldown for the global alert and, separately, each (owner, IP) pair
has one for the owner alert. Cooldown and window edges are inclusive (an event or alert
exactly 600 seconds old still counts). The clock is utcnow_str(), read once per call.
check_alert never calls log_event (no recursion) and commits the shared connection.
Limits, stated honestly: the IP is the connection address (request.remote_addr), not an
identity; behind a shared proxy or NAT many people look like one IP; an attacker with many
addresses is not slowed down; the audit_log table is never pruned.
"""

import re
from datetime import datetime, timedelta

from flask import current_app

from db import get_db, utcnow_str

ACTIONS = frozenset(
    {"UPLOAD", "LINK_CREATE", "VIEW", "FAILED", "REVOKE", "DELETE", "LOGIN", "ALERT"}
)

MAX_DETAIL_LENGTH = 500
MAX_IP_LENGTH = 64

ALERT_THRESHOLD = 5                       # FAILED events from one IP ...
ALERT_WINDOW_SECONDS = 10 * 60            # ... within this many seconds raise an alert
ALERT_COOLDOWN_SECONDS = 10 * 60          # at most one alert per IP (and per owner and IP) in this time
OWNER_ALERT_LOOKBACK_SECONDS = 24 * 60 * 60
_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
_GLOBAL_ALERT_PREFIX = "scope=global; "
_OWNER_ALERT_REASON = "reason=repeated failed attempts from one IP"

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
        # The FAILED row is already committed. A problem in the alert check must not turn
        # the failed request into a server error, so it is logged (type only, no IP and no
        # detail) and swallowed. check_alert itself raises, and its own tests cover it.
        try:
            check_alert(ip)
        except Exception as exc:
            db.rollback()
            current_app.logger.error("Alert check failed (%s)", type(exc).__name__)


def _ownership(detail):
    """(document_id, owner_id) from detail's ownership metadata, or None if it has none."""
    if not isinstance(detail, str):
        return None
    match = _OWNERSHIP.match(detail)
    return (int(match.group(1)), int(match.group(2))) if match else None


def _owner_of(detail):
    """The owner_id recorded in detail's ownership metadata, or None if it has none."""
    parsed = _ownership(detail)
    return parsed[1] if parsed else None


def _shift(timestamp, seconds):
    """A UTC timestamp text moved by `seconds` (negative = earlier), same text format."""
    moved = datetime.strptime(timestamp, _TIME_FORMAT) + timedelta(seconds=seconds)
    return moved.strftime(_TIME_FORMAT)


def _insert_alert(db, ip, now, detail):
    db.execute(
        "INSERT INTO audit_log (link_id, action, ip, time, detail) VALUES (NULL, 'ALERT', ?, ?, ?)",
        (ip, now, detail),
    )


def check_alert(ip):
    """Raise ALERT rows when `ip` has 5 FAILED events in the last 10 minutes.

    Writes ALERT rows directly (it never calls log_event) inside one BEGIN IMMEDIATE
    transaction, then commits, so concurrent calls cannot both pass the cooldown test.
    Any transaction already open on the shared connection is committed first, exactly as
    log_event does. Raises ValueError for a missing or non-string ip; on a database error
    the transaction is rolled back (no partial alert) and the error is raised.
    """
    if not isinstance(ip, str) or not ip.strip():
        raise ValueError("ip must be a non-empty string")
    ip = _clean(ip, MAX_IP_LENGTH)

    db = get_db()
    if db.in_transaction:
        db.commit()
    db.execute("BEGIN IMMEDIATE")
    try:
        now = utcnow_str()
        failures = db.execute(
            "SELECT detail FROM audit_log WHERE action = 'FAILED' AND ip = ? AND time >= ? ORDER BY id DESC",
            (ip, _shift(now, -ALERT_WINDOW_SECONDS)),
        ).fetchall()
        if len(failures) >= ALERT_THRESHOLD:
            recent_alerts = db.execute(
                "SELECT detail FROM audit_log WHERE action = 'ALERT' AND ip = ? AND time >= ?",
                (ip, _shift(now, -ALERT_COOLDOWN_SECONDS)),
            ).fetchall()
            alerted = [row["detail"] for row in recent_alerts]

            if not any(isinstance(d, str) and d.startswith(_GLOBAL_ALERT_PREFIX) for d in alerted):
                _insert_alert(
                    db, ip, now,
                    f"{_GLOBAL_ALERT_PREFIX}failed_events={len(failures)}; "
                    f"window_minutes={ALERT_WINDOW_SECONDS // 60}",
                )

            already = {_owner_of(d) for d in alerted} - {None}
            latest_document = {}                      # owner_id -> newest related document_id
            for row in failures:                      # newest first, so the first one seen wins
                parsed = _ownership(row["detail"])
                if parsed is not None:
                    latest_document.setdefault(parsed[1], parsed[0])
            for owner_id in sorted(latest_document):
                if owner_id not in already:
                    _insert_alert(
                        db, ip, now,
                        f"document_id={latest_document[owner_id]}; owner_id={owner_id}; "
                        f"{_OWNER_ALERT_REASON}",
                    )
        db.commit()
    except BaseException:
        db.rollback()
        raise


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


def get_owner_alerts(owner_id):
    """ALERT rows attributed to owner_id in the last 24 hours, newest first, as plain dicts.

    Same dict shape as get_owner_audit_logs (id, link_id, action, ip, time, detail). Global
    alerts carry no ownership metadata and are never returned. Needs a Flask app context.
    """
    if isinstance(owner_id, bool) or not isinstance(owner_id, int):
        raise TypeError("owner_id must be an integer")
    since = _shift(utcnow_str(), -OWNER_ALERT_LOOKBACK_SECONDS)
    rows = get_db().execute(
        # INSTR only narrows the candidates; the exact parse below decides ownership.
        "SELECT id, link_id, action, ip, time, detail FROM audit_log "
        "WHERE action = 'ALERT' AND time >= ? AND INSTR(detail, ?) > 0 ORDER BY id DESC",
        (since, f"owner_id={owner_id}"),
    ).fetchall()
    return [
        {key: row[key] for key in ("id", "link_id", "action", "ip", "time", "detail")}
        for row in rows
        if _owner_of(row["detail"]) == owner_id
    ]
