"""Rate limiting and account lockout (Person 2).

Public interface (fixed by the Week 2 contract, unchanged from Week 1):
    limiter                                  module-level Flask-Limiter object
    init_limiter(app) -> None
    is_locked(user_row) -> bool
    register_failure(db, user_id: int) -> None
    reset_failures(db, user_id: int) -> None

Lockout policy (proposed in the Week 2 contract, to be approved by both developers):
    * the 5th failed attempt locks the account for 15 minutes (UTC)
    * failures that arrive while a lock is active change nothing, so blocked
      requests never extend a lockout
    * the first failure after a lock has expired starts a new cycle at 1
    * a successful, permitted login clears failed_attempts and locked_until; reset_failures
      never clears a lock that is still active

Route decorators (@limiter.limit(...)) and the login flow belong to Person 1. The
rate limiter keys on request.remote_addr only (never X-Forwarded-For) and its counters
live in process memory, so they reset on restart and are not shared between worker
processes. Account lockout, by contrast, is stored in SQLite.
"""

from datetime import datetime, timedelta, timezone

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from db import utcnow_str

MAX_FAILURES = 5
LOCKOUT_SECONDS = 15 * 60
_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

# get_remote_address uses request.remote_addr (not X-Forwarded-For), as the contract requires.
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")


def init_limiter(app):
    """Attach the shared limiter to the Flask app."""
    limiter.init_app(app)


def _parse_utc(text):
    """Parse 'YYYY-MM-DD HH:MM:SS' strictly. Raises ValueError on anything else."""
    if not isinstance(text, str) or len(text) != 19:
        raise ValueError("not a UTC timestamp")
    return datetime.strptime(text, _TIME_FORMAT).replace(tzinfo=timezone.utc)


def is_locked(user_row):
    """True while user_row['locked_until'] is in the future (UTC).

    NULL means not locked. A value that is not a valid UTC timestamp is treated as
    locked (fail closed): the schema only ever receives our own timestamps, so
    anything else means the row was damaged or tampered with.
    """
    locked_until = user_row["locked_until"]
    if locked_until is None:
        return False
    try:
        return _parse_utc(locked_until) > _parse_utc(utcnow_str())
    except ValueError:
        return True


def _check_user_id(user_id):
    if isinstance(user_id, bool) or not isinstance(user_id, int):
        raise TypeError("user_id must be an integer")


def register_failure(db, user_id):
    """Record one failed attempt and lock the account when it reaches five.

    One UPDATE statement does the whole read-modify-write, so concurrent failures
    cannot lose an increment (SQLite serialises writers). The change is committed
    before returning; do not call this inside an uncommitted unrelated transaction,
    because the commit would persist that work too. An unknown user_id changes nothing.
    """
    _check_user_id(user_id)
    now = utcnow_str()
    until = (_parse_utc(now) + timedelta(seconds=LOCKOUT_SECONDS)).strftime(_TIME_FORMAT)
    # In an UPDATE every right-hand side sees the row as it was before the statement.
    db.execute(
        """
        UPDATE users SET
            failed_attempts = CASE
                WHEN locked_until IS NOT NULL AND locked_until > :now THEN failed_attempts
                WHEN locked_until IS NOT NULL THEN 1
                ELSE failed_attempts + 1
            END,
            locked_until = CASE
                WHEN locked_until IS NOT NULL AND locked_until > :now THEN locked_until
                WHEN locked_until IS NOT NULL THEN NULL
                WHEN failed_attempts + 1 >= :max THEN :until
                ELSE NULL
            END
        WHERE id = :id
        """,
        {"now": now, "until": until, "max": MAX_FAILURES, "id": user_id},
    )
    db.commit()


def reset_failures(db, user_id):
    """Clear failed_attempts and locked_until after a successful, permitted login.

    An ACTIVE lockout is never cleared here: if the lock is still in the future this
    does nothing, so a caller that forgets to check is_locked() first cannot let a
    correct password bypass a lockout. An expired lock and a plain failure count are
    cleared. Committed before returning.
    """
    _check_user_id(user_id)
    db.execute(
        "UPDATE users SET failed_attempts = 0, locked_until = NULL "
        "WHERE id = ? AND (locked_until IS NULL OR locked_until <= ?)",
        (user_id, utcnow_str()),
    )
    db.commit()