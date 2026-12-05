"""Rate limiting and account lockout (Person 2). SKELETON: implemented in Week 2.

NOTE: signatures below must match the Workplan PDF. Confirm before merging.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")


def init_limiter(app):
    """Attach the limiter to the Flask app."""
    limiter.init_app(app)


def is_locked(db, username):
    """Return True if the account is currently locked out."""
    raise NotImplementedError("Week 2: account lockout")


def register_failed_login(db, username):
    """Count a failed login and lock the account after 5 failures."""
    raise NotImplementedError("Week 2: account lockout")


def reset_failed_logins(db, username):
    """Clear the failure counter after a successful login."""
    raise NotImplementedError("Week 2: account lockout")
