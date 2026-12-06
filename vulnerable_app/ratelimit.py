"""Rate limiting and account lockout (Person 2).

Contract:
    limiter                                  module-level Flask-Limiter object
    init_limiter(app) -> None
    is_locked(user_row) -> bool
    register_failure(db, user_id: int) -> None
    reset_failures(db, user_id: int) -> None

Week 1 skeleton: the limiter and init_limiter work; lockout is implemented in Week 2.
"""

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

# get_remote_address uses request.remote_addr (not X-Forwarded-For), as the contract requires.
limiter = Limiter(key_func=get_remote_address, storage_uri="memory://")


def init_limiter(app):
    """Attach the shared limiter to the Flask app."""
    limiter.init_app(app)


def is_locked(user_row):
    """True if user_row['locked_until'] is still in the future."""
    raise NotImplementedError("Week 2: account lockout")


def register_failure(db, user_id):
    """Add one failed attempt; lock the account when it reaches five."""
    raise NotImplementedError("Week 2: account lockout")


def reset_failures(db, user_id):
    """Clear failed_attempts and locked_until after a successful login."""
    raise NotImplementedError("Week 2: account lockout")
