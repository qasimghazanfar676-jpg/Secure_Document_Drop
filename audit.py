"""Audit logging and failed-attempt alerting (Person 2).

SKELETON ONLY for Week 1. Implemented in Week 2 (audit log) and Week 3 (alerting).
NOTE: signatures must match the agreed interface list. Confirm before merging.
"""


def log_event(db, link_id, action, ip, detail=None):
    """Insert one row into audit_log. link_id may be None (e.g. failed login)."""
    raise NotImplementedError("Week 2: audit log")


def check_alert(db, ip):
    """Insert an ALERT row if this IP has 5+ FAILED events in 10 minutes."""
    raise NotImplementedError("Week 3: failed-attempt alerting")
