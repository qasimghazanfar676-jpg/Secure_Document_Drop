"""Visible and per-view watermark (Person 2).

Contract:  apply_watermark(data: bytes, mime: str, info: dict) -> (bytes, str)

Returns PNG bytes and "image/png". Required info keys:
    purpose, recipient, link_public_id, viewed_at, ip

Week 1 skeleton: implemented in Week 2. stego.py is hooked in later (Week 3).
"""

REQUIRED_INFO_KEYS = ("purpose", "recipient", "link_public_id", "viewed_at", "ip")


def apply_watermark(data, mime, info):
    raise NotImplementedError("Week 2: visible watermark")
