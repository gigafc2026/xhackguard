"""Bounded copies of HTTP results for display.

The engine and the GUI keep a copy of every exchange so a finding can be
inspected afterwards. Bodies are worth having there, but they add up fast
during a crawl, so anything handed to a display layer goes through
trim_result first. Probe modules still see the untouched body.

Only the copy is trimmed. The HttpResult passed to plugins is never modified,
so similarity checks and evidence extraction keep working on full bodies.
"""

import copy

DISPLAY_BODY_LIMIT = 8192
DISPLAY_HEADER_LIMIT = 512
TRUNCATED_MARK = b"\n...[truncated]"


def _limit_body(body, limit):
    if isinstance(body, bytes):
        return body[:limit] + TRUNCATED_MARK
    if isinstance(body, str):
        return body[:limit] + TRUNCATED_MARK.decode("ascii", "replace")
    return body


def _body_length(body):
    try:
        return len(body)
    except TypeError:
        return None


def trim_headers(headers, limit=DISPLAY_HEADER_LIMIT):
    if not headers:
        return headers
    try:
        items = headers.items()
    except AttributeError:
        return headers
    trimmed = {}
    for key, value in items:
        text = "" if value is None else str(value)
        if len(text) > limit:
            text = text[:limit] + "..."
        trimmed[key] = text
    return trimmed


def trim_result(result, limit=DISPLAY_BODY_LIMIT):
    """Return result, or a shallow copy with body and headers capped.

    The copy is only made when the body actually exceeds the limit, so short
    exchanges pass through untouched.
    """
    body = getattr(result, "body", b"")
    length = _body_length(body)
    if length is None or length <= limit:
        return result
    clone = copy.copy(result)
    setattr(clone, "body", _limit_body(body, limit))
    setattr(clone, "body_truncated", True)
    setattr(clone, "body_length", length)
    headers = getattr(clone, "headers", None)
    if headers:
        setattr(clone, "headers", trim_headers(headers))
    return clone
