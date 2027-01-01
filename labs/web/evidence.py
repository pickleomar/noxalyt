"""Append-only application evidence with the lab's stable event envelope."""

import hashlib
import json
import os
from datetime import datetime, timezone

from flask import g, has_request_context, request


def digest(value, length=16):
    if value is None:
        return None
    return hashlib.sha256(str(value).encode()).hexdigest()[:length]


def audit(kind, **fields):
    actor = None
    request_id = None
    method = None
    route = None
    if has_request_context():
        user = getattr(g, "user", None)
        actor = user["username"] if user else None
        request_id = getattr(g, "request_id", None) or request.headers.get("X-Request-ID")
        method = request.method
        route = request.url_rule.rule if request.url_rule else None
    event = dict(
        timestamp=datetime.now(timezone.utc).isoformat(),
        request_id=request_id,
        service="web-app",
        event_type=kind,
        actor=actor,
        method=method,
        route=route,
        **fields,
    )
    data = (json.dumps(event) + "\n").encode()
    fd = os.open(os.environ["EVIDENCE_FILE"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
