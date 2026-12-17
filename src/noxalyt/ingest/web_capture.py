"""Generate proxy and application telemetry with ordinary local browsing."""

from http.client import HTTPConnection, HTTPException


def generate(port=8080):
    """Check health and open the storefront in a fresh anonymous session."""
    if not 1 <= port <= 65535:
        raise ValueError("web port must be between 1 and 65535")
    connection = HTTPConnection("127.0.0.1", port, timeout=5)
    request_ids = {}
    try:
        for path in ("/healthz", "/"):
            connection.request("GET", path)
            response = connection.getresponse()
            request_id = response.getheader("X-Request-ID")
            if response.status != 200 or not request_id:
                raise ValueError(f"{path}: expected HTTP 200 and a proxy request ID, got HTTP {response.status}")
            response.read()
            request_ids[path] = request_id
    except (OSError, HTTPException) as error:
        raise ValueError(f"web lab is unreachable on 127.0.0.1:{port}: {error}") from error
    finally:
        connection.close()
    return request_ids


def verify_capture(events, request_ids):
    """Confirm the generated requests went into the selected capture."""
    proxy_ids = {event["request_id"] for event in events if event["service"] == "web-nginx"}
    sessions = {event["request_id"] for event in events
                if event["service"] == "web-app" and event["event_type"] == "session_created"}
    if not set(request_ids.values()) <= proxy_ids or request_ids["/"] not in sessions:
        raise ValueError("generated requests were not found in both expected streams of the selected run")
