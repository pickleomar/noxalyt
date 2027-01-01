"""Rate-based review signals over distinct, scoped web requests."""

from collections import defaultdict, deque
from dataclasses import dataclass
from ipaddress import ip_address
import json
from uuid import NAMESPACE_URL, uuid5

from noxalyt.detection.time import parse_timestamp


@dataclass(frozen=True)
class BurstRule:
    rule_id: str
    threshold: int
    window_seconds: int
    description: str
    limitation: str

    def __post_init__(self):
        if type(self.threshold) is not int or self.threshold < 2:
            raise ValueError("a burst requires at least two distinct requests")
        if type(self.window_seconds) is not int or self.window_seconds < 1:
            raise ValueError("burst window must be a positive integer")

    @property
    def metadata(self):
        return {"rule_id": self.rule_id, "rule_version": 1,
                "window_seconds": self.window_seconds, "request_threshold": self.threshold}


BAD_REQUEST = "web-bad-request-burst"
DENIED = "web-access-denial-burst"
SERVER_ERROR = "web-server-error-burst"
RESET = "web-password-reset-burst"
PROXY_LIMIT = "A shared IP can represent many clients. This pattern does not establish intent or user identity."
DEFAULT_RULES = (
    BurstRule(BAD_REQUEST, 20, 60, "HTTP 400 responses from one source IP",
              "Malformed traffic or a client defect can cause repeated bad requests. " + PROXY_LIMIT),
    BurstRule(DENIED, 5, 60, "HTTP 401/403 responses from one source IP",
              "Expired credentials or incorrect permissions can cause denials. " + PROXY_LIMIT),
    BurstRule(SERVER_ERROR, 3, 300, "HTTP 5xx responses from one source IP",
              "Service faults or retries can cause server errors. " + PROXY_LIMIT),
    BurstRule(RESET, 3, 300, "completed password resets for one account",
              "Repeated recovery can be legitimate. These records do not establish who performed the resets."),
)
RULES = {rule.rule_id: rule for rule in DEFAULT_RULES}


@dataclass(frozen=True)
class Request:
    instant: int
    scope: str
    host: str
    request_id: str
    subject: str
    event_id: str
    timestamp: str
    rule_id: str | None
    outcome: str


def _text(row, field):
    value = row.get(field)
    return value if isinstance(value, str) and value.strip() else ""


def adapt_request(row, adapter):
    """Project trusted proxy status or a completed application reset, never both."""
    request_id, host = _text(row, "request_id"), _text(row, "host")
    tenant, deployment = _text(row, "tenant_id"), _text(row, "deployment_id")
    scope = _text(row, "scope")
    if not request_id or not host or bool(tenant) != bool(deployment):
        return None
    if adapter == "canonical" and not scope:
        return None
    if (adapter == "market" and row.get("service") == "web-app"
            and row.get("event_type") == "password_reset_used" and row.get("outcome") == "success"):
        subject = _text(row, "username")
        if not subject:
            return None
        rule_id, outcome = RESET, "success"
    else:
        if adapter == "canonical":
            if row.get("kind") != "http_request":
                return None
        elif row.get("service") != "web-nginx":
            return None
        status = row.get("status")
        if type(status) is not int or not 100 <= status <= 599:
            return None
        try:
            subject = str(ip_address(_text(row, "source_ip")))
        except ValueError:
            return None
        rule_id = None
        if status == 400:
            rule_id = BAD_REQUEST
        elif status in (401, 403):
            rule_id = DENIED
        elif status >= 500:
            rule_id = SERVER_ERROR
        outcome = f"HTTP {status}"
    return Request(parse_timestamp(row["timestamp"]), json.dumps([tenant, deployment, scope]),
                   host, request_id, subject, row["event_id"], row["timestamp"], rule_id, outcome)


def _alert(rule, adapter, window):
    first, last = window[0], window[-1]
    ids = [item.event_id for item in window]
    identity = json.dumps([rule.metadata, last.scope, ids], sort_keys=True)
    is_reset = rule.rule_id == RESET
    return {
        **rule.metadata, "alert_id": f"alt_{uuid5(NAMESPACE_URL, identity)}",
        "adapter": adapter, "scope": last.scope, "host": last.host,
        "username": last.subject if is_reset else "", "source_ip": "" if is_reset else last.subject,
        "triggered_at": last.timestamp, "elapsed_ns": last.instant - first.instant,
        "anchor_event_id": first.event_id, "trigger_event_id": last.event_id,
        "evidence_ids": ids, "signals": {"distinct_requests": ids}, "disposition": "alert",
        "summary": f"{len(ids)} {rule.description} within {rule.window_seconds} seconds.",
        "limitation": rule.limitation,
    }


def detect_bursts(events, adapter, rules=DEFAULT_RULES):
    """Emit one threshold crossing until a full quiet window separates episodes."""
    policies = {rule.rule_id: rule for rule in rules}
    groups = defaultdict(list)
    http_count = reset_count = 0
    for row in events:
        request = adapt_request(row, adapter)
        if request is None:
            continue
        if request.rule_id == RESET:
            reset_count += 1
        else:
            http_count += 1
        if request.rule_id in policies:
            groups[request.rule_id, request.scope, request.host, request.subject].append(request)

    alerts = []
    for (rule_id, *_), requests in groups.items():
        rule = policies[rule_id]
        window = deque(maxlen=rule.threshold)
        seen = set()
        active = False
        for request in sorted(requests, key=lambda item: (item.instant, item.event_id)):
            if request.request_id in seen:
                continue
            seen.add(request.request_id)
            cutoff = request.instant - rule.window_seconds * 1_000_000_000
            while window and window[0].instant < cutoff:
                window.popleft()
            if not window:
                active = False
            window.append(request)
            if not active and len(window) >= rule.threshold:
                alerts.append(_alert(rule, adapter, window))
                active = True
    return alerts, {"http_status_events": http_count, "completed_reset_events": reset_count}
