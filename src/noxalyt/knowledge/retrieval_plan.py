"""Evidence-driven, allow-listed retrieval planning for workflow nodes.

The plan is derived only from approved evidence kind names and fixed metadata
rules. Raw event fields, case identifiers, payloads, and model output are never
placed in the query or scopes.
"""

from dataclasses import dataclass
from typing import Any, Iterable

MAX_TOPICS = 3
MAX_EVENTS_SCANNED = 32

# Ordered from highest-signal semantic categories to broad fallback categories.
TOPIC_ORDER = (
    "prototype-pollution",
    "sql-injection",
    "file-access",
    "ssrf",
    "xss",
    "csrf",
    "jwt",
    "session",
    "password-reset",
    "race",
    "access-control",
    "ssh",
    "brute-force",
    "auth",
    "web",
    "dependency",
)

TOPIC_QUERIES = {
    "prototype-pollution": (
        "prototype pollution client configuration override object key indicators"
    ),
    "sql-injection": (
        "SQL injection database statement handling and injection weaknesses"
    ),
    "file-access": (
        "path traversal arbitrary file read write filesystem scope restrictions"
    ),
    "ssrf": (
        "server side request forgery internal destination fetch target scope"
    ),
    "xss": (
        "stored cross site scripting browser markup moderation content"
    ),
    "csrf": (
        "cross site request forgery state change permission grant"
    ),
    "jwt": (
        "JWT token verification algorithm confusion signature rejection"
    ),
    "session": (
        "session fixation adoption rotation authentication session management"
    ),
    "password-reset": (
        "password reset recovery token weakness account recovery"
    ),
    "race": (
        "race condition concurrent business logic purchase balance delay"
    ),
    "access-control": (
        "broken access control object authorization owner privileged access"
    ),
    "ssh": (
        "SSH authentication failure successful login remote access"
    ),
    "brute-force": (
        "repeated failed authentication brute force rate limiting"
    ),
    "auth": (
        "web authentication login failure success credential session token"
    ),
    "web": (
        "web request anomaly normalized metadata status codes session changes triage"
    ),
    "dependency": (
        "dependency vulnerability advisory affected version remediation"
    ),
}

TOPIC_SCOPES = {
    "prototype-pollution": ("prototype",),
    "sql-injection": ("injection",),
    "file-access": ("filesystem",),
    "ssrf": ("ssrf",),
    "xss": ("xss",),
    "csrf": ("csrf",),
    "jwt": ("jwt",),
    "session": ("session",),
    "password-reset": ("session",),
    "race": ("race",),
    "access-control": ("access-control",),
    "ssh": ("ssh",),
    "brute-force": ("auth",),
    "auth": ("auth",),
    "web": ("web",),
    "dependency": ("dependencies",),
}

FALLBACK_QUERY = "security investigation evidence triage approved reference guidance"

_WEB_SPECIFIC_KINDS = frozenset({
    "web_client_config_override", "web_sql_statement", "web_file_write",
    "web_file_read", "web_token_rejected", "web_token_accepted",
    "web_session_adopted", "web_session_created", "web_client_change",
    "web_reset_issued", "web_reset_completed", "web_browser_data_received",
    "web_moderation_queued", "web_content_stored", "web_permission_change",
    "web_privileged_access", "web_support_access", "web_object_access",
    "web_internal_resource_served", "web_server_fetch", "web_login_failure",
    "web_login_success", "web_store_purchase", "web_inventory_feed",
})

_CONTEXT_TOPICS = (
    ("ssh", ("ssh",)),
    ("web-session-fixation", ("session",)),
    ("session", ("session",)),
    ("web-token-algorithm-mismatch", ("jwt",)),
    ("token", ("jwt",)),
    ("jwt", ("jwt",)),
    ("web-cross-owner-object-access", ("access-control",)),
    ("object", ("access-control",)),
    ("internal-target-fetch", ("ssrf",)),
    ("ssrf", ("ssrf",)),
    ("path-traversal", ("file-access",)),
    ("file", ("file-access",)),
    ("unsafe-state-change", ("csrf",)),
    ("csrf", ("csrf",)),
    ("stored-script-exfiltration", ("xss",)),
    ("xss", ("xss",)),
    ("password-reset", ("password-reset",)),
    ("reset", ("password-reset",)),
    ("prototype-key-override", ("prototype-pollution",)),
    ("prototype", ("prototype-pollution",)),
    ("concurrent-purchase", ("race",)),
    ("purchase", ("race",)),
    ("sql-outfile", ("sql-injection", "file-access")),
    ("sql", ("sql-injection",)),
    ("auth", ("auth",)),
    ("login", ("auth",)),
)


@dataclass(frozen=True)
class RetrievalPlan:
    """Bounded query and approved scope tags for one workflow-stage lookup."""

    query: str
    scopes: tuple[str, ...] = ()
    topics: tuple[str, ...] = ()


def _ordered(topics: Iterable[str]) -> tuple[str, ...]:
    found = {topic for topic in topics if topic in TOPIC_QUERIES}
    return tuple(topic for topic in TOPIC_ORDER if topic in found)


def topics_from_events(events: Any, *, limit: int = MAX_EVENTS_SCANNED) -> list[str]:
    """Map allow-listed safe evidence event kinds to fixed retrieval topics."""
    if not isinstance(events, list):
        return []
    found: set[str] = set()
    failures = 0
    purchases = 0
    for event in events[:max(0, limit)]:
        if not isinstance(event, dict):
            continue
        kind = event.get("kind")
        if not isinstance(kind, str):
            continue
        if kind == "web_client_config_override":
            found.add("prototype-pollution")
        if kind == "web_sql_statement":
            found.add("sql-injection")
        if kind in {"web_file_write", "web_file_read"}:
            found.add("file-access")
        if kind in {"web_token_rejected", "web_token_accepted"}:
            found.add("jwt")
        if kind in {"web_session_adopted", "web_session_created", "web_client_change"}:
            found.add("session")
        if kind in {"web_reset_issued", "web_reset_completed"}:
            found.add("password-reset")
        if kind in {
            "web_browser_data_received", "web_moderation_queued", "web_content_stored",
        }:
            found.add("xss")
        if kind == "web_permission_change":
            found.add("csrf")
        if kind in {
            "web_privileged_access", "web_support_access", "web_object_access",
            "web_internal_resource_served",
        }:
            found.add("access-control")
        if kind == "web_server_fetch":
            found.add("ssrf")
        if kind in {"web_login_failure", "web_login_success", "web_request_authentication"}:
            found.add("auth")
        if kind in {"web_store_purchase", "web_inventory_feed"}:
            purchases += 1
            if event.get("delayed") is True:
                found.add("race")
        if kind in {"ssh_login_failure", "ssh_login_success"}:
            found.add("ssh")
        if kind in {"ssh_login_failure", "web_login_failure"}:
            failures += 1
        if kind in {
            "http_request", "web_application_error", "web_validation_result",
            "web_input_validation",
        }:
            found.add("web")
    if failures >= 3:
        found.add("brute-force")
    if purchases >= 3:
        found.add("race")
    if found & _WEB_SPECIFIC_KINDS:
        found.discard("web")
    return list(_ordered(found))


def topics_from_case_context(context: Any) -> list[str]:
    """Map safe case metadata to topics without echoing metadata into queries."""
    if not isinstance(context, dict):
        return []
    rule = context.get("rule_id")
    if not isinstance(rule, str) or not rule.strip():
        return []
    lowered = rule.lower()
    found: set[str] = set()
    if "ssh" in lowered:
        found.update(("ssh", "brute-force"))
    for needle, topics in _CONTEXT_TOPICS:
        if needle in lowered:
            found.update(topics)
    if not found and "web" in lowered:
        found.add("web")
    return list(_ordered(found))


def plan_retrieval(
    topics: Iterable[str] | None = None,
    *,
    max_topics: int = MAX_TOPICS,
) -> RetrievalPlan:
    """Build one bounded safe query and union of approved scope tags."""
    selected = _ordered(topics or ())[:max(1, max_topics)]
    if not selected:
        return RetrievalPlan(query=FALLBACK_QUERY, scopes=(), topics=())
    query = "; ".join(TOPIC_QUERIES[topic] for topic in selected)
    scopes = tuple(sorted({scope for topic in selected for scope in TOPIC_SCOPES[topic]}))
    return RetrievalPlan(query=query, scopes=scopes, topics=selected)
