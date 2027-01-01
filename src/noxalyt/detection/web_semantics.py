"""Canonical web activity observations and evidence-backed semantic rules.

Source adapters map only explicit, already-sanitized telemetry fields into
portable observations. Shared rules then correlate those observations without
reading raw payloads, query strings, file contents, credentials, or tokens.
"""

from collections import defaultdict, deque
from dataclasses import dataclass, field
import json
import math
import re
from uuid import NAMESPACE_URL, uuid5

from noxalyt.detection.time import parse_timestamp

SESSION_FIXATION = "web-session-fixation"
CROSS_OWNER = "web-cross-owner-object-access"
TOKEN_MISMATCH = "web-token-algorithm-mismatch"
INTERNAL_FETCH = "web-internal-target-fetch"
PATH_TRAVERSAL = "web-path-traversal-read"
UNSAFE_STATE_CHANGE = "web-unsafe-state-change"
SCRIPT_EXFILTRATION = "web-stored-script-exfiltration"
SEARCH_LATENCY = "web-search-latency-burst"
RESET_CLIENT_CHANGE = "web-password-reset-client-change"
PROTOTYPE_OVERRIDE = "web-prototype-key-override"
PURCHASE_OVERLAP = "web-concurrent-purchase-overlap"
SQL_BURST = "web-sql-statement-burst"
SQL_OUTFILE = "web-sql-outfile-write"

RULE_IDS = (
    SESSION_FIXATION, CROSS_OWNER, TOKEN_MISMATCH, INTERNAL_FETCH, PATH_TRAVERSAL,
    UNSAFE_STATE_CHANGE, SCRIPT_EXFILTRATION, SEARCH_LATENCY, RESET_CLIENT_CHANGE,
    PROTOTYPE_OVERRIDE, PURCHASE_OVERLAP, SQL_BURST, SQL_OUTFILE,
)
INTERNAL_TARGET_SCOPES = frozenset({
    "loopback", "private", "link_local", "reserved", "unspecified", "local_name",
})
TARGET_SCOPES = INTERNAL_TARGET_SCOPES | frozenset({
    "external", "external_name", "multicast", "invalid",
})
PATH_SCOPES = frozenset({"contained", "escaped"})
METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
TOKEN_ALG = re.compile(r"^(?:none|(?:HS|RS|ES|PS)[0-9]{2,4})$")

LIMITATIONS = {
    SESSION_FIXATION: (
        "Pre-supplied session identifiers can be intentional in embedding or single sign-on "
        "flows. The records show that the same session became authenticated without rotation; "
        "they do not establish who supplied the identifier."
    ),
    CROSS_OWNER: (
        "The application recorded a cross-owner read. This does not by itself establish the "
        "sensitivity of the object or whether the authorization policy was intentional."
    ),
    TOKEN_MISMATCH: (
        "An accepted algorithm mismatch establishes a token-verification weakness. It does not "
        "by itself establish who created the token or which claims were intended."
    ),
    INTERNAL_FETCH: (
        "Internal fetches can be legitimate service integrations. The record shows the server "
        "contacted a non-public address; it does not show what data was returned."
    ),
    PATH_TRAVERSAL: (
        "The record omits the requested filename and file contents. It shows a path escape and "
        "whether a read succeeded, not which data was sensitive."
    ),
    UNSAFE_STATE_CHANGE: (
        "The record shows a privileged state change accepted without a CSRF token on GET. It "
        "does not establish whether the authenticated actor intended the action or who "
        "initiated the request."
    ),
    SCRIPT_EXFILTRATION: (
        "The chain shows stored script markup, a queued moderation report, and data received "
        "by the collection endpoint. Payload contents and the specific browser data are not "
        "recorded, so impact needs separate review."
    ),
    SEARCH_LATENCY: (
        "Slow searches can reflect database contention, cold caches, or instrumentation "
        "overhead. Repeated long durations alone do not establish SQL injection."
    ),
    RESET_CLIENT_CHANGE: (
        "A user can reset a password from more than one device. The pattern shows repeated "
        "completed resets with a client change, not who performed them or how the token was "
        "obtained."
    ),
    PROTOTYPE_OVERRIDE: (
        "Prototype-related keys in an override are a pollution attempt; the record captures "
        "key metadata only and does not show the raw payload or client-side effect."
    ),
    PURCHASE_OVERLAP: (
        "A repeated pre-purchase balance indicates overlapping stale-balance purchases in "
        "this telemetry. It does not establish that the client intentionally raced requests "
        "or quantify any loss."
    ),
    SQL_BURST: (
        "The lesson endpoint records SQL-like categories for one lesson; repeated statements "
        "from one account indicate attempted SQL execution in this workload, but do not show "
        "query text or whether each statement changed data."
    ),
    SQL_OUTFILE: (
        "The record contains only the filename length and digest, not the file contents or "
        "target sensitivity; it establishes a write occurred through the lesson path."
    ),
}


def _text(row, field):
    value = row.get(field)
    return value if isinstance(value, str) and value else ""


def _number(value):
    return (type(value) in (int, float) and math.isfinite(value)
            and 0 <= value <= 1_000_000_000)


def _valid_ip(value):
    from ipaddress import ip_address
    try:
        return str(ip_address(value))
    except ValueError:
        return ""


def _scope(row, adapter):
    tenant, deployment = _text(row, "tenant_id"), _text(row, "deployment_id")
    if bool(tenant) != bool(deployment):
        raise ValueError("scoped web events require tenant_id and deployment_id together")
    if tenant:
        return json.dumps([tenant, deployment], separators=(",", ":"))
    if adapter == "market":
        return "market-local"
    if adapter == "enpcs":
        return _text(row, "scope") or "enpcs-local"
    if adapter == "canonical":
        return _text(row, "scope")
    return ""


@dataclass(frozen=True)
class SemanticSignal:
    event_id: str
    kind: str
    timestamp: str
    instant: int
    scope: str
    host: str
    request_id: str = ""
    actor: str = ""
    source_ip: str = ""
    session: str = ""
    client: str = ""
    attributes: dict = field(default_factory=dict, compare=False)


def _signal(row, kind, scope, host, **kwargs):
    return SemanticSignal(
        event_id=row["event_id"], kind=kind, timestamp=row["timestamp"],
        instant=parse_timestamp(row["timestamp"]), scope=scope, host=host,
        request_id=kwargs.pop("request_id", _text(row, "request_id")),
        actor=kwargs.pop("actor", _text(row, "actor") or _text(row, "username")),
        source_ip=kwargs.pop("source_ip", ""),
        session=kwargs.pop("session", _text(row, "session_sha256")),
        client=kwargs.pop("client", ""),
        attributes=kwargs.pop("attributes", {}),
    )


def adapt_market(row):
    """Map Market fields into canonical semantic observations."""
    service = row.get("service")
    scope = _scope(row, "market")
    if service == "web-nginx":
        request_id, host = _text(row, "request_id"), _text(row, "host") or service
        source_ip = _valid_ip(_text(row, "source_ip"))
        if request_id and source_ip:
            return _signal(row, "http_request", scope, host, source_ip=source_ip)
        return None
    if service != "web-app":
        return None
    host = _text(row, "host") or service
    event_type, outcome = row.get("event_type"), _text(row, "outcome")
    if event_type in {"session_created", "session_adopted"} and row.get("source") == "query":
        session = _text(row, "session_sha256")
        if session:
            return _signal(row, "session_seeded", scope, host, session=session,
                           attributes={"source": "query"})
    if (event_type == "login_success" and row.get("auth_method") == "session"
            and outcome == "success"):
        session = _text(row, "session_sha256")
        actor = _text(row, "actor") or _text(row, "username")
        if session and actor:
            rotated = row.get("rotated")
            return _signal(row, "session_sign_in", scope, host, session=session,
                           actor=actor, attributes={
                               "rotated": rotated if type(rotated) is bool else None})
    if event_type == "object_access":
        owner_matches = row.get("owner_matches_actor")
        return _signal(row, "object_access", scope, host, attributes={
            "outcome": outcome,
            "owner_matches_actor": owner_matches if type(owner_matches) is bool else None,
        })
    if event_type in {"jwt_accepted", "jwt_rejected"} and row.get("alg_mismatch") is True:
        accepted = event_type == "jwt_accepted" and outcome == "accepted"
        if event_type == "jwt_rejected" or accepted:
            token_alg, expected_alg = _text(row, "token_alg"), _text(row, "expected_alg")
            return _signal(row, "token_algorithm_event", scope, host, attributes={
                "accepted": accepted,
                "token_alg": token_alg if TOKEN_ALG.fullmatch(token_alg) else "",
                "expected_alg": expected_alg if TOKEN_ALG.fullmatch(expected_alg) else "",
            })
    if event_type == "fetch_request":
        target_scope = _text(row, "target_scope")
        if target_scope in TARGET_SCOPES:
            return _signal(row, "server_fetch", scope, host, attributes={
                "target_scope": target_scope, "outcome": outcome})
    if event_type == "file_access":
        path_scope = _text(row, "path_scope")
        if path_scope in PATH_SCOPES:
            return _signal(row, "file_access", scope, host, attributes={
                "path_scope": path_scope, "outcome": outcome})
    if event_type == "csrf_grant":
        state_change = row.get("state_change")
        token_supplied = row.get("csrf_token_supplied")
        method = _text(row, "method")
        return _signal(row, "privileged_state_change", scope, host, attributes={
            "action": "csrf_grant", "outcome": outcome,
            "method": method if method in METHODS else "",
            "state_change": state_change if type(state_change) is bool else None,
            "csrf_token_supplied": token_supplied if type(token_supplied) is bool else None,
        })
    if event_type == "review_submitted":
        script = row.get("script_markup")
        html = row.get("html_markup")
        product = row.get("product_id")
        return _signal(row, "review_content", scope, host, attributes={
            "outcome": outcome,
            "script_markup": script if type(script) is bool else None,
            "html_markup": html if type(html) is bool else None,
            "product_id": product if type(product) is int else None,
        })
    if event_type == "xss_report":
        product = row.get("product_id")
        return _signal(row, "content_report", scope, host, attributes={
            "outcome": outcome,
            "product_id": product if type(product) is int else None,
        })
    if event_type == "xss_leak":
        length = row.get("data_length")
        return _signal(row, "browser_data_received", scope, host, attributes={
            "outcome": outcome,
            "data_length": length if type(length) is int and length > 0 else None,
        })
    if event_type == "search":
        duration = row.get("duration_ms")
        actor = _text(row, "actor") or _text(row, "username")
        if _number(duration) and actor and _text(row, "request_id"):
            length = row.get("query_length")
            return _signal(row, "search_query", scope, host, actor=actor, attributes={
                "duration_ms": float(duration),
                "query_length": length if type(length) is int and 0 <= length <= 100_000 else None,
                "outcome": outcome,
            })
    if event_type == "password_reset_used" and outcome == "success":
        account = _text(row, "username") or _text(row, "actor")
        if account:
            client = _text(row, "user_agent_sha256")
            return _signal(row, "password_reset_completed", scope, host, actor=account,
                           client=client)
    return None


def adapt_enpcs(row):
    """Map ENPCS fields into the same canonical semantic vocabulary."""
    service = row.get("service")
    scope = _scope(row, "enpcs")
    if service == "web-nginx":
        request_id, host = _text(row, "request_id"), _text(row, "host") or service
        source_ip = _valid_ip(_text(row, "source_ip"))
        if request_id and source_ip:
            return _signal(row, "http_request", scope, host, source_ip=source_ip)
        return None
    if service != "web-app":
        return None
    host = _text(row, "host") or service
    event_type, outcome = row.get("event_type"), _text(row, "outcome")
    if event_type == "client_config_override":
        prototype = row.get("prototype_keys")
        key_count = row.get("key_count")
        return _signal(row, "client_config_override", scope, host, attributes={
            "outcome": outcome,
            "prototype_keys": prototype if type(prototype) is bool else None,
            "key_count": key_count if type(key_count) is int and 0 <= key_count <= 10_000 else None,
        })
    if event_type == "store_purchase" and outcome == "success":
        cost, before, after = row.get("cost"), row.get("balance_before"), row.get("balance")
        actor = _text(row, "actor") or _text(row, "username")
        if actor and _number(cost) and _number(before) and _number(after):
            return _signal(row, "purchase_completed", scope, host, actor=actor, attributes={
                "cost": cost, "balance_before": before, "balance": after,
            })
    if event_type == "sql_statement":
        actor = _text(row, "actor") or _text(row, "username")
        if actor:
            statement = _text(row, "statement_type")
            return _signal(row, "sql_statement", scope, host, actor=actor, attributes={
                "statement_type": statement.upper() if statement else "",
                "outcome": outcome,
            })
    if event_type == "file_write" and outcome == "stored":
        return _signal(row, "sensitive_file_write", scope, host, attributes={
            "outcome": outcome})
    if event_type in {"jwt_accepted", "jwt_rejected"} and row.get("alg_mismatch") is True:
        accepted = event_type == "jwt_accepted" and outcome == "accepted"
        if event_type == "jwt_rejected" or accepted:
            token_alg, expected_alg = _text(row, "token_alg"), _text(row, "expected_alg")
            return _signal(row, "token_algorithm_event", scope, host, attributes={
                "accepted": accepted,
                "token_alg": token_alg if TOKEN_ALG.fullmatch(token_alg) else "",
                "expected_alg": expected_alg if TOKEN_ALG.fullmatch(expected_alg) else "",
            })
    return None


def adapt_canonical(row):
    if row.get("kind") != "http_request":
        return None
    scope, host = _text(row, "scope"), _text(row, "host")
    request_id, source_ip = _text(row, "request_id"), _valid_ip(_text(row, "source_ip"))
    if scope and host and request_id and source_ip:
        return _signal(row, "http_request", scope, host, source_ip=source_ip)
    return None


ADAPTERS = {"market": adapt_market, "enpcs": adapt_enpcs, "canonical": adapt_canonical}


def adapt_semantic(row, adapter):
    if adapter not in ADAPTERS:
        raise ValueError(f"unknown web observation adapter: {adapter}")
    return ADAPTERS[adapter](row)


def _proxy_map(signals):
    proxy = defaultdict(list)
    for signal in signals:
        if signal.kind == "http_request" and signal.request_id and signal.source_ip:
            proxy[signal.scope, signal.request_id].append(signal)
    return proxy


def _proxy_for(proxy, signal):
    if not signal.request_id:
        return None
    matches = proxy.get((signal.scope, signal.request_id), [])
    return matches[0] if len(matches) == 1 else None


def _ordered(signals):
    return sorted((signal for signal in signals if signal is not None),
                  key=lambda item: (item.instant, item.event_id))


def _evidence_ids(ordered, proxy):
    ids = []
    for signal in ordered:
        for item in (signal, _proxy_for(proxy, signal)):
            if item is not None and item.event_id not in ids:
                ids.append(item.event_id)
    return ids


def _source_ip(ordered, proxy):
    for signal in reversed(ordered):
        request = _proxy_for(proxy, signal)
        if request is not None:
            return request.source_ip
    return ""


@dataclass(frozen=True)
class SemanticPolicy:
    version: int = 1
    window_seconds: int = 300
    search_window_seconds: int = 60
    search_threshold: int = 5
    search_min_duration_ms: float = 200.0
    purchase_window_seconds: int = 10
    sql_window_seconds: int = 60
    sql_threshold: int = 3
    outfile_sql_window_seconds: int = 5

    def __post_init__(self):
        for name in ("version", "window_seconds", "search_window_seconds", "search_threshold",
                     "purchase_window_seconds", "sql_window_seconds", "sql_threshold",
                     "outfile_sql_window_seconds"):
            value = getattr(self, name)
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if self.version != 1:
            raise ValueError("unsupported semantic rule version")
        for name in ("search_threshold", "sql_threshold"):
            if getattr(self, name) < 2:
                raise ValueError(f"{name} must be at least two")
        if (type(self.search_min_duration_ms) not in (int, float)
                or not math.isfinite(self.search_min_duration_ms)
                or self.search_min_duration_ms <= 0):
            raise ValueError("search_min_duration_ms must be finite and positive")

    def rule_metadata(self, rule_id):
        base = {"rule_id": rule_id, "rule_version": self.version}
        if rule_id in {SESSION_FIXATION, RESET_CLIENT_CHANGE, SCRIPT_EXFILTRATION}:
            base["window_seconds"] = self.window_seconds
        elif rule_id == SEARCH_LATENCY:
            base.update(window_seconds=self.search_window_seconds,
                        threshold=self.search_threshold,
                        min_duration_ms=self.search_min_duration_ms)
        elif rule_id == PURCHASE_OVERLAP:
            base["window_seconds"] = self.purchase_window_seconds
        elif rule_id == SQL_BURST:
            base.update(window_seconds=self.sql_window_seconds, threshold=self.sql_threshold)
        elif rule_id == SQL_OUTFILE:
            base["related_request_window_seconds"] = self.outfile_sql_window_seconds
        return base

    def all_rule_metadata(self):
        return [self.rule_metadata(rule_id) for rule_id in RULE_IDS]

    @classmethod
    def from_alert(cls, alert):
        if alert.get("rule_version") != 1:
            raise ValueError("unsupported semantic rule version")
        rule_id = alert.get("rule_id")
        kwargs = {}
        if rule_id in {SESSION_FIXATION, RESET_CLIENT_CHANGE, SCRIPT_EXFILTRATION}:
            kwargs["window_seconds"] = alert.get("window_seconds", cls.window_seconds)
        elif rule_id == SEARCH_LATENCY:
            kwargs.update(
                search_window_seconds=alert.get("window_seconds", cls.search_window_seconds),
                search_threshold=alert.get("threshold", cls.search_threshold),
                search_min_duration_ms=alert.get("min_duration_ms", cls.search_min_duration_ms),
            )
        elif rule_id == PURCHASE_OVERLAP:
            kwargs["purchase_window_seconds"] = alert.get(
                "window_seconds", cls.purchase_window_seconds)
        elif rule_id == SQL_BURST:
            kwargs.update(
                sql_window_seconds=alert.get("window_seconds", cls.sql_window_seconds),
                sql_threshold=alert.get("threshold", cls.sql_threshold),
            )
        elif rule_id == SQL_OUTFILE:
            kwargs["outfile_sql_window_seconds"] = alert.get(
                "related_request_window_seconds", cls.outfile_sql_window_seconds)
        return cls(**kwargs)


DEFAULT_POLICY = SemanticPolicy()


def _candidate(policy, adapter, rule_id, trigger, relevant, proxy, *, summary,
               signals, disposition="alert", username=None, host=None, anchor=None,
               trigger_event=None, elapsed_ns=None, extra=None):
    metadata = policy.rule_metadata(rule_id)
    ordered = _ordered(relevant)
    ids = _evidence_ids(ordered, proxy)
    identity = json.dumps([metadata, trigger.scope, ids], sort_keys=True)
    row = {
        "alert_id": f"alt_{uuid5(NAMESPACE_URL, identity)}",
        **metadata,
        "adapter": adapter,
        "scope": trigger.scope,
        "host": host if host is not None else trigger.host,
        "username": username if username is not None else trigger.actor,
        "source_ip": _source_ip(ordered, proxy),
        "triggered_at": trigger.timestamp,
        "anchor_event_id": (anchor or ordered[0]).event_id,
        "trigger_event_id": (trigger_event or trigger).event_id,
        "evidence_ids": ids,
        "signals": signals,
        "disposition": disposition,
        "risk_score": 4 if disposition == "alert" else 2,
        "alert_threshold": 4,
        "summary": summary,
        "limitation": LIMITATIONS[rule_id],
    }
    if elapsed_ns is not None:
        row["elapsed_ns"] = elapsed_ns
    if extra:
        row.update(extra)
    return row


def _session_fixation(policy, adapter, by_kind, proxy):
    seeds = defaultdict(list)
    for signal in _ordered(by_kind["session_seeded"]):
        seeds[signal.scope, signal.host, signal.session].append(signal)
    limit = policy.window_seconds * 1_000_000_000
    rows = []
    for login in _ordered(by_kind["session_sign_in"]):
        if not login.session or not login.actor or login.attributes.get("rotated") is not False:
            continue
        candidates = seeds.get((login.scope, login.host, login.session), [])
        seed = next((item for item in reversed(candidates)
                     if 0 <= login.instant - item.instant <= limit), None)
        if seed is None:
            continue
        elapsed = login.instant - seed.instant
        rows.append(_candidate(
            policy, adapter, SESSION_FIXATION, login, [seed, login], proxy,
            summary=("A session identifier supplied in a query parameter was authenticated "
                     "without session rotation."),
            signals={"query_supplied_session": [seed.event_id],
                     "unrotated_login": [login.event_id]},
            username=login.actor, host=login.host, anchor=seed, trigger_event=login,
            elapsed_ns=elapsed,
        ))
    return rows


def _cross_owner(policy, adapter, by_kind, proxy):
    rows = []
    for signal in _ordered(by_kind["object_access"]):
        if (signal.attributes.get("outcome") != "viewed"
                or signal.attributes.get("owner_matches_actor") is not False):
            continue
        rows.append(_candidate(
            policy, adapter, CROSS_OWNER, signal, [signal], proxy,
            summary="An authenticated account viewed an object owned by a different account.",
            signals={"cross_owner_access": [signal.event_id]},
        ))
    return rows


def _token_mismatch(policy, adapter, by_kind, proxy):
    rows = []
    for signal in _ordered(by_kind["token_algorithm_event"]):
        actual, expected = signal.attributes.get("token_alg", ""), signal.attributes.get(
            "expected_alg", "")
        accepted = signal.attributes.get("accepted") is True
        if accepted:
            summary = ("A token was accepted with an algorithm that differs from the verifier's "
                       "expected algorithm.")
            if actual and expected:
                summary = f"A token using {actual} was accepted while {expected} was expected."
            disposition = "alert"
        else:
            summary = ("A token using an unexpected algorithm was rejected by the verifier.")
            if actual and expected:
                summary = f"A token using {actual} was rejected while {expected} was expected."
            disposition = "observation"
        rows.append(_candidate(
            policy, adapter, TOKEN_MISMATCH, signal, [signal], proxy,
            summary=summary, signals={"algorithm_mismatch": [signal.event_id]},
            disposition=disposition,
        ))
    return rows


def _internal_fetch(policy, adapter, by_kind, proxy):
    rows = []
    for signal in _ordered(by_kind["server_fetch"]):
        target_scope = signal.attributes.get("target_scope")
        if target_scope not in INTERNAL_TARGET_SCOPES:
            continue
        outcome = signal.attributes.get("outcome")
        if outcome == "fetched":
            rows.append(_candidate(
                policy, adapter, INTERNAL_FETCH, signal, [signal], proxy,
                summary=f"The server fetched a non-public ({target_scope}) target from an application route.",
                signals={"internal_target_fetch": [signal.event_id]},
                extra={"target_scope": target_scope},
            ))
        elif outcome == "error":
            rows.append(_candidate(
                policy, adapter, INTERNAL_FETCH, signal, [signal], proxy,
                summary=(f"An application route attempted to fetch a non-public ({target_scope}) "
                         "target but the fetch failed."),
                signals={"internal_target_fetch": [signal.event_id]},
                disposition="observation", extra={"target_scope": target_scope},
            ))
    return rows


def _path_traversal(policy, adapter, by_kind, proxy):
    rows = []
    for signal in _ordered(by_kind["file_access"]):
        if signal.attributes.get("path_scope") != "escaped":
            continue
        outcome = signal.attributes.get("outcome")
        if outcome == "read":
            rows.append(_candidate(
                policy, adapter, PATH_TRAVERSAL, signal, [signal], proxy,
                summary=("A file request resolved outside the application's file directory and "
                         "was read."),
                signals={"escaped_file_read": [signal.event_id]},
            ))
        elif outcome == "not_found":
            rows.append(_candidate(
                policy, adapter, PATH_TRAVERSAL, signal, [signal], proxy,
                summary=("A file request resolved outside the application's file directory and "
                         "did not find a readable file."),
                signals={"escaped_file_read": [signal.event_id]}, disposition="observation",
            ))
    return rows


def _unsafe_state_change(policy, adapter, by_kind, proxy):
    rows = []
    for signal in _ordered(by_kind["privileged_state_change"]):
        if signal.attributes.get("outcome") != "granted":
            continue
        state_change = signal.attributes.get("state_change") is True
        method = signal.attributes.get("method", "")
        unsafe_method = method in {"GET", "HEAD"} or state_change
        if not unsafe_method or signal.attributes.get("csrf_token_supplied") is True:
            continue
        rows.append(_candidate(
            policy, adapter, UNSAFE_STATE_CHANGE, signal, [signal], proxy,
            summary=("A state-changing grant was accepted on a GET request without a CSRF token."
                     if method in {"GET", "HEAD"} or not method else
                     "A state-changing grant was accepted without a CSRF token."),
            signals={"unsafe_state_change": [signal.event_id]},
        ))
    return rows


def _script_exfiltration(policy, adapter, by_kind, proxy):
    rows = []
    window = policy.window_seconds * 1_000_000_000
    reviews = _ordered(by_kind["review_content"])
    reports = _ordered(by_kind["content_report"])
    for review in reviews:
        if (review.attributes.get("outcome") == "stored"
                and review.attributes.get("script_markup") is True):
            rows.append(_candidate(
                policy, adapter, SCRIPT_EXFILTRATION, review, [review], proxy,
                summary="A review containing script markup was stored.",
                signals={"script_markup": [review.event_id]}, disposition="observation",
            ))
    for exfil in _ordered(by_kind["browser_data_received"]):
        if exfil.attributes.get("outcome") != "stored" or not exfil.attributes.get("data_length"):
            continue
        pair = None
        for report in reversed(reports):
            elapsed = exfil.instant - report.instant
            if not 0 <= elapsed <= window:
                continue
            if report.scope != exfil.scope:
                continue
            product = report.attributes.get("product_id")
            for review in reversed(reviews):
                review_elapsed = report.instant - review.instant
                if not 0 <= review_elapsed <= window or review.scope != report.scope:
                    continue
                if (review.attributes.get("outcome") != "stored"
                        or review.attributes.get("script_markup") is not True):
                    continue
                review_product = review.attributes.get("product_id")
                if product is not None and review_product is not None and product != review_product:
                    continue
                pair = (review, report)
                break
            if pair:
                break
        if pair is None:
            continue
        review, report = pair
        relevant = [review, report, exfil]
        rows.append(_candidate(
            policy, adapter, SCRIPT_EXFILTRATION, exfil, relevant, proxy,
            summary=("A stored review containing script markup was reported and the "
                     "browser-data collection endpoint later received data."),
            signals={"script_review": [review.event_id],
                     "moderation_report": [report.event_id],
                     "browser_data_received": [exfil.event_id]},
            username=review.actor or report.actor, host=review.host,
            anchor=review, trigger_event=exfil,
            elapsed_ns=exfil.instant - review.instant,
        ))
    return rows


def _search_latency(policy, adapter, by_kind, proxy):
    groups = defaultdict(list)
    for signal in _ordered(by_kind["search_query"]):
        groups[signal.scope, signal.host, signal.actor].append(signal)
    rows = []
    limit = policy.search_window_seconds * 1_000_000_000
    for (_, _, actor), signals in groups.items():
        window = deque(maxlen=policy.search_threshold)
        seen, active = set(), False
        for signal in signals:
            if signal.request_id in seen:
                continue
            seen.add(signal.request_id)
            if signal.attributes.get("duration_ms", 0) < policy.search_min_duration_ms:
                continue
            cutoff = signal.instant - limit
            while window and window[0].instant < cutoff:
                window.popleft()
            if not window:
                active = False
            window.append(signal)
            if not active and len(window) >= policy.search_threshold:
                relevant = list(window)
                rows.append(_candidate(
                    policy, adapter, SEARCH_LATENCY, signal, relevant, proxy,
                    summary=(f"{len(relevant)} searches by one account took at least "
                             f"{policy.search_min_duration_ms:g} ms each within "
                             f"{policy.search_window_seconds} seconds."),
                    signals={"slow_searches": [item.event_id for item in relevant]},
                    username=actor, anchor=relevant[0], trigger_event=signal,
                    elapsed_ns=signal.instant - relevant[0].instant,
                ))
                active = True
    return rows


def _reset_client_change(policy, adapter, by_kind, proxy):
    groups = defaultdict(list)
    for signal in _ordered(by_kind["password_reset_completed"]):
        groups[signal.scope, signal.host, signal.actor].append(signal)
    rows = []
    limit = policy.window_seconds * 1_000_000_000
    for (_, _, account), signals in groups.items():
        recent = []
        for signal in signals:
            if not signal.client:
                continue
            cutoff = signal.instant - limit
            recent = [item for item in recent if item.instant >= cutoff and item.client]
            previous = next((item for item in reversed(recent)
                             if item.client != signal.client
                             and not (item.request_id and signal.request_id
                                      and item.request_id == signal.request_id)), None)
            if previous is not None:
                elapsed = signal.instant - previous.instant
                rows.append(_candidate(
                    policy, adapter, RESET_CLIENT_CHANGE, signal, [previous, signal], proxy,
                    summary=(f"Two completed password resets for one account used different "
                             f"user-agent fingerprints within {policy.window_seconds} seconds."),
                    signals={"completed_resets": [previous.event_id, signal.event_id],
                             "client_change": [previous.event_id, signal.event_id]},
                    username=account, anchor=previous, trigger_event=signal, elapsed_ns=elapsed,
                ))
            recent.append(signal)
    return rows


def _prototype_override(policy, adapter, by_kind, proxy):
    rows = []
    for signal in _ordered(by_kind["client_config_override"]):
        if signal.attributes.get("prototype_keys") is not True:
            continue
        outcome = signal.attributes.get("outcome")
        if outcome == "accepted":
            rows.append(_candidate(
                policy, adapter, PROTOTYPE_OVERRIDE, signal, [signal], proxy,
                summary=("A client-supplied configuration override containing prototype-related "
                         "keys was accepted."),
                signals={"prototype_keys": [signal.event_id]},
            ))
        elif outcome == "rejected":
            rows.append(_candidate(
                policy, adapter, PROTOTYPE_OVERRIDE, signal, [signal], proxy,
                summary=("A client-supplied configuration override containing prototype-related "
                         "keys was rejected."),
                signals={"prototype_keys": [signal.event_id]}, disposition="observation",
            ))
    return rows


def _purchase_overlap(policy, adapter, by_kind, proxy):
    groups = defaultdict(list)
    for signal in _ordered(by_kind["purchase_completed"]):
        groups[signal.scope, signal.host, signal.actor].append(signal)
    rows = []
    limit = policy.purchase_window_seconds * 1_000_000_000
    for (_, _, actor), signals in groups.items():
        recent = []
        for signal in signals:
            cost = signal.attributes.get("cost", 0)
            before = signal.attributes.get("balance_before")
            after = signal.attributes.get("balance")
            if not signal.actor or not _number(cost) or cost <= 0:
                continue
            if before is None or after is None or after >= before:
                continue
            cutoff = signal.instant - limit
            recent = [item for item in recent if item.instant >= cutoff]
            previous = next((item for item in reversed(recent)
                             if item.attributes.get("balance_before") == before
                             and not (item.request_id and signal.request_id
                                      and item.request_id == signal.request_id)), None)
            if previous is not None:
                elapsed = signal.instant - previous.instant
                rows.append(_candidate(
                    policy, adapter, PURCHASE_OVERLAP, signal, [previous, signal], proxy,
                    summary=(f"Two successful purchases by one account reported the same "
                             f"pre-purchase balance within {policy.purchase_window_seconds} "
                             f"seconds."),
                    signals={"overlapping_purchases": [previous.event_id, signal.event_id]},
                    username=actor, anchor=previous, trigger_event=signal, elapsed_ns=elapsed,
                ))
            recent.append(signal)
    return rows


def _sql_burst(policy, adapter, by_kind, proxy):
    groups = defaultdict(list)
    for signal in _ordered(by_kind["sql_statement"]):
        groups[signal.scope, signal.host, signal.actor].append(signal)
    rows = []
    limit = policy.sql_window_seconds * 1_000_000_000
    for (_, _, actor), signals in groups.items():
        window = deque(maxlen=policy.sql_threshold)
        seen, active = set(), False
        for signal in signals:
            dedupe = signal.request_id or signal.event_id
            if dedupe in seen:
                continue
            seen.add(dedupe)
            cutoff = signal.instant - limit
            while window and window[0].instant < cutoff:
                window.popleft()
            if not window:
                active = False
            window.append(signal)
            if not active and len(window) >= policy.sql_threshold:
                relevant = list(window)
                rows.append(_candidate(
                    policy, adapter, SQL_BURST, signal, relevant, proxy,
                    summary=(f"{len(relevant)} SQL statement events attributed to one account "
                             f"were recorded within {policy.sql_window_seconds} seconds."),
                    signals={"sql_statements": [item.event_id for item in relevant]},
                    username=actor, anchor=relevant[0], trigger_event=signal,
                    elapsed_ns=signal.instant - relevant[0].instant,
                ))
                active = True
    return rows


def _sql_outfile(policy, adapter, by_kind, proxy):
    statements = _ordered(by_kind["sql_statement"])
    rows = []
    limit = policy.outfile_sql_window_seconds * 1_000_000_000
    for write in _ordered(by_kind["sensitive_file_write"]):
        matches = []
        if write.request_id:
            for statement in statements:
                if (statement.scope == write.scope
                        and statement.request_id == write.request_id
                        and abs(write.instant - statement.instant) <= limit):
                    matches.append(statement)
        statement = min(matches, key=lambda item: (
            abs(write.instant - item.instant), item.event_id), default=None)
        relevant = [write] + ([statement] if statement else [])
        summary = ("A file was written through the TETOUANI lesson path"
                   + (" during an authenticated SQL statement request."
                      if statement else "."))
        signals = {"file_write": [write.event_id]}
        if statement:
            signals["sql_statement"] = [statement.event_id]
        rows.append(_candidate(
            policy, adapter, SQL_OUTFILE, write, relevant, proxy,
            summary=summary, signals=signals,
            anchor=statement or write, trigger_event=write,
        ))
    return rows


def _incomplete_semantic_events(rows, adapter):
    count = 0
    for row in rows:
        if not isinstance(row, dict) or row.get("service") != "web-app":
            continue
        event_type, outcome = row.get("event_type"), row.get("outcome")
        if adapter == "market":
            if event_type == "object_access" and outcome == "viewed" and type(
                    row.get("owner_matches_actor")) is not bool:
                count += 1
            elif event_type == "fetch_request" and row.get("target_scope") not in TARGET_SCOPES:
                count += 1
            elif event_type == "file_access" and row.get("path_scope") not in PATH_SCOPES:
                count += 1
            elif (event_type == "review_submitted" and outcome == "stored"
                  and type(row.get("script_markup")) is not bool):
                count += 1
            elif (event_type == "password_reset_used" and outcome == "success"
                  and not _text(row, "user_agent_sha256")):
                count += 1
            elif (event_type == "jwt_accepted" and outcome == "accepted"
                  and type(row.get("alg_mismatch")) is not bool):
                count += 1
        elif adapter == "enpcs":
            if (event_type == "client_config_override"
                    and type(row.get("prototype_keys")) is not bool):
                count += 1
            elif (event_type == "store_purchase" and outcome == "success"
                  and not all(_number(row.get(field)) for field in
                              ("cost", "balance_before", "balance"))):
                count += 1
            elif (event_type == "jwt_accepted" and outcome == "accepted"
                  and type(row.get("alg_mismatch")) is not bool):
                count += 1
    return count


def evaluate_semantics(events, adapter, policy=DEFAULT_POLICY):
    if adapter not in ADAPTERS:
        raise ValueError(f"unknown web observation adapter: {adapter}")
    rows = list(events)
    unique = {}
    for row in rows:
        signal = adapt_semantic(row, adapter)
        if signal is not None:
            unique.setdefault((signal.scope, signal.event_id), signal)
    signals = list(unique.values())
    proxy = _proxy_map(signals)
    by_kind = defaultdict(list)
    for signal in signals:
        if signal.kind != "http_request":
            by_kind[signal.kind].append(signal)
    semantic_signals = [signal for signal in signals if signal.kind != "http_request"]
    candidates = []
    for rule in (_session_fixation, _cross_owner, _token_mismatch, _internal_fetch,
                 _path_traversal, _unsafe_state_change, _script_exfiltration,
                 _search_latency, _reset_client_change, _prototype_override,
                 _purchase_overlap, _sql_burst, _sql_outfile):
        candidates.extend(rule(policy, adapter, by_kind, proxy))
    coverage = {
        "semantic_status": ("evaluated" if semantic_signals
                            else "insufficient_observed_telemetry"),
        "semantic_events": len(semantic_signals),
        "observed_semantic_kinds": sorted({signal.kind for signal in semantic_signals}),
        "incomplete_semantic_events": _incomplete_semantic_events(rows, adapter),
    }
    return candidates, coverage
