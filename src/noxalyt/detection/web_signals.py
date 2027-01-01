"""Evaluate portable web session signals with explicit evidence and coverage."""

from collections import defaultdict
from dataclasses import dataclass
from ipaddress import ip_address, ip_network
import json
from uuid import NAMESPACE_URL, uuid5

from noxalyt.detection.time import parse_timestamp
from noxalyt.detection.web import LIMITATION, RULE_ID, SUMMARY

VERSION = 2
KINDS = {"session_sign_in", "session_client_change", "http_request"}


@dataclass(frozen=True)
class Observation:
    event_id: str
    kind: str
    timestamp: str
    scope: str
    host: str
    actor: str = ""
    session: str = ""
    request_id: str = ""
    previous_client: str = ""
    current_client: str = ""
    source_ip: str = ""


def _text(row, field):
    value = row.get(field)
    return value if isinstance(value, str) else ""


def adapt_market(row):
    """Map Market telemetry into the portable session vocabulary."""
    kind = None
    if row.get("service") == "web-nginx":
        kind = "http_request"
    elif row.get("service") == "web-app":
        if row.get("event_type") == "session_user_agent_changed":
            kind = "session_client_change"
        elif (row.get("event_type") == "login_success" and row.get("auth_method") == "session"
              and row.get("outcome") == "success"):
            kind = "session_sign_in"
    if kind:
        tenant = _text(row, "tenant_id")
        deployment = _text(row, "deployment_id")
        if bool(tenant) != bool(deployment):
            raise ValueError("scoped web events require tenant_id and deployment_id together")
        scope = json.dumps([tenant, deployment], separators=(",", ":")) if tenant else "market-local"
        return Observation(
            row["event_id"], kind, row["timestamp"], scope, row["host"],
            _text(row, "actor"), _text(row, "session_sha256"), _text(row, "request_id"),
            _text(row, "previous_user_agent_sha256"), _text(row, "current_user_agent_sha256"),
            _text(row, "source_ip"),
        )
    return None


def adapt_enpcs(row):
    """Map ENPCS proxy telemetry without inventing Market session events.

    ENPCS authenticates API requests with JWTs rather than browser sessions, so
    only its proxy request records participate in the portable session view.
    The resulting coverage is explicitly insufficient for session-risk rules.
    """
    if row.get("service") != "web-nginx":
        return None
    host = _text(row, "host")
    if not host:
        return None
    tenant = _text(row, "tenant_id")
    deployment = _text(row, "deployment_id")
    if bool(tenant) != bool(deployment):
        raise ValueError("scoped web events require tenant_id and deployment_id together")
    scope = (json.dumps([tenant, deployment], separators=(",", ":"))
             if tenant else (_text(row, "scope") or "enpcs-local"))
    return Observation(
        row["event_id"], "http_request", row["timestamp"], scope, host,
        request_id=_text(row, "request_id"),
        source_ip=_text(row, "source_ip"),
    )


def adapt_canonical(row):
    """Accept already-mapped observations from another source."""
    if row.get("kind") not in KINDS:
        return None
    if not _text(row, "scope") or not _text(row, "host"):
        raise ValueError("canonical observations require a source scope and host")
    return Observation(
        row["event_id"], row["kind"], row["timestamp"], row["scope"], row["host"],
        _text(row, "actor"), _text(row, "session"), _text(row, "request_id"),
        _text(row, "previous_client"), _text(row, "current_client"), _text(row, "source_ip"),
    )


ADAPTERS = {"market": adapt_market, "enpcs": adapt_enpcs, "canonical": adapt_canonical}


def _network(value):
    try:
        address = ip_address(value)
        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped
        return ip_network((address, 24 if address.version == 4 else 64), strict=False)
    except ValueError:
        return None


@dataclass(frozen=True)
class SessionRiskPolicy:
    window_seconds: int = 300
    alert_threshold: int = 4

    def __post_init__(self):
        if type(self.window_seconds) is not int or self.window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")
        if type(self.alert_threshold) is not int or not 2 <= self.alert_threshold <= 4:
            raise ValueError("alert_threshold must be between 2 and 4")

    @property
    def metadata(self):
        return {"rule_id": RULE_ID, "rule_version": VERSION, "window_seconds": self.window_seconds,
                "alert_threshold": self.alert_threshold,
                "signal_weights": {"client_change": 1, "network_change": 1, "prior_client_change": 2},
                "network_prefix_bits": {"ipv4": 24, "ipv6": 64}}

    @staticmethod
    def prepare(events, adapter):
        if adapter not in ADAPTERS:
            raise ValueError(f"unknown web observation adapter: {adapter}")
        observations = {}
        for event in events:
            record = ADAPTERS[adapter](event)
            if record is not None:
                observations.setdefault((record.scope, record.event_id), record)
        proxy = defaultdict(list)
        sessions = []
        observed_kinds = set()
        incomplete_session_events = 0
        for record in observations.values():
            if record.kind == "http_request":
                if record.request_id and _network(record.source_ip):
                    proxy[record.scope, record.request_id].append(record)
                    observed_kinds.add(record.kind)
            elif record.session and record.actor and (
                record.kind == "session_sign_in" or
                (record.previous_client and record.current_client and record.previous_client != record.current_client)
            ):
                observed_kinds.add(record.kind)
                sessions.append((parse_timestamp(record.timestamp), record))
            else:
                incomplete_session_events += 1

        required_kinds = KINDS - {"http_request"}
        coverage = {
            "status": "evaluated" if required_kinds <= observed_kinds else "insufficient_observed_telemetry",
            "observed_kinds": sorted(observed_kinds),
            "unobserved_session_kinds": sorted(required_kinds - observed_kinds),
            "incomplete_session_events": incomplete_session_events,
            "candidates_without_network_comparison": 0,
        }
        return proxy, sessions, coverage

    def evaluate(self, events, adapter="market"):
        proxy, sessions, coverage = self.prepare(events, adapter)
        # Evaluate changes before sign-ins at a timestamp tie.
        sessions.sort(key=lambda pair: (pair[0], pair[1].kind == "session_sign_in", pair[1].event_id))
        last_login, prior_change, candidates = {}, {}, []
        limit = self.window_seconds * 1_000_000_000

        def request_context(record):
            matches = proxy.get((record.scope, record.request_id), [])
            return matches[0] if len(matches) == 1 else None

        for instant, change in sessions:
            key = (change.scope, change.host, change.actor, change.session)
            if change.kind == "session_sign_in":
                last_login[key] = (instant, change)
                prior_change.pop(key, None)
                continue
            if key not in last_login:
                continue
            login_time, login = last_login[key]
            elapsed = instant - login_time
            if not 0 < elapsed <= limit:
                continue

            signals = {"client_change": [login.event_id, change.event_id]}
            start, end = request_context(login), request_context(change)
            if not start or not end:
                coverage["candidates_without_network_comparison"] += 1
            elif _network(start.source_ip) != _network(end.source_ip):
                signals["network_change"] = [start.event_id, end.event_id]
            prior = prior_change.get(key)
            if (prior and prior[0] < instant and change.request_id and prior[1].request_id
                    and change.request_id != prior[1].request_id
                    and change.previous_client == prior[1].current_client):
                signals["prior_client_change"] = [prior[1].event_id]
            prior_change[key] = (instant, change)

            policy = self.metadata
            score = sum(policy["signal_weights"][name] for name in signals)
            trigger = change.event_id
            identity = f"noxalyt:{RULE_ID}:v{VERSION}:{change.scope}:{trigger}"
            evidence_ids = [login.event_id, change.event_id]
            evidence_ids.extend(record.event_id for record in (start, end) if record)
            evidence_ids.extend(eid for ids in signals.values() for eid in ids)
            candidates.append({
                "alert_id": f"alt_{uuid5(NAMESPACE_URL, identity)}", **policy,
                "adapter": adapter, "scope": change.scope, "triggered_at": change.timestamp,
                "anchor_event_id": login.event_id, "trigger_event_id": trigger,
                "evidence_ids": list(dict.fromkeys(evidence_ids)), "signals": signals,
                "username": change.actor, "host": change.host, "source_ip": end.source_ip if end else "",
                "elapsed_ns": elapsed, "risk_score": score,
                "disposition": "alert" if score >= self.alert_threshold else "observation",
                "summary": SUMMARY, "limitation": LIMITATION,
            })
        return candidates, coverage
