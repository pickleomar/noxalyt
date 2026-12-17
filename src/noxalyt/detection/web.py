"""Raise review alerts from normalized web telemetry."""

from collections import defaultdict
from dataclasses import dataclass
from uuid import NAMESPACE_URL, uuid5

from noxalyt.detection.time import parse_timestamp

RULE_ID = "web-authenticated-session-client-change"
RULE_VERSION = 1
SUMMARY = "User-agent fingerprint changed shortly after sign-in on the same authenticated session."
LIMITATION = "The change can be benign. These records do not establish who used the session or that it was compromised."


@dataclass(frozen=True)
class SessionClientChange:
    window_seconds: int = 300

    def __post_init__(self):
        if type(self.window_seconds) is not int or self.window_seconds <= 0:
            raise ValueError("window_seconds must be a positive integer")

    @property
    def metadata(self):
        return {"rule_id": RULE_ID, "rule_version": RULE_VERSION, "window_seconds": self.window_seconds}

    def detect(self, events):
        """Evaluate event time, correlate app records and cite unambiguous proxy context."""
        unique = {event["event_id"]: event for event in events}
        proxies = defaultdict(list)
        app = []
        for event in unique.values():
            request_id = event.get("request_id")
            if event["service"] == "web-nginx" and request_id:
                proxies[request_id].append(event)
            if event["service"] == "web-app" and event.get("event_type") in {
                "login_success", "session_user_agent_changed",
            }:
                app.append((parse_timestamp(event["timestamp"]), event))
        # At a timestamp tie, a change must not use a login that is not strictly earlier.
        app.sort(key=lambda item: (item[0], item[1]["event_type"] == "login_success", item[1]["event_id"]))
        last_login = {}
        alerts = []
        for instant, event in app:
            # The actor is the authenticated account. An anonymous session event
            # or a login for a different account cannot anchor a match.
            actor = event.get("actor")
            session = event.get("session_sha256")
            if not actor or not session:
                continue
            key = (event["host"], actor, session)
            if event["event_type"] == "login_success":
                if event.get("outcome") == "success" and event.get("auth_method") == "session":
                    last_login[key] = (instant, event)
                continue
            previous = event.get("previous_user_agent_sha256")
            current = event.get("current_user_agent_sha256")
            if not previous or not current or previous == current or key not in last_login:
                continue
            login_time, login = last_login[key]
            delta = instant - login_time
            if not 0 < delta <= self.window_seconds * 1_000_000_000:
                continue
            trigger = event["event_id"]
            evidence = []
            trigger_proxy = None
            for observation in (login, event):
                evidence.append(observation["event_id"])
                matches = proxies.get(observation.get("request_id"), [])
                if len(matches) == 1:
                    evidence.append(matches[0]["event_id"])
                    if observation is event:
                        trigger_proxy = matches[0]
            identity = f"noxalyt:{RULE_ID}:v{RULE_VERSION}:{trigger}"
            alerts.append({
                "alert_id": f"alt_{uuid5(NAMESPACE_URL, identity)}",
                **self.metadata,
                "triggered_at": event["timestamp"],
                "trigger_event_id": trigger,
                "anchor_event_id": login["event_id"],
                "evidence_ids": list(dict.fromkeys(evidence)),
                "username": actor,
                "host": event["host"],
                "source_ip": (trigger_proxy.get("source_ip") or "") if trigger_proxy else "",
                "elapsed_ns": delta,
                "summary": SUMMARY,
                "limitation": LIMITATION,
            })
        return alerts
