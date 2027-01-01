"""Build deterministic findings from alerts and their cited evidence."""

import hashlib
import json
from dataclasses import replace
from pathlib import Path

from noxalyt.detection.ssh_bruteforce import MIN_FAILURES, RULE_ID, WINDOW_NS
from noxalyt.detection.time import parse_timestamp
from noxalyt.detection.web import LIMITATION, RULE_ID as WEB_RULE_ID, SessionClientChange
from noxalyt.detection.web_bursts import RULES, adapt_request, detect_bursts
from noxalyt.detection.web_semantics import (
    LIMITATIONS as SEMANTIC_LIMITATIONS,
    RULE_IDS as SEMANTIC_RULE_IDS,
    SemanticPolicy,
    adapt_semantic,
    evaluate_semantics,
)
from noxalyt.detection.web_signals import SessionRiskPolicy, VERSION
from noxalyt.ingest.web import normalize_record, utc_timestamp


def _verified_reference(event, entry, root, captures):
    """Find a readable, unchanged copy of the record within the evidence root."""
    digest = event.get("raw_sha256")
    if not digest or not entry or entry.get("raw_sha256") != digest:
        return None
    for ref in entry["raw_refs"]:
        try:
            path = (root / ref["path"]).resolve()
            line_number = ref["line"]
            if not path.is_relative_to(root) or line_number < 1:
                continue
            if path not in captures:
                captures[path] = path.read_text(encoding="utf-8").splitlines()
            raw = captures[path][line_number - 1]
        except (OSError, IndexError, ValueError):
            continue
        if hashlib.sha256(raw.encode("utf-8")).hexdigest() == digest:
            return ref
    return None


def investigate_ssh(alert, events_by_id, evidence, evidence_root):
    """Return a JSON-ready finding without changing the alert or its evidence."""
    if alert["rule_id"] != RULE_ID:
        raise ValueError(f"unsupported investigation rule: {alert['rule_id']}")
    root = Path(evidence_root).resolve()
    trigger_time = parse_timestamp(alert["triggered_at"])
    cited_ids = list(dict.fromkeys(alert["evidence_ids"]))
    # The detector puts the triggering success last in the evidence list.
    trigger_id = alert["evidence_ids"][-1] if cited_ids else None
    dimensions = ("username", "host", "source_ip")
    captures, timeline, missing, unverified = {}, [], [], []

    for event_id in cited_ids:
        event = events_by_id.get(event_id)
        if event is None:
            missing.append(event_id)
            continue
        ref = _verified_reference(event, evidence.get(event_id), root, captures)
        time = parse_timestamp(event["timestamp"])
        expected_event = (
            event["outcome"] == "success" and time == trigger_time
            if event_id == trigger_id else
            event["outcome"] == "failed" and 0 < trigger_time - time <= WINDOW_NS
        )
        if (ref is None or not expected_event or event["service"] != "ssh"
                or any(event[key] != alert[key] for key in dimensions)):
            unverified.append(event_id)
            continue
        timeline.append({
            "event_id": event_id,
            "timestamp": event["timestamp"],
            "outcome": event["outcome"],
            "raw_ref": ref,
        })

    timeline.sort(key=lambda entry: (parse_timestamp(entry["timestamp"]), entry["event_id"]))
    failure_count = sum(entry["outcome"] == "failed" for entry in timeline)
    success_verified = any(entry["outcome"] == "success" for entry in timeline)
    confirmed = failure_count >= MIN_FAILURES and success_verified
    failures = "failed login" if failure_count == 1 else "failed logins"
    subject = f"for {alert['username']} from {alert['source_ip']} on {alert['host']}"
    trigger = (
        f"The triggering successful login was verified at {alert['triggered_at']}."
        if success_verified else "The triggering successful login could not be verified."
    )
    limitations = [
        "The login pattern alone does not establish that the account was compromised."
    ]
    if not confirmed:
        limitations.append("The available evidence does not confirm the detector's threshold and triggering success together.")
    return {
        "alert_id": alert["alert_id"],
        "rule_id": alert["rule_id"],
        **{key: alert[key] for key in dimensions},
        "status": "confirmed" if confirmed else "insufficient_evidence",
        "finding": f"Verified {failure_count} {failures} {subject} within the five-minute window. {trigger}",
        "verified_failure_count": failure_count,
        "triggering_success_verified": success_verified,
        "timeline": timeline,
        "evidence_ids": [entry["event_id"] for entry in timeline],
        "missing_evidence_ids": missing,
        "unverified_evidence_ids": unverified,
        "limitations": limitations,
    }


def _investigate_burst(alert, events_by_id, evidence, root, captures):
    """Reconstruct the triggering window from original bytes, not normalized status fields."""
    if alert["rule_version"] != 1 or alert["adapter"] not in {"market", "enpcs", "canonical"}:
        raise ValueError("unsupported burst rule version or adapter")
    rule = replace(RULES[alert["rule_id"]], threshold=alert["request_threshold"],
                   window_seconds=alert["window_seconds"])
    adapter = alert["adapter"]
    records, timeline, missing, unverified = [], [], [], []
    for event_id in dict.fromkeys(alert["evidence_ids"]):
        event = events_by_id.get(event_id)
        if event is None:
            missing.append(event_id)
            continue
        ref = _verified_reference(event, evidence.get(event_id), root, captures)
        if ref is None:
            unverified.append(event_id)
            continue
        raw = captures[(root / ref["path"]).resolve()][ref["line"] - 1]
        try:
            record = normalize_record(raw, ref)
            if not record or record["event_id"] != event_id:
                raise ValueError("record identity mismatch")
            for key in ("tenant_id", "deployment_id"):
                if key in event:
                    record[key] = event[key]
            request = adapt_request(record, adapter)
            if not request or request.rule_id != rule.rule_id or request != adapt_request(event, adapter):
                raise ValueError("request does not match normalized evidence")
        except (TypeError, ValueError, KeyError):
            unverified.append(event_id)
            continue
        records.append(record)
        timeline.append({"event_id": event_id, "timestamp": request.timestamp, "raw_ref": ref,
                         "event_type": record["event_type"], "outcome": request.outcome})

    candidates, _ = detect_bursts(records, adapter, (rule,))
    matched = next((row for row in candidates if all(alert.get(k) == v for k, v in row.items())), None)
    confirmed = bool(matched and not missing and not unverified)
    timeline.sort(key=lambda item: (parse_timestamp(item["timestamp"]), item["event_id"]))
    return {
        "alert_id": alert["alert_id"], "rule_id": rule.rule_id,
        "status": "confirmed" if confirmed else "insufficient_evidence",
        "finding": ("Verified " + matched["summary"] if confirmed else
                    "The original records do not verify the reported request burst."),
        "timeline": timeline, "evidence_ids": [item["event_id"] for item in timeline],
        "missing_evidence_ids": missing, "unverified_evidence_ids": unverified,
        "limitations": [rule.limitation],
    }


def _investigate_semantic(alert, events_by_id, evidence, root, captures):
    """Recheck a semantic web alert from original records, not alert text."""
    if alert["rule_id"] not in SEMANTIC_RULE_IDS or alert.get("rule_version") != 1:
        raise ValueError("unsupported semantic rule version")
    adapter = alert.get("adapter")
    if adapter not in {"market", "enpcs"}:
        raise ValueError("unsupported semantic investigation adapter")
    policy = SemanticPolicy.from_alert(alert)
    records, timeline, missing, unverified = [], [], [], []
    for event_id in dict.fromkeys(alert["evidence_ids"]):
        event = events_by_id.get(event_id)
        if event is None:
            missing.append(event_id)
            continue
        ref = _verified_reference(event, evidence.get(event_id), root, captures)
        if ref is None:
            unverified.append(event_id)
            continue
        raw = captures[(root / ref["path"]).resolve()][ref["line"] - 1]
        try:
            record = normalize_record(raw, ref)
            if not record or record["event_id"] != event_id:
                raise ValueError("record identity mismatch")
            for key in ("tenant_id", "deployment_id"):
                if key in event:
                    record[key] = event[key]
            if adapt_semantic(record, adapter) is None:
                raise ValueError("record does not map to the semantic contract")
        except (TypeError, ValueError, KeyError):
            unverified.append(event_id)
            continue
        records.append(record)
        outcome = (f"HTTP {record.get('status', 'unknown')}"
                   if record["service"] == "web-nginx"
                   else str(record.get("outcome") or record.get("event_type") or "recorded"))
        timeline.append({
            "event_id": event_id, "timestamp": record["timestamp"],
            "raw_ref": ref, "event_type": record["event_type"], "outcome": outcome,
        })

    candidates, _ = evaluate_semantics(records, adapter, policy)
    matched = next((
        row for row in candidates
        if all(alert.get(key) == value for key, value in row.items())
    ), None)
    confirmed = bool(matched and not missing and not unverified)
    timeline.sort(key=lambda item: (parse_timestamp(item["timestamp"]), item["event_id"]))
    limitations = [SEMANTIC_LIMITATIONS[alert["rule_id"]]]
    if missing or unverified:
        limitations.append("Some cited records were missing or could not be verified.")
    return {
        "alert_id": alert["alert_id"], "rule_id": alert["rule_id"],
        "status": "confirmed" if confirmed else "insufficient_evidence",
        "finding": ("Verified " + matched["summary"] if confirmed else
                    "The original records do not verify the reported semantic finding."),
        "timeline": timeline,
        "evidence_ids": [entry["event_id"] for entry in timeline],
        "missing_evidence_ids": missing,
        "unverified_evidence_ids": unverified,
        "limitations": limitations,
    }


def investigate_web(alert, events_by_id, evidence, evidence_root, *, captures=None):
    """Recheck the alert against hash-verified raw application and proxy records."""
    root = Path(evidence_root).resolve()
    if captures is None:
        captures = {}
    if alert["rule_id"] in RULES:
        return _investigate_burst(alert, events_by_id, evidence, root, captures)
    if alert["rule_id"] in SEMANTIC_RULE_IDS:
        return _investigate_semantic(alert, events_by_id, evidence, root, captures)
    if alert["rule_id"] != WEB_RULE_ID:
        raise ValueError(f"unsupported investigation rule: {alert['rule_id']}")
    version = alert["rule_version"]
    upgraded = version == VERSION
    if upgraded:
        if alert.get("adapter") != "market":
            raise ValueError("raw investigation currently supports the Market adapter")
        rule = SessionRiskPolicy(alert["window_seconds"], alert["alert_threshold"])
    elif version == 1:
        rule = SessionClientChange(alert["window_seconds"])
    else:
        raise ValueError("unsupported web rule version")
    primary = {
        alert["anchor_event_id"]: "login_success",
        alert["trigger_event_id"]: "session_user_agent_changed",
    }
    if upgraded:
        for event_id in alert["signals"].get("prior_client_change", []):
            primary[event_id] = "session_user_agent_changed"
    verified, missing, unverified = {}, [], []
    for event_id in dict.fromkeys(alert["evidence_ids"]):
        event = events_by_id.get(event_id)
        if event is None:
            missing.append(event_id)
            continue
        ref = _verified_reference(event, evidence.get(event_id), root, captures)
        if ref is None:
            unverified.append(event_id)
            continue

        raw = json.loads(captures[(root / ref["path"]).resolve()][ref["line"] - 1])
        service = raw["service"]
        expected = primary.get(event_id)
        if expected:
            if service != "web-app" or raw.get("event_type") != expected:
                unverified.append(event_id)
                continue
        elif service != "web-nginx":
            unverified.append(event_id)
            continue

        verified[event_id] = {
            **raw, "host": service, "timestamp": utc_timestamp(raw["timestamp"]),
            "event_id": event_id, "raw_ref": ref,
            "tenant_id": event.get("tenant_id"), "deployment_id": event.get("deployment_id"),
            "event_type": "http_access" if service == "web-nginx" else raw["event_type"],
        }

    request_ids = {verified[event_id].get("request_id") for event_id in primary if event_id in verified}
    request_ids.discard(None)
    request_ids.discard("")
    for event_id, record in list(verified.items()):
        if event_id not in primary and record.get("request_id") not in request_ids:
            unverified.append(event_id)
            del verified[event_id]

    candidates = (rule.evaluate(verified.values())[0] if upgraded else rule.detect(verified.values()))
    matched = next((
        candidate for candidate in candidates
        if (not upgraded or candidate["disposition"] == "alert")
        and all(candidate[key] == alert[key] for key in
                ("alert_id", "anchor_event_id", "trigger_event_id", "triggered_at", "username", "host"))
    ), None)
    timeline = [
        {
            "event_id": record["event_id"], "timestamp": record["timestamp"],
            "event_type": record["event_type"], "raw_ref": record["raw_ref"],
            "outcome": (f"HTTP {record.get('status', 'unknown')}" if record["service"] == "web-nginx"
                        else record.get("outcome", "changed")),
        }
        for record in verified.values()
    ]
    timeline.sort(key=lambda row: (parse_timestamp(row["timestamp"]), row["event_id"]))
    limitations = [LIMITATION]
    if missing or unverified:
        limitations.append("Some cited records were missing or could not be verified.")
    if not matched or not matched["source_ip"]:
        limitations.append("The triggering request's proxy source could not be verified.")
    if matched:
        milliseconds = matched["elapsed_ns"] / 1_000_000
        finding = (f"Verified a browser sign-in for {matched['username']} and a user-agent fingerprint "
                   f"change on the same authenticated session {milliseconds:g} ms later.")
        if upgraded:
            context = {"network_change": "a source network change",
                       "prior_client_change": "an earlier fingerprint change"}
            verified_context = [label for name, label in context.items() if name in matched["signals"]]
            finding += f" Also verified {' and '.join(verified_context)}."
    elif upgraded:
        finding = "The verified records do not meet the alert's evidence threshold."
    else:
        finding = "The available raw evidence does not verify the sign-in and subsequent fingerprint change together."

    return {
        "alert_id": alert["alert_id"], "rule_id": alert["rule_id"],
        "status": "confirmed" if matched else "insufficient_evidence",
        "finding": finding, "timeline": timeline,
        "evidence_ids": [entry["event_id"] for entry in timeline],
        "missing_evidence_ids": missing, "unverified_evidence_ids": unverified,
        "limitations": limitations,
    }
