"""Build a deterministic SSH finding from an alert and its cited evidence."""

import hashlib
from pathlib import Path

from noxalyt.detection.ssh_bruteforce import MIN_FAILURES, RULE_ID, WINDOW_NS, parse_timestamp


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
        "The logs do not identify who entered the password or establish account compromise."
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
