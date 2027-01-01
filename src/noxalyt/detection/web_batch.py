"""Produce replayable web alert artifacts from a normalized evidence batch."""

import csv
import hashlib
import json

from noxalyt.detection.time import parse_timestamp
from noxalyt.detection.web import SessionClientChange
from noxalyt.detection.web_bursts import DEFAULT_RULES, detect_bursts
from noxalyt.detection.web_semantics import DEFAULT_POLICY as DEFAULT_SEMANTIC_POLICY, evaluate_semantics
from noxalyt.detection.web_signals import ADAPTERS, SessionRiskPolicy


def load_inputs(event_bytes, index_bytes):
    evidence = json.loads(index_bytes)
    if not isinstance(evidence, dict):
        raise ValueError("web evidence index must be an object")
    events = {}
    scopes = set()
    for number, line in enumerate(event_bytes.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            for key in ("event_id", "timestamp", "raw_sha256"):
                if not isinstance(event[key], str) or not event[key]:
                    raise ValueError(f"invalid {key}")
            tenant, deployment = event.get("tenant_id"), event.get("deployment_id")
            if tenant is not None or deployment is not None:
                if not all(isinstance(value, str) and value for value in (tenant, deployment)):
                    raise ValueError("tenant_id and deployment_id must both be nonempty strings")
            scopes.add((tenant, deployment))
            if len(scopes) > 1:
                raise ValueError("a web evidence batch must contain only one tenant and deployment")
            event_id = event["event_id"]
            entry = evidence.get(event_id)
            if (not isinstance(entry, dict) or entry.get("raw_sha256") != event["raw_sha256"]
                    or not isinstance(entry.get("raw_refs"), list) or not entry["raw_refs"]):
                raise ValueError(f"missing or inconsistent evidence entry for {event_id}")
            if event_id in events and events[event_id] != event:
                raise ValueError(f"conflicting records for {event_id}")
            events[event_id] = event
        except (KeyError, TypeError, ValueError) as error:
            raise ValueError(f"web-events.jsonl:{number}: {error}") from error
    return events, evidence


def spreadsheet_safe(value):
    if isinstance(value, str) and (
        value.startswith(("\t", "\r", "\n")) or value.lstrip().startswith(("=", "+", "-", "@"))
    ):
        return "'" + value
    return value


def run_detection(input_dir, output_dir, window_seconds=300, adapter="market", alert_threshold=4,
                  *, burst_rules=DEFAULT_RULES, session_version=2,
                  semantic_policy=DEFAULT_SEMANTIC_POLICY):
    inputs = {name: input_dir / filename for name, filename in
              (("events", "web-events.jsonl"), ("evidence", "web-evidence.json"))}
    outputs = {name: output_dir / filename for name, filename in (
        ("alerts", "web-alerts.jsonl"), ("observations", "web-observations.jsonl"),
        ("sheet", "web-alerts.csv"), ("report", "web-detection-report.json"),
    )}
    destinations = {path.resolve() for path in outputs.values()}
    if len(destinations) != len(outputs) or destinations & {path.resolve() for path in inputs.values()}:
        raise ValueError("detection outputs must be distinct and must not overwrite normalized inputs")

    if adapter not in ADAPTERS:
        raise ValueError(f"unknown web observation adapter: {adapter}")
    source = {name: path.read_bytes() for name, path in inputs.items()}
    events, evidence = load_inputs(source["events"], source["evidence"])
    if session_version == 2:
        rule = SessionRiskPolicy(window_seconds, alert_threshold)
        candidates, coverage = rule.evaluate(events.values(), adapter)
    elif session_version == 1:
        # Replay archived Market policies without reclassifying their session alerts.
        if adapter != "market" or any("tenant_id" in event for event in events.values()):
            raise ValueError("legacy session replay requires a single unscoped Market capture")
        _, _, coverage = SessionRiskPolicy.prepare(events.values(), adapter)
        rule = SessionClientChange(window_seconds)
        candidates = [dict(row, disposition="alert", signals={}) for row in rule.detect(events.values())]
    else:
        raise ValueError("unsupported session rule version")

    bursts, counts = detect_bursts(events.values(), adapter, burst_rules)
    coverage.update(counts, session_rule_version=session_version)
    coverage["session_status"] = coverage["status"]
    if counts["http_status_events"] and coverage["status"] != "evaluated":
        coverage["status"] = "partial"
    candidates.extend(bursts)
    semantic_rules = []
    if session_version == 2:
        semantic, semantic_coverage = evaluate_semantics(
            events.values(), adapter, semantic_policy)
        candidates.extend(semantic)
        coverage.update(semantic_coverage)
        semantic_rules = semantic_policy.all_rule_metadata()
    else:
        coverage.update({
            "semantic_status": "skipped_legacy_session_replay",
            "semantic_events": 0,
            "observed_semantic_kinds": [],
            "incomplete_semantic_events": 0,
        })
    candidates.sort(key=lambda row: (parse_timestamp(row["triggered_at"]), row["alert_id"]))
    alerts = [row for row in candidates if row["disposition"] == "alert"]
    observations = [row for row in candidates if row["disposition"] == "observation"]
    sheet_fields = [
        "alert_id", "rule_id", "rule_version", "triggered_at", "username", "host", "source_ip",
        "window_seconds", "request_threshold", "threshold", "min_duration_ms",
        "related_request_window_seconds", "elapsed_ns", "trigger_event_id", "anchor_event_id",
        "evidence_ids", "raw_refs", "risk_score", "alert_threshold", "disposition", "signals",
        "summary", "limitation", "target_scope",
    ]
    report = {
        "rules": [rule.metadata, *(item.metadata for item in burst_rules), *semantic_rules],
        "adapter": adapter,
        "coverage": coverage,
        "observation_count": len(observations),
        "inputs": {name: {"file": path.name, "sha256": hashlib.sha256(source[name]).hexdigest()}
                   for name, path in inputs.items()},
        "event_count": len(events),
        "alert_count": len(alerts),
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    outputs["alerts"].write_text("".join(json.dumps(alert) + "\n" for alert in alerts), encoding="utf-8")
    outputs["observations"].write_text(
        "".join(json.dumps(row) + "\n" for row in observations), encoding="utf-8")
    with outputs["sheet"].open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=sheet_fields)
        writer.writeheader()
        for alert in candidates:
            row = {field: spreadsheet_safe(alert[field]) for field in sheet_fields if field in alert}
            row["signals"] = json.dumps(alert["signals"])
            row["evidence_ids"] = json.dumps(alert["evidence_ids"])
            row["raw_refs"] = json.dumps({eid: evidence[eid]["raw_refs"] for eid in alert["evidence_ids"]})
            writer.writerow(row)
    outputs["report"].write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return alerts, report, outputs
