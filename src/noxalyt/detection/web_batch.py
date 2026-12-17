"""Produce replayable web alert artifacts from a normalized evidence batch."""

import csv
import hashlib
import json

from noxalyt.detection.web import SessionClientChange


def load_inputs(event_bytes, index_bytes):
    evidence = json.loads(index_bytes)
    if not isinstance(evidence, dict):
        raise ValueError("web evidence index must be an object")
    events = {}
    for number, line in enumerate(event_bytes.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
            for key in ("event_id", "service", "host", "timestamp", "raw_sha256"):
                if not isinstance(event[key], str) or not event[key]:
                    raise ValueError(f"invalid {key}")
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


def run_detection(input_dir, output_dir, window_seconds=300):
    inputs = {name: input_dir / filename for name, filename in
              (("events", "web-events.jsonl"), ("evidence", "web-evidence.json"))}
    outputs = {name: output_dir / filename for name, filename in (
        ("alerts", "web-alerts.jsonl"), ("sheet", "web-alerts.csv"), ("report", "web-detection-report.json"),
    )}
    destinations = {path.resolve() for path in outputs.values()}
    if len(destinations) != len(outputs) or destinations & {path.resolve() for path in inputs.values()}:
        raise ValueError("detection outputs must be distinct and must not overwrite normalized inputs")

    source = {name: path.read_bytes() for name, path in inputs.items()}
    events, evidence = load_inputs(source["events"], source["evidence"])
    rule = SessionClientChange(window_seconds)
    alerts = rule.detect(events.values())
    sheet_fields = [
        "alert_id", "rule_id", "rule_version", "triggered_at", "username", "host", "source_ip",
        "window_seconds", "elapsed_ns", "trigger_event_id", "anchor_event_id", "evidence_ids",
        "raw_refs", "summary", "limitation",
    ]
    report = {
        "rules": [rule.metadata],
        "inputs": {name: {"file": path.name, "sha256": hashlib.sha256(source[name]).hexdigest()}
                   for name, path in inputs.items()},
        "event_count": len(events),
        "alert_count": len(alerts),
    }

    output_dir.mkdir(parents=True, exist_ok=True)
    outputs["alerts"].write_text("".join(json.dumps(alert) + "\n" for alert in alerts), encoding="utf-8")
    with outputs["sheet"].open("w", encoding="utf-8", newline="") as target:
        writer = csv.DictWriter(target, fieldnames=sheet_fields)
        writer.writeheader()
        for alert in alerts:
            row = {field: spreadsheet_safe(alert[field]) for field in sheet_fields if field in alert}
            row["evidence_ids"] = json.dumps(alert["evidence_ids"])
            row["raw_refs"] = json.dumps({eid: evidence[eid]["raw_refs"] for eid in alert["evidence_ids"]})
            writer.writerow(row)
    outputs["report"].write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return alerts, report, outputs
