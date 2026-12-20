"""Produce replayable web alert artifacts from a normalized evidence batch."""

import csv
import hashlib
import json

from noxalyt.detection.web_signals import SessionRiskPolicy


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


def run_detection(input_dir, output_dir, window_seconds=300, adapter="market", alert_threshold=4):
    inputs = {name: input_dir / filename for name, filename in
              (("events", "web-events.jsonl"), ("evidence", "web-evidence.json"))}
    outputs = {name: output_dir / filename for name, filename in (
        ("alerts", "web-alerts.jsonl"), ("observations", "web-observations.jsonl"),
        ("sheet", "web-alerts.csv"), ("report", "web-detection-report.json"),
    )}
    destinations = {path.resolve() for path in outputs.values()}
    if len(destinations) != len(outputs) or destinations & {path.resolve() for path in inputs.values()}:
        raise ValueError("detection outputs must be distinct and must not overwrite normalized inputs")

    source = {name: path.read_bytes() for name, path in inputs.items()}
    events, evidence = load_inputs(source["events"], source["evidence"])
    rule = SessionRiskPolicy(window_seconds, alert_threshold)
    candidates, coverage = rule.evaluate(events.values(), adapter)
    alerts = [row for row in candidates if row["disposition"] == "alert"]
    observations = [row for row in candidates if row["disposition"] == "observation"]
    sheet_fields = [
        "alert_id", "rule_id", "rule_version", "triggered_at", "username", "host", "source_ip",
        "window_seconds", "elapsed_ns", "trigger_event_id", "anchor_event_id", "evidence_ids",
        "raw_refs", "risk_score", "alert_threshold", "disposition", "signals", "summary", "limitation",
    ]
    report = {
        "rules": [rule.metadata],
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
