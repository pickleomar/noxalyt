"""Evaluate persisted web detection outputs against reviewed count labels.

The evaluator keeps one lab per run specification. It verifies that detection
outputs cite normalized evidence with matching raw hashes before scoring, and
it reports safe aggregate counts without copying usernames, addresses, raw
fields, or evidence identifiers into the result.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

from noxalyt.detection.web import RULE_ID as SESSION_RULE_ID
from noxalyt.detection.web_bursts import RULES as BURST_RULES
from noxalyt.detection.web_semantics import RULE_IDS as SEMANTIC_RULE_IDS

DISPOSITIONS = ("alert", "observation")
KNOWN_RULES = frozenset(SEMANTIC_RULE_IDS) | frozenset(BURST_RULES) | {SESSION_RULE_ID}
CAVEATS = (
    "These scores cover deterministic rule behavior on reviewed replay captures, not held-out accuracy.",
    "Market, ENPCS, and SSH evaluations remain separate and their scores are not directly comparable.",
    "An exact per-rule count match rewards the reviewed alert granularity and does not establish severity or impact.",
)


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        raise ValueError(f"missing detection output: {path.name}")
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        value = json.loads(line)
        if not isinstance(value, dict):
            raise ValueError(f"{path.name}:{number} must be an object")
        rows.append(value)
    return rows


def _verify_citations(run_dir: Path, alerts: list[dict], observations: list[dict]) -> tuple[dict, int]:
    normalized = run_dir / "normalized"
    detection = run_dir / "detection"
    report_path = detection / "web-detection-report.json"
    if not report_path.exists():
        raise ValueError("missing detection report")
    report = json.loads(report_path.read_text(encoding="utf-8"))
    for name, filename in (("events", "web-events.jsonl"), ("evidence", "web-evidence.json")):
        recorded = report.get("inputs", {}).get(name, {}).get("sha256")
        actual = _sha256(normalized / filename)
        if recorded != actual:
            raise ValueError(f"detection report input hash mismatch for {filename}")
    events = {}
    for line in (normalized / "web-events.jsonl").read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        event = json.loads(line)
        event_id = event.get("event_id")
        if isinstance(event_id, str) and event_id:
            events[event_id] = event
    evidence = json.loads((normalized / "web-evidence.json").read_text(encoding="utf-8"))
    if report.get("event_count") != len(events):
        raise ValueError("detection report event count differs from normalized events")
    verified = 0
    for expected_disposition, rows in (("alert", alerts), ("observation", observations)):
        for row in rows:
            if row.get("disposition") != expected_disposition:
                raise ValueError(f"{expected_disposition} output has wrong disposition")
            rule_id = row.get("rule_id")
            if rule_id not in KNOWN_RULES:
                raise ValueError(f"unknown detection rule in output: {rule_id!r}")
            evidence_ids = row.get("evidence_ids")
            if (not isinstance(evidence_ids, list) or not evidence_ids
                    or any(not isinstance(item, str) or not item for item in evidence_ids)
                    or len(set(evidence_ids)) != len(evidence_ids)):
                raise ValueError("detection output must cite unique nonempty evidence IDs")
            for key in ("anchor_event_id", "trigger_event_id"):
                cited = row.get(key)
                if cited not in evidence_ids:
                    raise ValueError(f"detection output {key} is not cited")
            for event_id in evidence_ids:
                event = events.get(event_id)
                entry = evidence.get(event_id)
                if (not isinstance(event, dict) or not isinstance(entry, dict)
                        or not isinstance(entry.get("raw_refs"), list) or not entry["raw_refs"]
                        or entry.get("raw_sha256") != event.get("raw_sha256")):
                    raise ValueError("detection output cites an unverified or missing event")
            verified += 1
    return report, verified


def _expected_counts(run_spec: dict) -> Counter:
    expected = Counter()
    seen = set()
    for item in run_spec.get("expected", []):
        rule_id = item.get("rule_id")
        disposition = item.get("disposition")
        count = item.get("count")
        if rule_id not in KNOWN_RULES:
            raise ValueError(f"unknown expected rule: {rule_id!r}")
        if disposition not in DISPOSITIONS:
            raise ValueError(f"unknown expected disposition: {disposition!r}")
        if type(count) is not int or count <= 0:
            raise ValueError(f"expected count must be a positive integer for {rule_id}")
        key = (rule_id, disposition)
        if key in seen:
            raise ValueError(f"duplicate expected label for {rule_id}/{disposition}")
        seen.add(key)
        expected[key] = count
    return expected


def _metrics(expected: Counter, actual: Counter) -> dict:
    tp = fp = fn = 0
    by_rule = []
    for rule_id, disposition in sorted(set(expected) | set(actual)):
        wanted = expected.get((rule_id, disposition), 0)
        observed = actual.get((rule_id, disposition), 0)
        matched = min(wanted, observed)
        missed = max(wanted - observed, 0)
        extra = max(observed - wanted, 0)
        tp += matched
        fp += extra
        fn += missed
        by_rule.append({
            "rule_id": rule_id, "disposition": disposition,
            "expected": wanted, "actual": observed,
            "tp": matched, "fp": extra, "fn": missed,
        })
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = (2 * precision * recall / (precision + recall)
          if precision is not None and recall is not None and precision + recall else None)
    return {
        "expected": tp + fn, "actual": tp + fp,
        "tp": tp, "fp": fp, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "by_rule": by_rule,
    }


def evaluate_suite(labels_path: Path, runs_dir: Path) -> dict:
    spec = json.loads(labels_path.read_text(encoding="utf-8"))
    if spec.get("version") != 1:
        raise ValueError("unsupported detection label version")
    lab = spec.get("lab")
    if lab not in {"market", "enpcs"}:
        raise ValueError("labels require one explicit supported lab")
    runs = spec.get("runs")
    if not isinstance(runs, list) or not runs:
        raise ValueError("labels require at least one run")
    seen_runs = set()
    total_expected = Counter()
    total_actual = Counter()
    results = []
    benign_alerts = 0
    benign_observations = 0

    for run_spec in runs:
        run_id = run_spec.get("run")
        if not isinstance(run_id, str) or not run_id or run_id in seen_runs:
            raise ValueError("run IDs must be unique nonempty strings")
        seen_runs.add(run_id)
        adapter = run_spec.get("adapter")
        if adapter != lab:
            raise ValueError(f"evaluation run adapter must match lab {lab!r}")
        role = run_spec.get("role")
        if role not in {"attack", "benign"}:
            raise ValueError(f"unsupported run role: {role!r}")
        run_dir = runs_dir / run_id
        detection = run_dir / "detection"
        alerts = _read_jsonl(detection / "web-alerts.jsonl")
        observations = _read_jsonl(detection / "web-observations.jsonl")
        report, verified = _verify_citations(run_dir, alerts, observations)
        if report.get("adapter") != adapter:
            raise ValueError(f"adapter mismatch for run {run_id}")
        if report.get("alert_count") != len(alerts) or report.get("observation_count") != len(observations):
            raise ValueError(f"output count mismatch for run {run_id}")
        coverage = report.get("coverage", {})
        for key, wanted in (run_spec.get("expected_coverage") or {}).items():
            if coverage.get(key) != wanted:
                raise ValueError(f"coverage mismatch for {run_id}: {key}")
        expected = _expected_counts(run_spec)
        actual = Counter()
        for row in alerts:
            actual[row["rule_id"], "alert"] += 1
        for row in observations:
            actual[row["rule_id"], "observation"] += 1
        combined = _metrics(expected, actual)
        alert_block = _metrics(
            Counter({key: value for key, value in expected.items() if key[1] == "alert"}),
            Counter({key: value for key, value in actual.items() if key[1] == "alert"}),
        )
        observation_block = _metrics(
            Counter({key: value for key, value in expected.items() if key[1] == "observation"}),
            Counter({key: value for key, value in actual.items() if key[1] == "observation"}),
        )
        if role == "benign":
            benign_alerts += len(alerts)
            benign_observations += len(observations)
        total_expected.update(expected)
        total_actual.update(actual)
        results.append({
            "run": run_id, "adapter": adapter, "role": role,
            "verification": {"outputs_verified": verified},
            "coverage": {key: coverage.get(key) for key in (
                "status", "semantic_status", "session_status", "semantic_events",
                "http_status_events", "completed_reset_events",
                "incomplete_semantic_events", "incomplete_session_events",
            )},
            "alert_count": len(alerts), "observation_count": len(observations),
            "alert_metrics": alert_block, "observation_metrics": observation_block,
            "by_rule": combined["by_rule"],
            "benign_false_alarms": len(alerts) if role == "benign" else None,
            "benign_observations": len(observations) if role == "benign" else None,
        })

    aggregate = _metrics(total_expected, total_actual)
    return {
        "version": 1,
        "kind": "web-detection-benchmark",
        "lab": lab,
        "scope": spec.get("scope"),
        "runs": results,
        "aggregate": {
            "alert_metrics": _metrics(
                Counter({key: value for key, value in total_expected.items() if key[1] == "alert"}),
                Counter({key: value for key, value in total_actual.items() if key[1] == "alert"}),
            ),
            "observation_metrics": _metrics(
                Counter({key: value for key, value in total_expected.items() if key[1] == "observation"}),
                Counter({key: value for key, value in total_actual.items() if key[1] == "observation"}),
            ),
            "by_rule": aggregate["by_rule"],
            "benign_false_alarms": benign_alerts,
            "benign_observations": benign_observations,
        },
        "caveats": list(CAVEATS),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels", type=Path, required=True)
    parser.add_argument("--runs-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    report = evaluate_suite(args.labels, args.runs_dir)
    text = json.dumps(report, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()
