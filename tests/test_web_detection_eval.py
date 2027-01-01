"""Tests for reviewed web detection benchmark scoring."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.evaluation import evaluate_suite


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _write_run(root, run_id, alerts, observations, *, adapter="market", coverage=None):
    run = root / run_id
    normalized = run / "normalized"
    detection = run / "detection"
    normalized.mkdir(parents=True)
    detection.mkdir(parents=True)
    raw_line = json.dumps({"timestamp": "2027-01-01T10:00:00Z", "service": "web-app",
                           "event_type": "file_access", "outcome": "read"}) + "\n"
    (run / "raw").mkdir()
    (run / "raw/application.jsonl").write_text(raw_line, encoding="utf-8")
    raw_sha = _sha(raw_line.rstrip("\n").encode())
    event = {"event_id": "evt-1", "timestamp": "2027-01-01T10:00:00Z",
             "raw_sha256": raw_sha, "service": "web-app", "event_type": "file_access"}
    events_bytes = (json.dumps(event) + "\n").encode()
    (normalized / "web-events.jsonl").write_bytes(events_bytes)
    evidence = {"evt-1": {"raw_sha256": raw_sha,
                           "raw_refs": [{"path": "raw/application.jsonl", "line": 1}]}}
    evidence_bytes = (json.dumps(evidence) + "\n").encode()
    (normalized / "web-evidence.json").write_bytes(evidence_bytes)
    report = {
        "adapter": adapter, "event_count": 1,
        "alert_count": len(alerts), "observation_count": len(observations),
        "inputs": {
            "events": {"file": "web-events.jsonl", "sha256": _sha(events_bytes)},
            "evidence": {"file": "web-evidence.json", "sha256": _sha(evidence_bytes)},
        },
        "coverage": coverage or {"status": "evaluated", "semantic_status": "evaluated"},
    }
    (detection / "web-detection-report.json").write_text(json.dumps(report), encoding="utf-8")
    with (detection / "web-alerts.jsonl").open("w", encoding="utf-8") as output:
        for row in alerts:
            output.write(json.dumps(row) + "\n")
    with (detection / "web-observations.jsonl").open("w", encoding="utf-8") as output:
        for row in observations:
            output.write(json.dumps(row) + "\n")


def _finding(rule_id, disposition, evidence_id="evt-1"):
    return {
        "rule_id": rule_id, "disposition": disposition,
        "evidence_ids": [evidence_id],
        "anchor_event_id": evidence_id, "trigger_event_id": evidence_id,
    }


class DetectionEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.labels = self.root / "labels.json"
        self.runs = self.root / "runs"
        self.runs.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_scores_exact_rule_counts_and_reports_benign_false_alarm(self):
        _write_run(
            self.runs, "attack",
            [_finding("web-path-traversal-read", "alert")],
            [_finding("web-token-algorithm-mismatch", "observation")],
        )
        _write_run(self.runs, "benign", [], [])
        self.labels.write_text(json.dumps({
            "version": 1, "lab": "market", "scope": "test",
            "runs": [
                {
                    "run": "attack", "adapter": "market", "role": "attack",
                    "expected_coverage": {"semantic_status": "evaluated"},
                    "expected": [
                        {"rule_id": "web-path-traversal-read", "disposition": "alert", "count": 1},
                        {"rule_id": "web-token-algorithm-mismatch",
                         "disposition": "observation", "count": 1},
                    ],
                },
                {
                    "run": "benign", "adapter": "market", "role": "benign",
                    "expected": [],
                },
            ],
        }), encoding="utf-8")
        report = evaluate_suite(self.labels, self.runs)
        self.assertEqual(report["lab"], "market")
        self.assertEqual(report["aggregate"]["alert_metrics"]["tp"], 1)
        self.assertEqual(report["aggregate"]["alert_metrics"]["fp"], 0)
        self.assertEqual(report["aggregate"]["alert_metrics"]["f1"], 1.0)
        self.assertEqual(report["aggregate"]["benign_false_alarms"], 0)
        self.assertEqual(report["runs"][0]["verification"]["outputs_verified"], 2)

        _write_run(
            self.runs, "benign-with-extra",
            [_finding("web-path-traversal-read", "alert")], [],
        )
        self.labels.write_text(json.dumps({
            "version": 1, "lab": "market", "scope": "test",
            "runs": [{
                "run": "benign-with-extra", "adapter": "market", "role": "benign",
                "expected": [],
            }],
        }), encoding="utf-8")
        report = evaluate_suite(self.labels, self.runs)
        self.assertEqual(report["runs"][0]["alert_metrics"]["fp"], 1)
        self.assertEqual(report["aggregate"]["benign_false_alarms"], 1)

    def test_rejects_unbacked_citation_and_lab_adapter_mismatch(self):
        _write_run(
            self.runs, "attack",
            [_finding("web-path-traversal-read", "alert", evidence_id="missing")], [],
        )
        self.labels.write_text(json.dumps({
            "version": 1, "lab": "market",
            "runs": [{"run": "attack", "adapter": "market", "role": "attack", "expected": []}],
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unverified or missing"):
            evaluate_suite(self.labels, self.runs)

        _write_run(self.runs, "other", [], [], adapter="enpcs")
        self.labels.write_text(json.dumps({
            "version": 1, "lab": "market",
            "runs": [{"run": "other", "adapter": "enpcs", "role": "benign", "expected": []}],
        }), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "must match lab"):
            evaluate_suite(self.labels, self.runs)


if __name__ == "__main__":
    unittest.main()
