import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from noxalyt.detection.web_batch import run_detection
from noxalyt.detection.web_bursts import (
    BAD_REQUEST, DENIED, RESET, RULES, SERVER_ERROR, detect_bursts,
)
from noxalyt.ingest.web import normalize_record
from noxalyt.investigation import investigate_web
from noxalyt.review import build_web_review


def proxy(index, status=500, **fields):
    return {
        "timestamp": f"2026-12-20T09:{index // 60:02}:{index % 60:02}Z",
        "service": "web-nginx", "kind": "http_request", "scope": "example",
        "host": "web-nginx", "status": status, "source_ip": "192.0.2.4",
        "request_id": f"request-{index}", "event_id": f"event-{index}", **fields,
    }


class BurstTests(unittest.TestCase):
    def test_limits_deduplication_and_quiet_period(self):
        for status, rule_id in [(400, BAD_REQUEST), (401, DENIED), (503, SERVER_ERROR)]:
            with self.subTest(status=status):
                threshold = RULES[rule_id].threshold
                rows = [proxy(i, status) for i in range(threshold)]
                repeated = dict(rows[0], event_id="extra-copy")
                self.assertFalse(detect_bursts(rows[:-1] + [repeated], "canonical")[0])
                first, = detect_bursts(rows, "canonical")[0]
                self.assertEqual(first["rule_id"], rule_id)
                self.assertEqual(first["evidence_ids"], [item["event_id"] for item in rows])
                stream = [*rows, *rows, proxy(30, status)]
                self.assertEqual(detect_bursts(reversed(stream), "canonical")[0], [first])
                stream.extend(proxy(600 + i, status) for i in range(threshold))
                self.assertEqual(len(detect_bursts(stream, "canonical")[0]), 2)

    def test_boundaries_and_scope(self):
        rows = [proxy(0), proxy(1), proxy(300)]
        self.assertEqual(len(detect_bursts(rows, "canonical")[0]), 1)
        for change in ({"scope": "other"}, {"host": "other"}, {"request_id": ""},
                       {"status": 200}, {"status": True}, {"status": "500"},
                       {"source_ip": "192.0.2.99"}, {"source_ip": "invalid"},
                       {"tenant_id": "t", "deployment_id": "d"},
                       {"timestamp": "2026-12-20T09:05:00.000000001Z"}):
            with self.subTest(change=change):
                self.assertFalse(detect_bursts([*rows[:2], dict(rows[2], **change)], "canonical")[0])

    def test_successful_resets_require_the_same_named_account(self):
        rows = [proxy(i, service="web-app", event_type="password_reset_used",
                      username="user", outcome="success", kind=None) for i in range(3)]
        alert, = detect_bursts(rows, "market")[0]
        self.assertEqual((alert["rule_id"], alert["username"], alert["source_ip"]), (RESET, "user", ""))
        for change in ({"username": ""}, {"username": "other"}, {"outcome": "failed"}):
            self.assertFalse(detect_bursts([*rows[:2], dict(rows[2], **change)], "market")[0])
        self.assertFalse(detect_bursts(rows, "canonical")[0])

    def test_nonmatching_traffic_and_custom_policy(self):
        self.assertEqual(detect_bursts([proxy(i, 200) for i in range(200)], "canonical")[0], [])
        rule = replace(RULES[DENIED], threshold=2, window_seconds=5)
        rows = [proxy(0, 401), proxy(5, 403)]
        self.assertEqual(len(detect_bursts(rows, "market", (rule,))[0]), 1)
        with self.assertRaises(ValueError):
            replace(rule, threshold=1)

    def test_end_to_end_replay_requires_verified_originals(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lines = [json.dumps(proxy(i)) for i in range(3)]
            raw = root / "raw.jsonl"
            raw.write_text("\n".join(lines))
            records = [normalize_record(line, {"path": raw.name, "line": i})
                       for i, line in enumerate(lines, 1)]
            events = {row["event_id"]: row for row in records}
            index = {key: {"raw_sha256": row["raw_sha256"], "raw_refs": [row["raw_ref"]]}
                     for key, row in events.items()}
            (root / "web-events.jsonl").write_text("\n".join(map(json.dumps, records)))
            (root / "web-evidence.json").write_text(json.dumps(index))
            alerts, report, _ = run_detection(root, root / "detection", adapter="canonical")
            self.assertEqual(report["coverage"]["status"], "partial")
            self.assertEqual(report["coverage"]["http_status_events"], 3)
            findings, _ = build_web_review(root, root / "detection", root / "review", root)
            self.assertEqual(findings[0]["status"], "confirmed")
            self.assertEqual(len(findings[0]["timeline"]), 3)
            forged = dict(alerts[0], source_ip="192.0.2.27")
            self.assertEqual(investigate_web(forged, events, index, root)["status"], "insufficient_evidence")
            raw.write_text("\n".join(lines[0:2]))
            finding = investigate_web(alerts[0], events, index, root)
            self.assertEqual(finding["status"], "insufficient_evidence")
            self.assertEqual(finding["unverified_evidence_ids"], [records[2]["event_id"]])
