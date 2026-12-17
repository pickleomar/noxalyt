import csv
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.web import SessionClientChange
from noxalyt.detection.web_batch import run_detection


def observations():
    common = {"service": "web-app", "host": "web-app", "actor": "analyst",
              "session_sha256": "known-session"}
    login = {**common, "event_id": "login", "event_type": "login_success",
             "request_id": "request-login", "auth_method": "session", "outcome": "success",
             "timestamp": "2026-12-17T01:36:21.690000000Z"}
    change = {**common, "event_id": "change", "event_type": "session_user_agent_changed",
              "request_id": "request-change", "previous_user_agent_sha256": "old",
              "current_user_agent_sha256": "new", "timestamp": "2026-12-17T01:36:21.720000000Z"}
    proxy = {"event_id": "proxy", "service": "web-nginx", "host": "web-nginx",
             "request_id": "request-change", "source_ip": "192.0.2.10", "timestamp": change["timestamp"]}
    return login, change, proxy


class WebDetectionTests(unittest.TestCase):
    def test_replay_keeps_one_alert_and_the_supporting_event_ids(self):
        login, change, proxy = observations()
        rule = SessionClientChange()
        alert, = rule.detect([login, change, proxy])
        self.assertEqual(alert["evidence_ids"], ["login", "change", "proxy"])
        self.assertEqual(alert["elapsed_ns"], 30_000_000)
        self.assertEqual(alert["source_ip"], "192.0.2.10")
        self.assertEqual(rule.detect([change, proxy, login, change, login]), [alert])
        self.assertIn("can be benign", alert["limitation"])

    def test_benign_controls(self):
        login, change, proxy = observations()
        rule = SessionClientChange()
        self.assertEqual(rule.detect([login, proxy]), [])
        for override in (
            {"actor": None},
            {"actor": "other"},
            {"session_sha256": "other"},
            {"current_user_agent_sha256": "old"},
            {"timestamp": login["timestamp"]},
            {"timestamp": "2026-12-17T01:41:21.690000001Z"},
        ):
            with self.subTest(override=override):
                self.assertEqual(rule.detect([login, {**change, **override}, proxy]), [])
        boundary = {**change, "timestamp": "2026-12-17T01:36:22.690000000Z"}
        self.assertEqual(len(SessionClientChange(1).detect([login, boundary])), 1)

    def test_ambiguous_proxy_context_is_not_used(self):
        login, change, proxy = observations()
        extra = {**proxy, "event_id": "proxy-other", "source_ip": "192.0.2.11"}
        alert, = SessionClientChange().detect([login, change, proxy, extra])
        self.assertEqual(alert["evidence_ids"], ["login", "change"])
        self.assertEqual(alert["source_ip"], "")

    def test_review_artifacts_and_inconsistent_index(self):
        login, change, proxy = observations()
        login["actor"] = change["actor"] = "=untrusted"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            index = {}
            for line, event in enumerate((login, change, proxy), 1):
                digest = hashlib.sha256(str(line).encode()).hexdigest()
                event["raw_sha256"] = digest
                index[event["event_id"]] = {
                    "raw_sha256": digest, "raw_refs": [{"path": "fixture.jsonl", "line": line}],
                }
            event_file = root / "web-events.jsonl"
            event_file.write_text("".join(json.dumps(event) + "\n" for event in (login, change, proxy)))
            index_file = root / "web-evidence.json"
            index_file.write_text(json.dumps(index))
            alerts, report, outputs = run_detection(root, root / "detection")
            self.assertEqual((report["event_count"], report["alert_count"]), (3, 1))
            self.assertEqual(alerts[0]["username"], "=untrusted")
            with outputs["sheet"].open(newline="") as sheet:
                row, = csv.DictReader(sheet)
            self.assertEqual(row["username"], "'=untrusted")
            self.assertEqual(json.loads(row["raw_refs"])["proxy"][0]["line"], 3)
            before = {name: path.read_bytes() for name, path in outputs.items()}
            run_detection(root, root / "detection")
            self.assertEqual(before, {name: path.read_bytes() for name, path in outputs.items()})
            index_file.write_text("{}")
            with self.assertRaisesRegex(ValueError, "inconsistent evidence"):
                run_detection(root, root / "detection")
            self.assertEqual(before, {name: path.read_bytes() for name, path in outputs.items()})
