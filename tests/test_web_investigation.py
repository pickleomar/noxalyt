"""Verify web findings against the original records instead of alert text."""

import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.web import SessionClientChange
from noxalyt.ingest.web import normalize
from noxalyt.investigation import investigate_web
from noxalyt.pipeline import index_events


class WebInvestigationTests(unittest.TestCase):
    def test_finding_verifies_raw_records_and_reports_gaps(self):
        with tempfile.TemporaryDirectory() as directory, patch("noxalyt.ingest.web.ROOT", Path(directory)):
            root = Path(directory)
            path = root / "application.jsonl"
            proxy_path = root / "nginx.jsonl"
            app = {"service": "web-app", "actor": "analyst", "session_sha256": "sample-session"}
            login = {
                **app, "event_type": "login_success", "auth_method": "session", "outcome": "success",
                "timestamp": "2026-12-17T01:00:00.030Z", "request_id": "first",
            }
            change = {
                **app, "event_type": "session_user_agent_changed",
                "timestamp": "2026-12-17T01:00:00.060Z", "request_id": "second",
                "previous_user_agent_sha256": "abc", "current_user_agent_sha256": "def",
            }
            proxy = {
                "service": "web-nginx", "request_id": "second", "status": 200,
                "timestamp": "2026-12-17T01:00:00Z", "source_ip": "192.0.2.1",
            }
            path.write_text("".join(json.dumps(record) + "\n" for record in (login, change)))
            proxy_path.write_text(json.dumps(proxy) + "\n")
            events, index = index_events(normalize([path, proxy_path]))
            alert, = SessionClientChange().detect(events.values())
            finding = investigate_web(alert, events, index, root)
            self.assertEqual(finding["status"], "confirmed")
            self.assertIn("30 ms later", finding["finding"])
            self.assertEqual({entry["event_type"] for entry in finding["timeline"]},
                             {"login_success", "session_user_agent_changed", "http_access"})

            anchor = alert["anchor_event_id"]
            missing = investigate_web(alert, {key: event for key, event in events.items() if key != anchor},
                                      index, root)
            self.assertEqual(missing["status"], "insufficient_evidence")
            self.assertEqual(missing["missing_evidence_ids"], [anchor])

            proxy_path.write_text(proxy_path.read_text().replace("192.0.2.1", "192.0.2.2"))
            modified = investigate_web(alert, events, index, root)
            self.assertEqual(modified["status"], "confirmed")
            self.assertEqual(len(modified["unverified_evidence_ids"]), 1)
            self.assertIn("proxy source could not be verified", modified["limitations"][-1])

            path.write_text(path.read_text().replace('"current_user_agent_sha256": "def"', '"current_user_agent_sha256": "other"'))
            changed = investigate_web(alert, events, index, root)
            self.assertEqual(changed["status"], "insufficient_evidence")
            self.assertIn(alert["trigger_event_id"], changed["unverified_evidence_ids"])

    def test_portable_alert_requires_raw_corroboration(self):
        from noxalyt.detection.web_signals import SessionRiskPolicy

        with tempfile.TemporaryDirectory() as directory, patch("noxalyt.ingest.web.ROOT", Path(directory)):
            root = Path(directory)
            path = root / "capture.jsonl"
            app = {"service": "web-app", "actor": "analyst", "session_sha256": "known"}
            rows = [
                {**app, "timestamp": "2026-12-17T01:00:01Z", "request_id": "signin",
                 "event_type": "login_success", "auth_method": "session", "outcome": "success"},
                {**app, "timestamp": "2026-12-17T01:00:02Z", "request_id": "change1",
                 "event_type": "session_user_agent_changed",
                 "previous_user_agent_sha256": "one", "current_user_agent_sha256": "two"},
                {**app, "timestamp": "2026-12-17T01:00:03Z", "request_id": "change2",
                 "event_type": "session_user_agent_changed",
                 "previous_user_agent_sha256": "two", "current_user_agent_sha256": "three"},
                {"service": "web-nginx", "timestamp": "2026-12-17T01:00:01Z", "request_id": "signin",
                 "status": 302, "source_ip": "192.0.2.1"},
                {"service": "web-nginx", "timestamp": "2026-12-17T01:00:03Z", "request_id": "change2",
                 "status": 200, "source_ip": "198.51.100.1"},
            ]
            path.write_text("".join(json.dumps(row) + "\n" for row in rows))
            events, index = index_events(normalize([path]))
            candidates, _ = SessionRiskPolicy().evaluate(events.values())
            alert, = [row for row in candidates if row["disposition"] == "alert"]
            result = investigate_web(alert, events, index, root)
            self.assertEqual(result["status"], "confirmed")
            self.assertIn("a source network change and an earlier fingerprint change", result["finding"])
            without_network = {key: row for key, row in events.items()
                               if row.get("source_ip") != "198.51.100.1"}
            result = investigate_web(alert, without_network, index, root)
            self.assertEqual(result["status"], "insufficient_evidence")
            self.assertEqual(len(result["missing_evidence_ids"]), 1)
