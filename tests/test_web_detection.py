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
from noxalyt.detection.web_signals import SessionRiskPolicy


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
            legacy, archived, _ = run_detection(root, root / "legacy", session_version=1)
            self.assertEqual(archived["coverage"]["session_rule_version"], 1)
            self.assertEqual([row["rule_version"] for row in legacy], [1])
            with self.assertRaisesRegex(ValueError, "unscoped Market"):
                run_detection(root, root / "legacy", adapter="canonical", session_version=1)
            alerts, report, outputs = run_detection(root, root / "detection")
            self.assertEqual((report["event_count"], report["alert_count"], report["observation_count"]), (3, 0, 1))
            self.assertEqual(alerts, [])
            observation = json.loads(outputs["observations"].read_text())
            self.assertEqual(observation["username"], "=untrusted")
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

    def test_policy_correlates_equivalent_sources_and_keeps_scopes_separate(self):
        login, first, last_proxy = observations()
        login_proxy = {**last_proxy, "event_id": "login-proxy", "request_id": login["request_id"],
                       "source_ip": "198.51.100.42"}
        later = {**first, "event_id": "later", "request_id": "later-request",
                 "timestamp": "2026-12-17T01:36:23Z", "previous_user_agent_sha256": "new",
                 "current_user_agent_sha256": "next"}
        last_proxy["request_id"] = later["request_id"]
        policy = SessionRiskPolicy()

        market, coverage = policy.evaluate([login, first, later, login_proxy, last_proxy])
        self.assertEqual([row["risk_score"] for row in market], [1, 4])
        self.assertEqual([row["disposition"] for row in market], ["observation", "alert"])
        self.assertEqual(coverage["status"], "evaluated")

        common = {"scope": "example-product", "host": "example.example", "actor": "analyst",
                  "session": "logical-session"}
        feed = [
            {**common, "kind": "session_sign_in", "event_id": "login", "timestamp": login["timestamp"],
             "request_id": "sign-in"},
            {**common, "kind": "session_client_change", "event_id": "first", "timestamp": first["timestamp"],
             "request_id": "change-one", "previous_client": "old", "current_client": "new"},
            {**common, "kind": "session_client_change", "event_id": "later", "timestamp": later["timestamp"],
             "request_id": "change-two", "previous_client": "new", "current_client": "next"},
            {**common, "kind": "http_request", "event_id": "proxy-sign-in", "timestamp": login["timestamp"],
             "request_id": "sign-in", "source_ip": login_proxy["source_ip"]},
            {**common, "kind": "http_request", "event_id": "proxy-change", "timestamp": later["timestamp"],
             "request_id": "change-two", "source_ip": last_proxy["source_ip"]},
        ]
        canonical, _ = policy.evaluate(feed, "canonical")
        self.assertEqual([row["risk_score"] for row in canonical], [1, 4])
        self.assertEqual(set(canonical[-1]["signals"]), set(market[-1]["signals"]))
        feed[0]["scope"] = "other-tenant"
        self.assertEqual(policy.evaluate(feed, "canonical")[0], [])

    def test_missing_session_observations_are_reported(self):
        _, _, proxy = observations()
        candidates, coverage = SessionRiskPolicy().evaluate([proxy])
        self.assertEqual(candidates, [])
        self.assertEqual(coverage["status"], "insufficient_observed_telemetry")
        self.assertEqual(coverage["unobserved_session_kinds"], ["session_client_change", "session_sign_in"])
