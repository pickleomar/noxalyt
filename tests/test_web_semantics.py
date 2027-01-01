import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.web_batch import run_detection
from noxalyt.detection.web_semantics import (
    CROSS_OWNER, INTERNAL_FETCH, PATH_TRAVERSAL, PROTOTYPE_OVERRIDE,
    PURCHASE_OVERLAP, RESET_CLIENT_CHANGE, SCRIPT_EXFILTRATION, SEARCH_LATENCY,
    SESSION_FIXATION, SQL_BURST, SQL_OUTFILE, TOKEN_MISMATCH,
    UNSAFE_STATE_CHANGE, SemanticPolicy, evaluate_semantics,
)
from noxalyt.ingest.web import normalize
from noxalyt.investigation import investigate_web
from noxalyt.pipeline import index_events


def market(event_id, stamp, event_type, **fields):
    return {
        "event_id": event_id, "timestamp": f"2027-01-01T10:00:{stamp:02d}Z",
        "service": "web-app", "host": "web-app", "event_type": event_type,
        "request_id": f"req-{event_id}", **fields,
    }


def enpcs(event_id, stamp, event_type, **fields):
    return {
        "event_id": event_id, "timestamp": f"2027-01-01T10:00:{stamp:02d}Z",
        "service": "web-app", "host": "web-app", "scope": "enpcs",
        "event_type": event_type, "request_id": f"req-{event_id}", **fields,
    }


def proxy(event_id, stamp, request_id, source_ip="192.0.2.10", scope="market"):
    return {
        "event_id": event_id, "timestamp": f"2027-01-01T10:00:{stamp:02d}Z",
        "service": "web-nginx", "host": "web-nginx", "scope": scope,
        "request_id": request_id, "source_ip": source_ip,
    }


class MarketSemanticTests(unittest.TestCase):
    def test_session_fixation_requires_query_seed_and_unrotated_login(self):
        seed = market("seed", 1, "session_created", session_sha256="sid", source="query")
        login = market("login", 2, "login_success", auth_method="session", actor="alice",
                       username="alice", session_sha256="sid", rotated=False, outcome="success")
        candidates, coverage = evaluate_semantics([seed, login], "market")
        alert, = candidates
        self.assertEqual(alert["rule_id"], SESSION_FIXATION)
        self.assertEqual(alert["username"], "alice")
        self.assertEqual(alert["elapsed_ns"], 1_000_000_000)
        self.assertEqual(coverage["semantic_status"], "evaluated")
        rotated = dict(login, event_id="rotated", rotated=True)
        self.assertEqual(evaluate_semantics([seed, rotated], "market")[0], [])
        cookie = dict(seed, event_id="cookie", source="cookie")
        self.assertEqual(evaluate_semantics([cookie, login], "market")[0], [])

    def test_market_object_jwt_fetch_path_and_csrf_observations(self):
        rows = [
            market("idor", 1, "object_access", actor="alice", owner_matches_actor=False,
                   outcome="viewed"),
            market("idor-ok", 2, "object_access", actor="alice", owner_matches_actor=True,
                   outcome="viewed"),
            market("jwt-ok", 3, "jwt_accepted", actor="alice", outcome="accepted",
                   alg_mismatch=True, token_alg="HS256", expected_alg="RS256"),
            market("jwt-bad", 4, "jwt_rejected", outcome="invalid_token",
                   alg_mismatch=True, token_alg="none", expected_alg="HS256"),
            market("fetch", 5, "fetch_request", actor="alice", target_scope="loopback",
                   outcome="fetched"),
            market("fetch-fail", 6, "fetch_request", actor="alice", target_scope="private",
                   outcome="error"),
            market("fetch-public", 7, "fetch_request", actor="alice", target_scope="external",
                   outcome="fetched"),
            market("file", 8, "file_access", actor="alice", path_scope="escaped",
                   outcome="read"),
            market("file-miss", 9, "file_access", actor="alice", path_scope="escaped",
                   outcome="not_found"),
            market("file-ok", 10, "file_access", actor="alice", path_scope="contained",
                   outcome="read"),
            market("csrf", 11, "csrf_grant", actor="admin", method="GET", state_change=True,
                   csrf_token_supplied=False, outcome="granted"),
            market("csrf-post", 12, "csrf_grant", actor="admin", method="POST",
                   state_change=True, csrf_token_supplied=True, outcome="granted"),
        ]
        candidates, _ = evaluate_semantics(rows, "market")
        by_rule = {}
        for row in candidates:
            by_rule.setdefault(row["rule_id"], []).append(row["disposition"])
        self.assertEqual(by_rule[CROSS_OWNER], ["alert"])
        self.assertEqual(sorted(by_rule[TOKEN_MISMATCH]), ["alert", "observation"])
        self.assertEqual(sorted(by_rule[INTERNAL_FETCH]), ["alert", "observation"])
        self.assertEqual(sorted(by_rule[PATH_TRAVERSAL]), ["alert", "observation"])
        self.assertEqual(by_rule[UNSAFE_STATE_CHANGE], ["alert"])

    def test_market_script_chain_and_single_script_observation(self):
        rows = [
            market("review", 1, "review_submitted", actor="mallory", product_id=7,
                   script_markup=True, html_markup=True, outcome="stored"),
            market("report", 2, "xss_report", actor="mallory", product_id=7,
                   outcome="queued"),
            market("leak", 3, "xss_leak", product_id=7, data_length=42, outcome="stored"),
        ]
        candidates, _ = evaluate_semantics(rows, "market")
        script = [row for row in candidates if row["rule_id"] == SCRIPT_EXFILTRATION]
        self.assertEqual(sorted(row["disposition"] for row in script), ["alert", "observation"])
        alert = next(row for row in script if row["disposition"] == "alert")
        self.assertEqual(alert["username"], "mallory")
        self.assertIn("script_review", alert["signals"])
        self.assertEqual(len(alert["evidence_ids"]), 3)
        alone, _ = evaluate_semantics(rows[:1], "market")
        self.assertEqual([row["disposition"] for row in alone], ["observation"])

    def test_search_latency_burst_and_reset_client_change(self):
        searches = [
            market(f"s{i}", i, "search", actor="alice", duration_ms=250,
                   query_length=5, request_id=f"search-{i}", outcome="ok")
            for i in range(1, 6)
        ]
        policy = SemanticPolicy(search_threshold=5, search_min_duration_ms=200)
        candidates, _ = evaluate_semantics(searches, "market", policy)
        alert, = candidates
        self.assertEqual(alert["rule_id"], SEARCH_LATENCY)
        self.assertEqual(alert["threshold"], 5)
        self.assertEqual(len(alert["evidence_ids"]), 5)
        slow_four = [dict(row, duration_ms=100) for row in searches[:4]] + [searches[4]]
        self.assertEqual(evaluate_semantics(slow_four, "market", policy)[0], [])

        reset_one = market("r1", 10, "password_reset_used", username="bob",
                           user_agent_sha256="agent-a", outcome="success")
        reset_two = market("r2", 11, "password_reset_used", username="bob",
                           user_agent_sha256="agent-b", outcome="success")
        candidates, _ = evaluate_semantics([reset_one, reset_two], "market")
        alert, = candidates
        self.assertEqual(alert["rule_id"], RESET_CLIENT_CHANGE)
        same_client = dict(reset_two, user_agent_sha256="agent-a")
        self.assertEqual(evaluate_semantics([reset_one, same_client], "market")[0], [])


class EnpcsSemanticTests(unittest.TestCase):
    def test_prototype_override_alert_and_rejected_observation(self):
        rows = [
            enpcs("accepted", 1, "client_config_override", prototype_keys=True,
                  key_count=2, outcome="accepted"),
            enpcs("rejected", 2, "client_config_override", prototype_keys=True,
                  key_count=2, outcome="rejected"),
            enpcs("clean", 3, "client_config_override", prototype_keys=False,
                  key_count=2, outcome="accepted"),
        ]
        candidates, _ = evaluate_semantics(rows, "enpcs")
        self.assertEqual(sorted(row["disposition"] for row in candidates),
                         ["alert", "observation"])
        self.assertTrue(all(row["rule_id"] == PROTOTYPE_OVERRIDE for row in candidates))

    def test_purchase_overlap_and_sequential_control(self):
        first = enpcs("p1", 1, "store_purchase", actor="alice", cost=3,
                      balance_before=65, balance=62, item_id="apple", outcome="success")
        second = enpcs("p2", 2, "store_purchase", actor="alice", cost=6,
                       balance_before=65, balance=59, item_id="drink", outcome="success")
        candidates, _ = evaluate_semantics([first, second], "enpcs")
        alert, = candidates
        self.assertEqual(alert["rule_id"], PURCHASE_OVERLAP)
        self.assertEqual(alert["username"], "alice")
        third = dict(second, event_id="p3", request_id="req-p3", balance_before=62,
                     balance=59)
        self.assertEqual(evaluate_semantics([first, third], "enpcs")[0], [])

    def test_sql_burst_and_file_write_correlation(self):
        statements = [
            enpcs(f"sql{i}", i, "sql_statement", actor="alice", statement_type="SELECT",
                  outcome="success")
            for i in range(1, 4)
        ]
        candidates, _ = evaluate_semantics(statements, "enpcs")
        alert, = candidates
        self.assertEqual(alert["rule_id"], SQL_BURST)
        self.assertEqual(len(alert["evidence_ids"]), 3)

        write = enpcs("write", 10, "file_write", actor="alice", name_length=12,
                      outcome="stored")
        statement = enpcs("write-sql", 11, "sql_statement", actor="alice",
                          statement_type="SELECT", outcome="success")
        statement["request_id"] = write["request_id"]
        candidates, _ = evaluate_semantics([write, statement], "enpcs")
        alert, = candidates
        self.assertEqual(alert["rule_id"], SQL_OUTFILE)
        self.assertEqual(sorted(alert["signals"]),
                         ["file_write", "sql_statement"])
        self.assertEqual(set(alert["evidence_ids"]), {"write", "write-sql"})

    def test_enpcs_raw_investigation_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as directory, patch(
                "noxalyt.ingest.web.ROOT", Path(directory)):
            root = Path(directory)
            raw = root / "application.jsonl"
            records = [
                {"service": "web-app", "scope": "enpcs", "timestamp": "2027-01-01T10:00:01Z",
                 "request_id": "req-1", "event_type": "client_config_override",
                 "prototype_keys": True, "key_count": 2, "outcome": "accepted"},
                {"service": "web-app", "scope": "enpcs", "timestamp": "2027-01-01T10:00:02Z",
                 "request_id": "req-2", "event_type": "store_purchase", "actor": "alice",
                 "cost": 3, "balance_before": 65, "balance": 62, "outcome": "success"},
                {"service": "web-app", "scope": "enpcs", "timestamp": "2027-01-01T10:00:03Z",
                 "request_id": "req-3", "event_type": "store_purchase", "actor": "alice",
                 "cost": 6, "balance_before": 65, "balance": 59, "outcome": "success"},
            ]
            proxy_rows = [
                {"service": "web-nginx", "scope": "enpcs",
                 "timestamp": "2027-01-01T10:00:01Z", "request_id": "req-1",
                 "source_ip": "192.0.2.10", "status": 200},
                {"service": "web-nginx", "scope": "enpcs",
                 "timestamp": "2027-01-01T10:00:03Z", "request_id": "req-3",
                 "source_ip": "192.0.2.10", "status": 200},
            ]
            proxy_path = root / "nginx.jsonl"
            raw.write_text("".join(json.dumps(row) + "\n" for row in records))
            proxy_path.write_text("".join(json.dumps(row) + "\n" for row in proxy_rows))
            events, index = index_events(normalize([raw, proxy_path]))
            normalized = root / "normalized"
            normalized.mkdir()
            (normalized / "web-events.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in events.values()))
            (normalized / "web-evidence.json").write_text(json.dumps(index))
            alerts, report, _ = run_detection(normalized, root / "detection",
                                              adapter="enpcs")
            self.assertEqual(report["observation_count"], 0)
            self.assertEqual(sorted(alert["rule_id"] for alert in alerts),
                             sorted([PROTOTYPE_OVERRIDE, PURCHASE_OVERLAP]))
            prototype = next(alert for alert in alerts
                             if alert["rule_id"] == PROTOTYPE_OVERRIDE)
            self.assertEqual(prototype["source_ip"], "192.0.2.10")
            proxy_id = next(event["event_id"] for event in events.values()
                            if event["service"] == "web-nginx"
                            and event["request_id"] == "req-1")
            finding = investigate_web(prototype, events, index, root)
            self.assertEqual(finding["status"], "confirmed")
            self.assertTrue(any(entry["event_type"] == "http_access"
                                for entry in finding["timeline"]))
            proxy_path.write_text(proxy_path.read_text().replace("192.0.2.10", "192.0.2.99"))
            tampered = investigate_web(prototype, events, index, root)
            self.assertEqual(tampered["status"], "insufficient_evidence")
            self.assertIn(proxy_id, tampered["unverified_evidence_ids"])


if __name__ == "__main__":
    unittest.main()
