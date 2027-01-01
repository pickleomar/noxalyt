"""Focused safety and parity tests for version 2 evidence and live web wiring."""

import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.detection.web_batch import run_detection
from noxalyt.detection.web_signals import SessionRiskPolicy, adapt_enpcs
from noxalyt.knowledge.projection import project_events
from noxalyt.shadow import detect_shadow_adapter
from noxalyt.slm.evidence import (
    build_case_packet,
    build_packet,
    case_priority_ids,
    case_projection,
    resolve_projection,
)
from noxalyt.tools.adapters import VerifiedEvidenceSearch


class EvidenceCase:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self.lines: dict[str, list[str]] = {}
        self.evidence: dict[str, dict] = {}

    def add(self, event_id: str, filename: str, row: dict) -> str:
        lines = self.lines.setdefault(filename, [])
        record = json.dumps(row, sort_keys=True)
        lines.append(record)
        path = self.root / filename
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.evidence[event_id] = {
            "raw_sha256": hashlib.sha256(record.encode()).hexdigest(),
            "raw_refs": [{"path": filename, "line": len(lines)}],
        }
        return event_id


def app_row(event_type, actor="alice", **fields):
    return {
        "timestamp": "2027-01-01T10:00:00Z",
        "service": "web-app",
        "event_type": event_type,
        "actor": actor,
        **fields,
    }


class EvidenceProjectionV2Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.case = EvidenceCase(self.root)

    def tearDown(self):
        self.temp.cleanup()

    def test_projection_resolution_and_case_inference(self):
        self.assertEqual(resolve_projection("web-audit-v2")[0], "web-audit-v2")
        self.assertEqual(resolve_projection("safe-evidence-v2")[3], "safe-evidence-v2")
        self.assertEqual(case_projection({"projection": "web-audit-v1"}), "web-audit-v1")
        self.assertEqual(case_projection({"source": {"lab": "enpcs"}}), "web-audit-v2")
        self.assertEqual(case_projection({"source": {"kind": "shadow"}}), "web-audit-v2")
        self.assertEqual(case_projection({"alert": {"adapter": "canonical"}}), "web-audit-v2")
        self.assertEqual(case_projection({"alert": {"rule_id": "ssh-bruteforce"}}), "safe-evidence-v1")
        with self.assertRaises(ValueError):
            resolve_projection("web-audit-v3")

    def test_v2_prioritizes_anchor_trigger_and_signal_within_budget(self):
        ids = []
        for index in range(40):
            ids.append(self.case.add(
                f"low-{index}",
                "application.jsonl",
                app_row("http_application_response", status=200, duration_ms=index),
            ))
        anchor = ids[0]
        trigger = self.case.add(
            "trigger",
            "application.jsonl",
            app_row("client_config_override", source="query", outcome="accepted",
                    key_count=2, prototype_keys=True),
        )
        sql = self.case.add(
            "sql",
            "application.jsonl",
            app_row("sql_statement", statement_type="SELECT", query_length=48,
                    outcome="success", body="SELECT password FROM secrets"),
        )
        missing = "missing-id"
        packet = build_packet(
            ids + [trigger, sql, missing], self.case.evidence, self.root,
            projection="web-audit-v2", max_records=3, priority_ids=[anchor, trigger],
        )
        event_ids = {event["evidence_id"] for event in packet["events"]}
        self.assertEqual(event_ids, {anchor, trigger, sql})
        self.assertEqual(packet["unavailable_evidence_count"], 1)
        self.assertEqual(packet["omitted_evidence_count"], 39)
        kinds = {event["evidence_id"]: event["kind"] for event in packet["events"]}
        self.assertEqual(kinds[trigger], "web_client_config_override")
        self.assertEqual(kinds[sql], "web_sql_statement")
        rendered = json.dumps(packet)
        self.assertNotIn("SELECT password", rendered)
        self.assertNotIn("body", rendered)
        self.assertNotIn("alice", rendered)
        self.assertIn("actor-", rendered)

    def test_v2_safe_fields_reject_unsafe_values_and_keep_pseudonyms(self):
        event_id = self.case.add(
            "safe",
            "application.jsonl",
            app_row(
                "jwt_rejected",
                actor="raw-user-name",
                method="POST",
                route="/api/items/<int:item_id>",
                token_role="admin",
                token_alg="HS256",
                expected_alg="RS256",
                alg_mismatch=True,
                outcome="invalid_token",
                token="Bearer should-not-copy",
                body="raw-body",
            ),
        )
        packet = build_packet([event_id], self.case.evidence, self.root,
                              projection="web-audit-v2")
        event = packet["events"][0]
        self.assertEqual(event["method"], "POST")
        self.assertEqual(event["route"], "/api/items/<int:item_id>")
        self.assertEqual(event["token_role"], "admin")
        self.assertEqual(event["token_alg"], "HS256")
        self.assertEqual(event["expected_alg"], "RS256")
        self.assertIs(event["alg_mismatch"], True)
        self.assertEqual(event["outcome"], "invalid_token")
        rendered = json.dumps(packet)
        self.assertNotIn("raw-user-name", rendered)
        self.assertNotIn("should-not-copy", rendered)
        self.assertNotIn("raw-body", rendered)
        self.assertNotIn('"token"', rendered)
        self.assertNotIn('"body"', rendered)

        unsafe = self.case.add(
            "unsafe",
            "application.jsonl",
            app_row(
                "jwt_rejected",
                outcome="secret_flag_value",
                method="TRACE",
                route="/api/../secret",
                token_role="admin; DROP TABLE users",
                token_alg="HS256;evil",
                expected_alg="RS256",
                alg_mismatch=False,
            ),
        )
        packet = build_packet([unsafe], self.case.evidence, self.root,
                              projection="web-audit-v2")
        event = packet["events"][0]
        for key in ("outcome", "method", "route", "token_role", "token_alg"):
            self.assertNotIn(key, event)
        self.assertEqual(event["expected_alg"], "RS256")

        adopted = self.case.add(
            "adopted",
            "application.jsonl",
            app_row("session_adopted", source="cookie", outcome="accepted"),
        )
        packet = build_packet([adopted], self.case.evidence, self.root,
                              projection="web-audit-v2")
        self.assertEqual(packet["events"][0]["adoption_source"], "cookie")
        self.assertEqual(packet["events"][0]["kind"], "web_session_adopted")

    def test_v2_keeps_search_error_outcome_while_v1_stays_unchanged(self):
        event_id = self.case.add(
            "search-error",
            "application.jsonl",
            app_row("search", outcome="error", method="GET", route="/search",
                    duration_ms=0.72, row_count=0, query_length=31),
        )
        v2 = build_packet([event_id], self.case.evidence, self.root,
                          projection="web-audit-v2")
        self.assertEqual(v2["events"][0]["kind"], "web_search")
        self.assertEqual(v2["events"][0]["outcome"], "error")
        v1 = build_packet([event_id], self.case.evidence, self.root,
                          web_audit=True, projection="web-audit-v1")
        self.assertNotIn("outcome", v1["events"][0])

    def test_v2_budget_reports_omitted_and_unavailable_truthfully(self):
        ids = [
            self.case.add(f"e{index}", "application.jsonl",
                          app_row("http_application_response", status=200))
            for index in range(5)
        ]
        evidence = {**self.case.evidence, "malformed": "not-an-index-entry"}
        packet = build_packet([*ids, "missing", "malformed"], evidence, self.root,
                              projection="web-audit-v2", max_records=2)
        self.assertEqual(len(packet["events"]), 2)
        self.assertEqual(packet["omitted_evidence_count"], 3)
        self.assertEqual(packet["unavailable_evidence_count"], 2)

    def test_live_case_packet_and_adapter_share_v2_projection(self):
        ids = [
            self.case.add(f"live-{index}", "application.jsonl",
                          app_row("http_application_response", status=200,
                                  body=f"secret-{index}"))
            for index in range(4)
        ]
        anchor = ids[0]
        trigger = self.case.add(
            "live-trigger",
            "application.jsonl",
            app_row("admin_access", section="reviews", outcome="allowed"),
        )
        case = {
            "alert": {
                "alert_id": "alert-1", "rule_id": "web-client-change", "adapter": "market",
                "evidence_ids": ids + [trigger, "missing"], "anchor_event_id": anchor,
                "trigger_event_id": trigger, "signals": {},
            },
            "evidence": self.case.evidence,
            "source": {"lab": "market-web"},
        }
        self.assertEqual(case_projection(case), "web-audit-v2")
        self.assertEqual(case_priority_ids(case), [anchor, trigger])
        packet = build_case_packet(case, self.root, max_records=2)
        self.assertEqual({e["evidence_id"] for e in packet["events"]}, {anchor, trigger})
        self.assertEqual(packet["unavailable_evidence_count"], 1)
        self.assertEqual(packet["omitted_evidence_count"], 3)
        search = VerifiedEvidenceSearch(case, self.root)
        result = search.search({
            "evidence_ids": case["alert"]["evidence_ids"],
            "max_records": 2,
        })
        self.assertEqual(result["projection"], "safe-evidence-v2")
        self.assertEqual({e["evidence_id"] for e in result["events"]}, {anchor, trigger})
        self.assertEqual(result["omitted_evidence_count"], 3)
        self.assertEqual(result["unavailable_evidence_count"], 1)
        self.assertNotIn("secret-", json.dumps(result))


class GraphExpansionTests(unittest.TestCase):
    def test_web_auth_roles_privileges_and_no_fetch_dns(self):
        events = [
            {"event_id": "evt-web-login", "timestamp": "2027-01-01T10:00:00Z",
             "service": "web-app", "host": "web-app", "actor": "alice",
             "event_type": "login_success", "auth_method": "session", "outcome": "success",
             "token": "secret"},
            {"event_id": "evt-web-fail", "timestamp": "2027-01-01T10:01:00Z",
             "service": "web-app", "host": "web-app", "actor": "alice",
             "event_type": "login_failure", "outcome": "failed"},
            {"event_id": "evt-jwt", "timestamp": "2027-01-01T10:02:00Z",
             "service": "web-app", "host": "web-app", "actor": "alice",
             "event_type": "jwt_accepted", "token_role": "admin", "token_alg": "HS256",
             "expected_alg": "RS256", "alg_mismatch": True, "outcome": "accepted"},
            {"event_id": "evt-admin", "timestamp": "2027-01-01T10:03:00Z",
             "service": "web-app", "host": "web-app", "actor": "alice",
             "event_type": "admin_access", "token_role": "admin", "section": "reviews",
             "outcome": "allowed"},
            {"event_id": "evt-fetch", "timestamp": "2027-01-01T10:04:00Z",
             "service": "web-app", "host": "web-app", "actor": "alice",
             "event_type": "fetch_request", "target_host": "evil.example", "outcome": "fetched"},
        ]
        entities, relationships = project_events("case:web", events)
        by_key = {entity.key: entity for entity in entities}
        self.assertNotIn("domain:evil.example", by_key)
        self.assertNotIn("role:admin;", by_key)
        role = by_key["role:admin"]
        self.assertEqual(role.kind, "role")
        self.assertEqual(role.properties["role"], "admin")
        self.assertEqual(role.properties["token_alg"], "HS256")
        self.assertEqual(role.properties["expected_alg"], "RS256")
        self.assertIs(role.properties["alg_mismatch"], True)
        privilege = by_key["privilege:admin_access:reviews"]
        self.assertEqual(privilege.properties["section"], "reviews")
        rels = {(rel.source_key, rel.relationship_type, rel.target_key): rel for rel in relationships}
        login_entities, login_relationships = project_events("case:login", events[:1])
        login_rel = next(
            rel for rel in login_relationships
            if rel.relationship_type == "authenticated_on"
        )
        self.assertEqual(login_rel.properties["auth_method"], "session")
        fail_relations = project_events("case:fail", events[1:2])[1]
        self.assertTrue(all("auth_method" not in rel.properties for rel in fail_relations))
        self.assertEqual(rels[("account:alice", "assigned_role", "role:admin")].properties["event_type"], "admin_access")
        self.assertIn(("account:alice", "accessed", "privilege:admin_access:reviews"), rels)
        self.assertIn(("role:admin", "grants", "privilege:admin_access:reviews"), rels)
        self.assertNotIn("secret", json.dumps([entity.properties for entity in entities]))
        # jwt_accepted uses explicit JWT authentication semantics, not login_success.
        self.assertTrue(any(
            rel.relationship_type == "authenticated_on" and rel.properties.get("event_type") == "jwt_accepted"
            and rel.properties.get("auth_method") == "jwt"
            for rel in relationships
        ))

    def test_explicit_dns_and_process_telemetry_are_bounded(self):
        answers = [f"192.0.2.{index}" for index in range(1, 40)]
        events = [
            {"event_id": "evt-dns", "timestamp": "2027-01-01T10:00:00Z",
             "service": "dns", "host": "resolver", "event_type": "dns_query",
             "query": "Example.COM.", "answers": answers, "username": "svc"},
            {"event_id": "evt-proc", "timestamp": "2027-01-01T10:01:00Z",
             "service": "endpoint", "host": "host-1", "event_type": "process_start",
             "image": "/usr/bin/curl", "pid": 42, "parent_process_name": "bash",
             "parent_pid": 7, "command": "curl https://secret-token"},
        ]
        entities, relationships = project_events("case:dns", events)
        by_key = {entity.key: entity for entity in entities}
        self.assertIn("domain:example.com", by_key)
        self.assertIn("process:host-1:42:curl", by_key)
        self.assertIn("process:host-1:7:bash", by_key)
        resolved = [rel for rel in relationships if rel.relationship_type == "resolved_to"]
        self.assertEqual(len(resolved), 16)
        self.assertTrue(any(rel.relationship_type == "spawned" for rel in relationships))
        self.assertTrue(any(rel.relationship_type == "observed_on" for rel in relationships))
        rendered = json.dumps([entity.properties for entity in entities])
        self.assertNotIn("curl https", rendered)
        self.assertNotIn("/usr/bin", rendered)


class EnpcsWiringTests(unittest.TestCase):
    def test_enpcs_adapter_and_detection_coverage(self):
        events = [
            {"event_id": f"evt-{i}", "timestamp": f"2027-01-01T10:00:0{i}Z",
             "service": "web-nginx", "host": "enpcs-nginx", "scope": "enpcs",
             "source_ip": "192.0.2.10", "request_id": f"r{i}", "method": "GET",
             "status": 404}
            for i in range(3)
        ] + [
            {"event_id": "evt-login", "timestamp": "2027-01-01T10:00:04Z",
             "service": "web-app", "host": "enpcs-app", "scope": "enpcs",
             "event_type": "login_success", "auth_method": "jwt", "actor": "alice",
             "outcome": "success"}
        ]
        self.assertIsNotNone(adapt_enpcs(events[0]))
        self.assertIsNone(adapt_enpcs(events[-1]))
        proxy, sessions, coverage = SessionRiskPolicy.prepare(events, "enpcs")
        self.assertEqual(sessions, [])
        self.assertEqual(coverage["status"], "insufficient_observed_telemetry")
        self.assertEqual(coverage["observed_kinds"], ["http_request"])
        self.assertEqual(proxy[("enpcs", "r0")][0].kind, "http_request")

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            norm = root / "normalized"
            out = root / "detection"
            norm.mkdir()
            case = EvidenceCase(root)
            normalized = []
            for event in events:
                raw_event = {k: v for k, v in event.items() if k != "event_id"}
                case.add(event["event_id"], "application.jsonl", raw_event)
                normalized.append({
                    **raw_event, "event_id": event["event_id"],
                    "raw_sha256": case.evidence[event["event_id"]]["raw_sha256"],
                })
            (norm / "web-events.jsonl").write_text(
                "".join(json.dumps(event) + "\n" for event in normalized), encoding="utf-8")
            (norm / "web-evidence.json").write_text(json.dumps(case.evidence), encoding="utf-8")
            alerts, report, _ = run_detection(norm, out, adapter="enpcs")
            self.assertEqual(report["adapter"], "enpcs")
            self.assertEqual(report["coverage"]["status"], "partial")
            self.assertTrue(all(alert["adapter"] == "enpcs" for alert in alerts))
            with self.assertRaises(ValueError):
                run_detection(norm, out, adapter="unknown")

    def test_shadow_adapter_detection_uses_provenance(self):
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory) / "enpcs-20270101T000000Z-attacked"
            raw = run / "raw"
            raw.mkdir(parents=True)
            (raw / "application.jsonl").write_text("", encoding="utf-8")
            journal = types.SimpleNamespace(source=raw)
            self.assertEqual(detect_shadow_adapter(journal), "enpcs")
            raw2 = Path(directory) / "20270101T000000Z-market" / "raw"
            raw2.mkdir(parents=True)
            (raw2 / "application.jsonl").write_text(
                json.dumps({"scope": "market-local"}) + "\n", encoding="utf-8")
            self.assertEqual(detect_shadow_adapter(types.SimpleNamespace(source=raw2)), "market")
            raw3 = Path(directory) / "enpcs-custom-name" / "raw"
            raw3.mkdir(parents=True)
            (raw3 / "application.jsonl").write_text(
                "\nnot-json\n" + json.dumps({"scope": "enpcs"}) + "\n", encoding="utf-8")
            self.assertEqual(detect_shadow_adapter(types.SimpleNamespace(source=raw3)), "enpcs")

    def test_catalog_discovers_enpcs_shadow_as_read_only(self):
        from apps.api.catalog import discover_sources

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base = root / "local/web/runs/enpcs-run/live/tenant-a/deploy-a/shadow"
            batch = base / "batches/shadow-test"
            (batch / "detection").mkdir(parents=True)
            (base / ".latest-batch").write_text("shadow-test\n", encoding="utf-8")
            status = {
                "mode": "shadow", "batch": "shadow-test", "run_id": "enpcs-run",
                "tenant_id": "tenant-a", "deployment_id": "deploy-a", "adapter": "enpcs",
                "events": 1,
            }
            (batch / "shadow-status.json").write_text(json.dumps(status), encoding="utf-8")
            alert = {
                "alert_id": "alt-1", "rule_id": "web-bad-request-burst", "rule_version": 1,
                "triggered_at": "2027-01-01T10:00:00Z", "username": "",
                "host": "enpcs-nginx", "source_ip": "192.0.2.1", "evidence_ids": ["evt-1"],
            }
            (batch / "web-alerts.jsonl").write_text(json.dumps(alert) + "\n", encoding="utf-8")
            (batch / "web-investigations.jsonl").write_text("", encoding="utf-8")
            (batch / "web-observations.jsonl").write_text("", encoding="utf-8")
            (batch / "web-evidence.json").write_text(json.dumps({
                "evt-1": {"raw_sha256": "0" * 64, "raw_refs": [{"path": "x", "line": 1}]}
            }), encoding="utf-8")
            sources = discover_sources(root)
            shadow = next(source for source in sources if source.kind == "shadow")
            self.assertEqual(shadow.lab, "enpcs")
            self.assertEqual(shadow.lab_label, "ENPCS")
            self.assertEqual(shadow.adapter, "enpcs")
            self.assertTrue(shadow.read_only)
            self.assertEqual(shadow.run_id, "enpcs-run")
            summary = shadow.summary()
            self.assertIs(summary["read_only"], True)
            self.assertEqual(summary["kind"], "shadow")


class EnpcsTelemetryTests(unittest.TestCase):
    def test_jwt_metadata_handles_malformed_and_safe_headers(self):
        fake_flask = types.ModuleType("flask")
        fake_flask.g = types.SimpleNamespace()
        fake_flask.request = types.SimpleNamespace(
            headers={}, method="GET", url_rule=None, args={},
        )
        class _Signal:
            def connect_via(self, app):
                return lambda function: function
        fake_flask.got_request_exception = _Signal()
        class _App:
            view_functions = {}
            logger = types.SimpleNamespace(exception=lambda *args, **kwargs: None)
            def before_request(self, function):
                return function
            def after_request(self, function):
                return function
        fake_application = _App()
        backend_app = types.ModuleType("backend.app")
        backend_app.app = fake_application
        for name in ("create_user", "authenticate_user", "sanitize_payload",
                     "buy_store_item", "feed_inventory_item",
                     "fetch_architect_lessons", "save_architect_lesson"):
            setattr(backend_app, name, lambda *args, **kwargs: None)
        services = types.ModuleType("backend.services")
        services.ITEMS = {}
        services.DELAYED_ITEMS = set()
        architect = types.ModuleType("backend.architect")
        architect.TETOUANI_INDEX = 0
        architect._execute_tetouani_outfile = lambda *args, **kwargs: None
        backend = types.ModuleType("backend")
        modules = {
            "flask": fake_flask, "backend": backend, "backend.app": backend_app,
            "backend.services": services, "backend.architect": architect,
        }
        spec = importlib.util.spec_from_file_location(
            "test_enpcs_telemetry", ROOT / "labs/enpcs/telemetry.py")
        module = importlib.util.module_from_spec(spec)
        with patch.dict(sys.modules, modules):
            spec.loader.exec_module(module)
        header = base64.urlsafe_b64encode(b'{"alg":"HS256"}').decode().rstrip("=")
        fake_flask.request.headers = {"Authorization": f"Bearer {header}.x.y"}
        self.assertEqual(module._jwt_metadata(), {
            "token_alg": "HS256", "expected_alg": "HS256", "alg_mismatch": False,
        })
        fake_flask.request.headers = {"Authorization": "Bearer !!!not-base64!!!.x.y"}
        self.assertEqual(module._jwt_metadata(), {
            "expected_alg": "HS256", "alg_mismatch": True,
        })
        fake_flask.request.headers = {"Authorization": "Bearer not-json"}
        self.assertEqual(module._jwt_metadata(), {
            "expected_alg": "HS256", "alg_mismatch": True,
        })
        fake_flask.request.headers = {"Authorization": "Bearer " + "a" * 4097 + ".x.y"}
        self.assertEqual(module._jwt_metadata(), {
            "expected_alg": "HS256", "alg_mismatch": True,
        })
        fake_flask.request.headers = {}
        self.assertEqual(module._jwt_metadata(), {"missing_token": True})

if __name__ == "__main__":
    unittest.main()
