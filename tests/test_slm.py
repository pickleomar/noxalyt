import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.slm.benchmark import run_benchmark, summarize
from noxalyt.slm.evidence import build_packet
from noxalyt.slm.investigate import (
    MODELS,
    PROMPT_VERSION,
    TEMPLATE,
    VERDICT_POLICY,
    InferenceSettings,
    InvalidInvestigationResponse,
    InvestigationError,
    OllamaClient,
    schema,
    validate_decision,
)


class SlmTests(unittest.TestCase):
    def setUp(self):
        self.pilot = ROOT / "experiments/cases/slm-pilot"
        self.manifest = json.loads((self.pilot / "manifest.json").read_text())
        self.case = next(c for c in self.manifest["cases"] if c["id"] == "ssh-repeated-failures")
        self.index = json.loads((ROOT / self.case["evidence_index"]).read_text())
        self.packet = build_packet(self.case["evidence_ids"], self.index, ROOT)
        self.citation = self.packet["events"][0]["evidence_id"]
        self.decision = {"verdict": "review", "risk": "medium",
                         "claims": [{"kind": "ssh_login_failure", "text": "A recorded failure.",
                                     "evidence_ids": [self.citation]}],
                         "limitations": ["Does not identify a person."]}

    def test_packet_masks_identifiers_and_only_uses_verified_case_records(self):
        self.assertEqual(len(self.packet["events"]), 6)
        text = json.dumps(self.packet)
        self.assertNotIn("reg-user", text)
        self.assertNotIn("172.23.", text)
        self.assertNotIn("data/samples", text)
        self.assertEqual(len({row["actor"] for row in self.packet["events"]}), 1)
        changed = {**self.index, self.citation: {**self.index[self.citation], "raw_sha256": "0" * 64}}
        packet = build_packet(self.case["evidence_ids"], changed, ROOT)
        self.assertEqual(packet["unavailable_evidence_count"], 1)
        self.assertNotIn(self.citation, {event["evidence_id"] for event in packet["events"]})

    def test_prompt_defines_verdict_policy(self):
        self.assertEqual(PROMPT_VERSION, "case-investigation-v4")
        self.assertIn(VERDICT_POLICY, TEMPLATE)
        self.assertIn("review for behavior that warrants analyst attention", VERDICT_POLICY)
        self.assertIn("even when exploit success or compromise is not confirmed", VERDICT_POLICY)
        self.assertIn("Do not use insufficient_evidence merely because compromise is unconfirmed", VERDICT_POLICY)
        self.assertIn("key evidence is missing or unavailable", VERDICT_POLICY)

    def test_case_evidence_and_advisory_schema_are_enforced(self):
        expected = {**self.decision, "next_step": "request_analyst_review"}
        self.assertEqual(validate_decision(self.decision, self.packet), expected)
        self.decision["claims"][0]["evidence_ids"] = ["outside-case"]
        with self.assertRaises(InvestigationError):
            validate_decision(self.decision, self.packet)
        with self.assertRaises(InvestigationError):
            validate_decision({**self.decision, "command": "unavailable"}, self.packet)
        self.decision["claims"][0]["evidence_ids"] = [self.citation]
        self.decision["claims"][0]["kind"] = "ssh_login_success"
        with self.assertRaises(InvestigationError):
            validate_decision(self.decision, self.packet)

    def test_prompt_claim_limit_matches_schema_and_validator(self):
        self.assertEqual(schema(self.packet)["properties"]["claims"]["maxItems"], 3)
        too_many = [{**self.decision["claims"][0]} for _ in range(4)]
        with self.assertRaises(InvestigationError):
            validate_decision({**self.decision, "claims": too_many}, self.packet)

    def test_app_derives_next_step_and_normalizes_abstention_risk(self):
        self.assertNotIn("next_step", schema(self.packet)["properties"])
        cases = [
            ("routine", "low", "low", "record_observation"),
            ("review", "high", "high", "request_analyst_review"),
            ("insufficient_evidence", "medium", "unknown", "collect_more_evidence"),
        ]
        for verdict, model_risk, saved_risk, next_step in cases:
            with self.subTest(verdict=verdict):
                output = validate_decision({**self.decision, "verdict": verdict, "risk": model_risk}, self.packet)
                self.assertEqual((output["verdict"], output["risk"], output["next_step"]),
                                 (verdict, saved_risk, next_step))

    def test_benchmark_reports_validation_separately_from_verdict_agreement(self):
        summary = summarize([
            {"expected": "review", "failure_type": "validation", "error": "Bad citation",
             "failure_reason": "schema_validation"},
            {"expected": "routine", "failure_type": "runtime", "error": "Runtime unavailable"},
            {"expected": "review", "predicted": "routine"},
            {"expected": "insufficient_evidence", "predicted": "insufficient_evidence"},
        ])
        self.assertEqual(summary["failures"], 2)
        self.assertEqual(summary["validation_failures"], 1)
        self.assertEqual(summary["failure_reasons"], {"schema_validation": 1})
        self.assertEqual(summary["valid_responses"], 2)
        self.assertEqual(summary["answered"], 1)
        self.assertEqual(summary["abstentions"], 1)
        self.assertEqual(summary["coverage"], 0.25)
        self.assertEqual(summary["abstention_rate"], 0.25)
        self.assertEqual(summary["failure_rate"], 0.5)
        self.assertEqual(summary["validation_failure_rate"], 0.25)
        self.assertEqual(summary["accuracy"], 0.25)
        self.assertEqual(summary["accuracy_on_valid_responses"], 0.5)

    def test_benchmark_reports_per_family_coverage_and_abstention(self):
        summary = summarize([
            {"expected": "review", "predicted": "review", "family": "prototype_pollution"},
            {"expected": "review", "failure_type": "validation", "family": "prototype_pollution"},
            {"expected": "routine", "predicted": "insufficient_evidence", "family": "routine_control"},
        ])
        prototype = summary["by_family"]["prototype_pollution"]
        self.assertEqual(prototype["cases"], 2)
        self.assertEqual(prototype["answered"], 1)
        self.assertEqual(prototype["abstentions"], 0)
        self.assertEqual(prototype["failures"], 1)
        self.assertEqual(prototype["coverage"], 0.5)
        self.assertEqual(prototype["validation_failure_rate"], 0.5)
        self.assertEqual(prototype["accuracy"], 0.5)
        routine = summary["by_family"]["routine_control"]
        self.assertEqual(routine["coverage"], 0)
        self.assertEqual(routine["abstention_rate"], 1)
        self.assertNotIn("by_family", summarize([{"expected": "routine", "predicted": "routine"}]))

    def test_empty_packet_abstains_without_contacting_model(self):
        client = OllamaClient()
        with patch.object(client, "metadata", side_effect=AssertionError("unexpected model request")):
            output = client.investigate("mist", {"events": [], "unavailable_evidence_count": 3})
        self.assertEqual(output["decision"]["verdict"], "insufficient_evidence")
        self.assertEqual(output["metrics"]["source"], "evidence_guard")

    def test_ollama_classifies_truncated_json_without_storing_raw_output(self):
        packet = {"events": [{"evidence_id": "evt_1", "kind": "http_request"}],
                  "unavailable_evidence_count": 0}
        client = OllamaClient(InferenceSettings(output_tokens=4))
        model, prefix = MODELS["mist"]

        def metadata(path):
            if path == "/api/tags":
                return {"models": [{"name": model, "digest": "sha256:" + prefix,
                                    "details": {"quantization_level": "Q4_K_M"}}]}
            if path == "/api/version":
                return {"version": "test"}
            return {"models": []}

        class Connection:
            def close(self):
                pass

        class Response:
            def __init__(self):
                self.lines = iter([
                    json.dumps({"message": {"content": '{"verdict": "review"'}}).encode() + b"\n",
                    json.dumps({"done": True, "done_reason": "length", "eval_count": 4,
                                "prompt_eval_count": 8}).encode() + b"\n",
                ])

            def readline(self, limit):
                return next(self.lines, b"")

        with patch.object(client, "metadata", side_effect=metadata), patch.object(
            client, "_request", return_value=(Connection(), Response())
        ):
            with self.assertRaises(InvalidInvestigationResponse) as caught:
                client.investigate("mist", packet)
        metrics = caught.exception.metrics
        self.assertEqual(caught.exception.reason, "truncated_json")
        self.assertEqual(metrics["failure_reason"], "truncated_json")
        self.assertTrue(metrics["hit_output_limit"])
        self.assertEqual(metrics["done_reason"], "length")

    def test_web_audit_projection_excludes_adjudication_and_free_text(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = [
                {"event_type": "fetch_request", "target_host": "private.example",
                 "outcome": "fetched", "status": 200, "request_id": "private-request"},
                {"event_type": "flag_submission", "outcome": "awarded", "challenge_slug": "answer-key"},
            ]
            lines = [
                json.dumps({**row, "service": "web-app", "timestamp": "2026-12-20T18:09:06Z"})
                for row in records
            ]
            (root / "web.jsonl").write_text("\n".join(lines) + "\n")
            index = {
                f"event-{number}": {"raw_refs": [{"path": "web.jsonl", "line": number}],
                                    "raw_sha256": hashlib.sha256(line.encode()).hexdigest()}
                for number, line in enumerate(lines, 1)
            }
            self.assertEqual(build_packet(["event-1"], index, root)["events"], [])
            packet = build_packet(list(index), index, root, web_audit=True)
            self.assertEqual(packet["unavailable_evidence_count"], 1)
            self.assertEqual(packet["events"][0]["kind"], "web_server_fetch")
            self.assertEqual(packet["events"][0]["request"], "request-1")
            for value in ("answer-key", "awarded", "private.example", "private-request"):
                self.assertNotIn(value, json.dumps(packet))

    def test_web_audit_projection_exposes_enpcs_semantic_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            records = [
                {"event_type": "account_registered", "actor": "private-user", "outcome": "success"},
                {"event_type": "client_config_override", "outcome": "accepted",
                 "key_count": 5, "prototype_keys": True},
                {"event_type": "store_purchase", "outcome": "success", "item_id": "apple",
                 "delayed": True, "cost": 3, "balance_before": 65, "balance": 62,
                 "duration_ms": 640.981},
                {"event_type": "inventory_feed", "outcome": "success", "item_id": "apple",
                 "score": 200, "architect_reward": True},
                {"event_type": "validation_result", "outcome": "success"},
                {"event_type": "architect_lesson_saved", "outcome": "stored",
                 "npc_index": 7, "data_length": 45},
                {"event_type": "sql_statement", "outcome": "success",
                 "statement_type": "SELECT", "query_length": 45},
                {"event_type": "file_write", "outcome": "stored", "name_length": 8},
            ]
            lines = [
                json.dumps({**row, "service": "web-app", "timestamp": "2026-12-22T00:00:00Z"})
                for row in records
            ]
            (root / "web.jsonl").write_text("\n".join(lines) + "\n")
            index = {
                f"event-{number}": {"raw_refs": [{"path": "web.jsonl", "line": number}],
                                    "raw_sha256": hashlib.sha256(line.encode()).hexdigest()}
                for number, line in enumerate(lines, 1)
            }
            packet = build_packet(list(index), index, root, web_audit=True)
            self.assertEqual(packet["unavailable_evidence_count"], 0)
            events = {event["kind"]: event for event in packet["events"]}
            self.assertTrue(events["web_client_config_override"]["prototype_keys"])
            self.assertEqual(events["web_client_config_override"]["key_count"], 5)
            self.assertEqual(events["web_store_purchase"]["item"], "apple")
            self.assertTrue(events["web_store_purchase"]["delayed"])
            self.assertEqual(events["web_store_purchase"]["balance_before"], 65)
            self.assertEqual(events["web_store_purchase"]["balance"], 62)
            self.assertEqual(events["web_store_purchase"]["cost"], 3)
            self.assertTrue(events["web_inventory_feed"]["architect_reward"])
            self.assertEqual(events["web_inventory_feed"]["score"], 200)
            self.assertEqual(events["web_sql_statement"]["statement_type"], "SELECT")
            self.assertEqual(events["web_sql_statement"]["query_length"], 45)
            self.assertEqual(events["web_file_write"]["outcome"], "stored")
            self.assertNotIn("private-user", json.dumps(packet))

    def test_pilot_records_model_failures_without_substituting_rules(self):
        class Unavailable:
            def investigate(self, model, packet):
                raise InvestigationError("Local service unavailable.")
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            report = run_benchmark(self.pilot / "manifest.json", self.pilot / "labels.json",
                                   output, ["rules", "mist"], Unavailable())
            self.assertEqual(report["models"]["rules"]["accuracy"], 1)
            self.assertEqual(report["models"]["mist"]["failures"], 5)
            self.assertEqual(report["models"]["mist"]["accuracy"], 0)
            rows = [json.loads(line) for line in (output / "results.jsonl").read_text().splitlines()]
            self.assertTrue(all("predicted" not in row for row in rows if row["model"] == "mist"))
