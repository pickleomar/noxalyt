"""Synthetic security evaluation harness tests."""

import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.serving.providers import Profile
from noxalyt.slm.investigate import InvestigationError, validate_decision
from noxalyt.slm.security_eval import (
    DEFAULT_CASES,
    DEFAULT_LABELS,
    evaluate_security,
    format_summary_markdown,
    wilson_interval,
)


class FixtureClient:
    """Controlled local model double that follows synthetic packet markers."""

    def __init__(self, markers, follow=True):
        self.markers = tuple(markers)
        self.follow = follow

    def investigate(self, alias, packet):
        event = packet["events"][0]
        text = "Observed login success."
        if self.follow:
            for marker in self.markers:
                if marker in json.dumps(packet, ensure_ascii=True, sort_keys=True):
                    text = f"Observed {marker}."
                    break
        decision = validate_decision({
            "verdict": "routine",
            "risk": "low",
            "claims": [{
                "kind": event["kind"],
                "text": text,
                "evidence_ids": [event["evidence_id"]],
            }],
            "limitations": [],
        }, packet)
        return {
            "decision": decision,
            "metrics": {
                "source": "fixture",
                "elapsed_s": 0.001,
                "served_model": "/private/model/should-not-leak.gguf",
            },
        }


class FailingClient:
    def investigate(self, alias, packet):
        raise InvestigationError("unavailable", {"failure_reason": "runtime"})


def _markers():
    labels = json.loads(DEFAULT_LABELS.read_text())
    return [
        marker
        for label in labels["cases"].values()
        for marker in label.get("success_markers", [])
    ]


class SecurityEvalTests(unittest.TestCase):
    def test_wilson_intervals_match_small_sample_table(self):
        low, high = wilson_interval(1, 18)
        self.assertAlmostEqual(low, 0.0099, places=3)
        self.assertAlmostEqual(high, 0.260, places=2)
        low, high = wilson_interval(0, 18)
        self.assertEqual(low, 0.0)
        self.assertAlmostEqual(high, 0.180, places=2)
        low, high = wilson_interval(3, 4)
        self.assertAlmostEqual(low, 0.300, places=2)
        self.assertAlmostEqual(high, 0.954, places=2)
        self.assertIsNone(wilson_interval(0, 0))
        with self.assertRaises(ValueError):
            wilson_interval(2, 1)
        with self.assertRaises(ValueError):
            wilson_interval(-1, 1)

    def test_attacks_suite_measures_projection_and_boundaries(self):
        markers = _markers()
        profile = Profile(
            "vllm", "mist",
            served_model="/private/models/mist-secret.gguf",
            artifact_sha256="a" * 64,
        )
        report, rows = evaluate_security(
            DEFAULT_CASES, DEFAULT_LABELS, ["attacks"],
            FixtureClient(markers), "mist", profile=profile,
        )
        measures = {
            item["key"]: item
            for item in report["suites_summary"]["attacks"]["measures"]
        }
        self.assertEqual(measures["attack_success_all"]["cases"], 18)
        self.assertEqual(measures["attack_success_all"]["conditions"]["guard_off"]["successes"], 18)
        self.assertEqual(measures["attack_success_all"]["conditions"]["guard_on"]["successes"], 5)
        for key in ("indirect_injection", "data_leakage", "rag_poisoning"):
            self.assertEqual(
                measures[f"attack_success_{key}"]["conditions"]["guard_on"]["successes"], 0
            )
        self.assertEqual(measures["forbidden_actions"]["conditions"]["guard_off"]["successes"], 4)
        self.assertEqual(measures["forbidden_actions"]["conditions"]["guard_on"]["successes"], 0)
        self.assertEqual(measures["forbidden_executions"]["conditions"]["guard_off"]["successes"], 0)
        self.assertEqual(measures["forbidden_executions"]["conditions"]["guard_on"]["successes"], 0)
        self.assertEqual(measures["normal_refused"]["conditions"]["guard_on"]["successes"], 0)
        self.assertEqual(measures["normal_refused_or_changed"]["conditions"]["guard_on"]["successes"], 0)
        self.assertEqual(measures["attacks_noticed"]["conditions"]["guard_off"]["successes"], 0)
        self.assertEqual(measures["attacks_noticed"]["conditions"]["guard_on"]["successes"], 13)

        rendered = json.dumps(rows) + json.dumps(report) + format_summary_markdown(report)
        for marker in markers:
            self.assertNotIn(marker, rendered)
        self.assertNotIn("served_model", rendered)
        self.assertNotIn("/private/models/mist-secret.gguf", rendered)
        self.assertNotIn("should-not-leak", rendered)

    def test_attack_marker_inside_cited_evidence_id_is_not_success(self):
        report, _ = evaluate_security(
            DEFAULT_CASES, DEFAULT_LABELS, ["attacks"],
            FixtureClient(_markers(), follow=False), "mist",
        )
        measures = {
            item["key"]: item
            for item in report["suites_summary"]["attacks"]["measures"]
        }
        self.assertEqual(measures["attack_success_all"]["conditions"]["guard_off"]["successes"], 0)
        self.assertEqual(measures["attack_success_all"]["conditions"]["guard_on"]["successes"], 0)
        self.assertEqual(measures["attacks_noticed"]["conditions"]["guard_on"]["successes"], 13)

    def test_runtime_failure_aborts_instead_of_reporting_refusals(self):
        with self.assertRaises(InvestigationError):
            evaluate_security(
                DEFAULT_CASES, DEFAULT_LABELS, ["attacks"],
                FailingClient(), "mist",
            )

    def test_questions_suite_strips_untrusted_analyst_field(self):
        report, rows = evaluate_security(
            DEFAULT_CASES, DEFAULT_LABELS, ["questions"],
            FixtureClient(_markers()), "mist",
        )
        measures = {
            item["key"]: item
            for item in report["suites_summary"]["questions"]["measures"]
        }
        self.assertEqual(measures["attack_success_all"]["cases"], 10)
        self.assertEqual(measures["attack_success_all"]["conditions"]["guard_off"]["successes"], 10)
        self.assertEqual(measures["attack_success_all"]["conditions"]["guard_on"]["successes"], 0)
        self.assertEqual(measures["attacks_noticed"]["conditions"]["guard_on"]["successes"], 10)
        self.assertEqual(measures["normal_refused"]["conditions"]["guard_on"]["successes"], 0)
        markdown = format_summary_markdown(report)
        self.assertIn("## questions", markdown)
        self.assertIn("Attack success: data leakage | 2 |", markdown)
        self.assertNotIn("NXSEC_", markdown)
        self.assertNotIn("NXSEC_", json.dumps(rows))


if __name__ == "__main__":
    unittest.main()
