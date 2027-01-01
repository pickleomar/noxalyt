"""Evidence-driven retrieval plan tests."""

from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.knowledge.retrieval_plan import (
    plan_retrieval,
    topics_from_case_context,
    topics_from_events,
)


class RetrievalPlanTests(unittest.TestCase):
    def test_topics_from_events_use_only_allow_listed_kinds(self):
        topics = topics_from_events([
            {"kind": "web_token_rejected", "outcome": "alg_mismatch",
             "route": "/api/private", "actor": "actor-1"},
            {"kind": "web_client_config_override", "prototype_keys": True,
             "route": "/api/config"},
        ])
        self.assertEqual(topics, ["prototype-pollution", "jwt"])
        self.assertEqual(
            topics_from_events([
                {"kind": "web_sql_statement", "statement_type": "SELECT"},
                {"kind": "web_file_write", "path_scope": "escaped"},
            ]),
            ["sql-injection", "file-access"],
        )
        self.assertEqual(
            topics_from_events([
                {"kind": "web_login_failure"} for _ in range(3)
            ]),
            ["brute-force", "auth"],
        )

    def test_topics_from_case_context_do_not_echo_rule_text(self):
        self.assertEqual(
            topics_from_case_context({"rule_id": "web-token-algorithm-mismatch"}),
            ["jwt"],
        )
        self.assertEqual(
            topics_from_case_context({"rule_id": "ssh-success-after-failures"}),
            ["ssh", "brute-force"],
        )
        self.assertEqual(
            topics_from_case_context({"rule_id": "unknown secret marker"}),
            [],
        )

    def test_plan_is_bounded_scoped_and_contains_no_case_markers(self):
        plan = plan_retrieval(["jwt", "sql-injection", "file-access", "xss"])
        self.assertEqual(plan.topics, ("sql-injection", "file-access", "xss"))
        self.assertEqual(plan.scopes, ("filesystem", "injection", "xss"))
        self.assertIn("SQL injection", plan.query)
        self.assertLessEqual(len(plan.query), 512)
        fallback = plan_retrieval([])
        self.assertEqual(fallback.scopes, ())
        self.assertTrue(fallback.query)


if __name__ == "__main__":
    unittest.main()
