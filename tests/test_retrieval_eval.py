"""Retrieval evaluation harness tests (offline, deterministic provider)."""

from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.contracts import RetrievalRequest
from noxalyt.knowledge import (
    InMemoryKnowledgeGraph,
    build_vector_index,
    ingest_directory,
)
from noxalyt.knowledge.retrieval_eval import (
    DEFAULT_CASES_PATH,
    evaluate_retrieval,
    format_markdown_report,
    load_cases,
)
from noxalyt.retrieval import LocalRetrievalService


class KeywordEmbeddingProvider:
    model_name = "test-keyword-embedding"
    version = "test-v1"
    dimension = 4

    def embed(self, texts):
        vectors = []
        for text in texts:
            lowered = text.lower()
            vector = [
                float(lowered.count("ssh") + lowered.count("authentication") + lowered.count("login")),
                float(lowered.count("web") + lowered.count("request") + lowered.count("application")),
                float(lowered.count("sql") + lowered.count("database") + lowered.count("injection")),
                float(lowered.count("threat") + lowered.count("indicator") + lowered.count("intel")),
            ]
            if not any(vector):
                vector = [0.25, 0.25, 0.25, 0.25]
            vectors.append(vector)
        return vectors


class RetrievalEvaluationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        self.provider = KeywordEmbeddingProvider()
        self.index = build_vector_index(
            self.corpus,
            self.provider,
            Path(self.temp.name) / "index.sqlite3",
        )
        self.graph = InMemoryKnowledgeGraph()
        self.graph.ingest_corpus(self.corpus)
        self.service = LocalRetrievalService(
            self.index, self.graph, self.provider, max_limit=5
        )

    def tearDown(self):
        self.index.close()

    def test_repository_cases_file_is_valid_and_covers_all_modes_and_security_boundaries(self):
        cases = load_cases(DEFAULT_CASES_PATH)
        self.assertGreaterEqual(len(cases), 12)
        self.assertEqual({case["mode"] for case in cases},
                         {"none", "vector", "graph", "hybrid"})
        self.assertTrue(any(case.get("expect", {}).get("no_results") for case in cases))
        self.assertTrue(any(case.get("scopes") for case in cases))
        serialized = DEFAULT_CASES_PATH.read_text(encoding="utf-8").lower()
        for forbidden in ("enpcs_expected", "market_labels", "held-out labels",
                          "ground_truth", "password:", "api_key"):
            self.assertNotIn(forbidden, serialized)

    def test_evaluate_marks_passes_failures_and_writes_report(self):
        cases = [
            {
                "case_id": "none-basic",
                "query": "SSH brute force",
                "mode": "none",
                "scopes": ["ssh"],
                "limit": 3,
                "expect": {"no_results": True, "backend": "none"},
            },
            {
                "case_id": "vector-ssh",
                "query": "SSH authentication login failures",
                "mode": "vector",
                "scopes": ["ssh"],
                "limit": 5,
                "expect": {
                    "any_document_ids": [
                        "runbook-ssh-bruteforce-triage",
                        "threat-intel-safe-ssh-pattern",
                        "mitre-attack-t1021-004-ssh-remote-services",
                        "cwe-307-excessive-authentication-attempts",
                        "cve-2024-6387-openssh-regresshion",
                        "cve-2025-26465-openssh-hostkeydns",
                    ],
                    "min_passages": 1,
                    "max_passages": 5,
                },
            },
            {
                "case_id": "graph-auth",
                "query": "brute force authentication mechanisms",
                "mode": "graph",
                "scopes": ["auth"],
                "limit": 5,
                "expect": {"any_fact_objects": ["T1110"], "min_graph_facts": 1},
            },
            {
                "case_id": "hybrid-ssh",
                "query": "SSH brute force authentication failures",
                "mode": "hybrid",
                "scopes": ["ssh"],
                "limit": 5,
                "expect": {
                    "any_document_ids": [
                        "runbook-ssh-bruteforce-triage",
                        "threat-intel-safe-ssh-pattern",
                        "mitre-attack-t1021-004-ssh-remote-services",
                        "cwe-307-excessive-authentication-attempts",
                        "cve-2024-6387-openssh-regresshion",
                        "cve-2025-26465-openssh-hostkeydns",
                    ],
                    "min_passages": 1,
                    "min_graph_facts": 1,
                },
            },
            {
                "case_id": "scope-no-result",
                "query": "web application request",
                "mode": "hybrid",
                "scopes": ["not-a-scope"],
                "limit": 5,
                "expect": {"no_results": True},
            },
            {
                "case_id": "deliberately-failing",
                "query": "SSH brute force",
                "mode": "graph",
                "scopes": ["ssh"],
                "limit": 5,
                "expect": {"any_fact_objects": ["THIS-SHOULD-NOT-MATCH"]},
            },
        ]
        summary = evaluate_retrieval(
            self.service,
            cases,
            index_metadata=self.index.metadata(),
            graph_backend="in-memory",
            embedding_model=self.provider.model_name,
        )
        by_id = {item["case_id"]: item for item in summary["cases"]}
        self.assertTrue(by_id["none-basic"]["passed"])
        self.assertTrue(by_id["vector-ssh"]["passed"])
        self.assertTrue(by_id["graph-auth"]["passed"])
        self.assertTrue(by_id["hybrid-ssh"]["passed"])
        self.assertTrue(by_id["scope-no-result"]["passed"])
        self.assertFalse(by_id["deliberately-failing"]["passed"])
        self.assertEqual(summary["total_cases"], 6)
        self.assertEqual(summary["passed_cases"], 5)
        self.assertEqual(summary["failed_cases"], 1)
        self.assertEqual(summary["average_provenance_coverage"], 1.0)
        self.assertEqual(summary["by_mode"]["hybrid"]["cases"], 2)
        self.assertEqual(by_id["hybrid-ssh"]["backend_calls"], 2)
        for item in summary["cases"]:
            self.assertIn("latency_ms", item)
            self.assertTrue(item["limit_respected"])
        report = format_markdown_report(summary)
        self.assertIn("# Retrieval development evaluation results", report)
        self.assertIn("deliberately-failing", report)
        self.assertIn("Failed cases", report)
        self.assertIn("not a held-out operational benchmark", report)

    def test_load_cases_rejects_invalid_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text('{"cases": [{"case_id": "x", "query": "q", "mode": "bogus"}]}')
            with self.assertRaises(ValueError):
                load_cases(path)
            path.write_text('{"cases": []}')
            with self.assertRaises(ValueError):
                load_cases(path)


if __name__ == "__main__":
    unittest.main()
