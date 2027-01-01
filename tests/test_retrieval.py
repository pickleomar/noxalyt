"""Real four-mode retrieval service tests."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.contracts import RetrievalRequest
from noxalyt.knowledge import (
    InMemoryKnowledgeGraph,
    ObservedEntity,
    ObservedRelationship,
    VectorIndex,
    build_vector_index,
    ingest_directory,
    sha256_text,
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


class FailingVectorIndex:
    def has_index(self):
        raise RuntimeError("raw internal detail token: supersecret")

    def close(self):
        return None


class RetrievalServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        self.provider = KeywordEmbeddingProvider()
        self.index_path = Path(self.temp.name) / "index.sqlite3"
        self.index = build_vector_index(
            self.corpus,
            self.provider,
            self.index_path,
            built_at="2026-12-24T02:00:00+00:00",
        )
        self.graph = InMemoryKnowledgeGraph()
        self.graph.ingest_corpus(self.corpus)
        self.graph.ingest_observed(
            "case-1",
            [
                ObservedEntity("alert", "alert:alert-1", "SSH anomaly", ("evt-1",)),
                ObservedEntity("host", "host:web-01", "web-01", ("evt-1",)),
            ],
            [ObservedRelationship("alert:alert-1", "observed_on", "host:web-01", ("evt-1",))],
        )
        self.service = LocalRetrievalService(
            self.index,
            self.graph,
            self.provider,
            max_limit=3,
        )

    def tearDown(self):
        self.index.close()

    def test_none_mode_returns_no_reference_and_explicit_provenance(self):
        query = "SSH brute force with token: supersecret"
        result = self.service.retrieve(RetrievalRequest(
            query=query,
            case_id="case-1",
            mode="none",
            limit=5,
        ))
        self.assertEqual(result.mode, "none")
        self.assertEqual(result.passages, [])
        self.assertEqual(result.graph_facts, [])
        self.assertEqual(len(result.provenance), 1)
        provenance = result.provenance[0]
        self.assertEqual(provenance["backend"], "none")
        self.assertEqual(provenance["status"], "ok")
        self.assertEqual(provenance["limit_applied"], 3)
        self.assertEqual(provenance["query_sha256"], sha256_text(query))
        self.assertNotIn("supersecret", json.dumps(result.provenance))

    def test_vector_mode_returns_cited_passages_with_scope_and_limit(self):
        result = self.service.retrieve(RetrievalRequest(
            query="SSH brute force authentication failures",
            case_id="case-1",
            mode="vector",
            limit=10,
        ))
        self.assertEqual(result.mode, "vector")
        self.assertTrue(result.passages)
        self.assertEqual(result.graph_facts, [])
        self.assertLessEqual(len(result.passages), 3)
        first = result.passages[0]
        self.assertTrue(first.source_id)
        self.assertIsNotNone(first.score)
        self.assertTrue(first.passage_id.startswith((
            "runbook-", "mitre-", "threat-intel-", "cwe-", "cve-", "owasp-"
        )))
        self.assertTrue(first.source_version)
        summary = result.provenance[0]
        self.assertEqual(summary["backend"], "vector-index")
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["embedding_dimension"], 4)
        self.assertEqual(summary["hit_count"], len(result.passages))
        passage_entries = [item for item in result.provenance if item.get("kind") == "passage"]
        self.assertEqual(len(passage_entries), len(result.passages))
        self.assertTrue(all(entry["source_refs"] for entry in passage_entries))
        self.assertTrue(all(entry["source_version"] for entry in passage_entries))
        self.assertTrue(all(entry["content_sha256"] for entry in passage_entries))

        web = self.service.retrieve(
            RetrievalRequest(
                query="web application request anomalies",
                case_id="case-1",
                mode="vector",
                limit=10,
            ),
            scopes=["web"],
        )
        self.assertTrue(web.passages)
        self.assertTrue(all("web" in entry["allowed_scopes"]
                            for entry in web.provenance if entry.get("kind") == "passage"))

        empty = self.service.retrieve(
            RetrievalRequest(query="web application request", mode="vector", limit=5),
            scopes=["not-a-scope"],
        )
        self.assertEqual(empty.passages, [])
        self.assertEqual(empty.graph_facts, [])
        self.assertEqual(empty.provenance[0]["status"], "ok")
        self.assertEqual(empty.provenance[0]["hit_count"], 0)

    def test_graph_mode_returns_provenance_facts_and_observed_context(self):
        result = self.service.retrieve(RetrievalRequest(
            query="brute force authentication",
            case_id="case-1",
            mode="graph",
            limit=5,
        ))
        self.assertEqual(result.mode, "graph")
        self.assertEqual(result.passages, [])
        self.assertTrue(result.graph_facts)
        self.assertTrue(any(fact.object == "T1110" for fact in result.graph_facts))
        self.assertTrue(all(fact.source_refs for fact in result.graph_facts))
        summary = result.provenance[0]
        self.assertEqual(summary["backend"], "in-memory-knowledge-graph")
        self.assertEqual(summary["status"], "ok")
        self.assertEqual(summary["fact_count"], len(result.graph_facts))
        self.assertEqual(len([entry for entry in result.provenance
                              if entry.get("kind") == "graph_fact"]), len(result.graph_facts))

        observed = self.service.retrieve(RetrievalRequest(
            query="web-01",
            case_id="case-1",
            mode="graph",
            limit=5,
        ))
        self.assertTrue(any(fact.predicate == "OBSERVED_ON" for fact in observed.graph_facts))
        self.assertTrue(all(fact.evidence_ids == ["evt-1"] for fact in observed.graph_facts
                            if fact.predicate == "OBSERVED_ON"))

    def test_hybrid_combines_deduplicates_and_is_deterministic(self):
        request = RetrievalRequest(
            query="SSH brute force authentication failures",
            case_id="case-1",
            mode="hybrid",
            limit=5,
        )
        first = self.service.retrieve(request)
        second = self.service.retrieve(request)
        self.assertEqual(first, second)
        self.assertTrue(first.passages)
        self.assertTrue(first.graph_facts)
        self.assertLessEqual(len(first.passages), 3)
        self.assertLessEqual(len(first.graph_facts), 3)
        self.assertEqual(len({p.passage_id for p in first.passages}), len(first.passages))
        self.assertEqual(len({(f.subject, f.predicate, f.object) for f in first.graph_facts}),
                         len(first.graph_facts))
        backends = {entry["backend"] for entry in first.provenance if "status" in entry}
        self.assertEqual(backends, {"vector-index", "in-memory-knowledge-graph"})

    def test_empty_requests_unconfigured_and_failing_backends_are_explicit(self):
        zero = self.service.retrieve(RetrievalRequest(query="ssh", mode="hybrid", limit=0))
        self.assertEqual((zero.passages, zero.graph_facts), ([], []))
        self.assertEqual(zero.provenance[0]["status"], "empty_request")
        blank = self.service.retrieve(RetrievalRequest(query="   ", mode="vector", limit=3))
        self.assertEqual(blank.provenance[0]["status"], "empty_request")

        unconfigured = LocalRetrievalService()
        vector = unconfigured.retrieve(RetrievalRequest(query="ssh", mode="vector", limit=3))
        graph = unconfigured.retrieve(RetrievalRequest(query="ssh", mode="graph", limit=3))
        hybrid = unconfigured.retrieve(RetrievalRequest(query="ssh", mode="hybrid", limit=3))
        self.assertEqual(vector.provenance[0]["status"], "unavailable")
        self.assertEqual(graph.provenance[0]["status"], "unavailable")
        self.assertEqual(len(hybrid.provenance), 2)
        self.assertTrue(all(entry["status"] == "unavailable" for entry in hybrid.provenance))
        self.assertEqual((hybrid.passages, hybrid.graph_facts), ([], []))

        failing = LocalRetrievalService(FailingVectorIndex(), None, self.provider)
        failed = failing.retrieve(RetrievalRequest(query="ssh", mode="vector", limit=3))
        self.assertEqual(failed.passages, [])
        self.assertEqual(failed.provenance[0]["status"], "error")
        self.assertNotIn("supersecret", json.dumps(failed.provenance))

    def test_invalid_requests_raise_value_errors(self):
        with self.assertRaises(ValueError):
            self.service.retrieve(RetrievalRequest(query="ssh", mode="invalid"))
        with self.assertRaises(ValueError):
            self.service.retrieve(RetrievalRequest(query="ssh", mode="vector", limit=-1))
        with self.assertRaises(ValueError):
            self.service.retrieve(RetrievalRequest(query="ssh", mode="vector", limit=3),
                                  scopes="ssh")


if __name__ == "__main__":
    unittest.main()
