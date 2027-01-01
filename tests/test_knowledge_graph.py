"""Knowledge graph ingestion, scoping, provenance, and safety tests."""

import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.knowledge import (
    InMemoryKnowledgeGraph,
    KnowledgeGraphError,
    KnowledgeValidationError,
    Neo4jKnowledgeGraph,
    ObservedEntity,
    ObservedRelationship,
    build_corpus,
    document_from_mapping,
    ingest_directory,
)


def metadata(**overrides):
    data = {
        "document_id": "runbook-graph-test",
        "title": "Graph test runbook",
        "source_type": "runbook",
        "source_id": "test-runbooks",
        "source_version": "1",
        "retrieved_at": "2026-12-24T00:00:00+00:00",
        "review_status": "approved",
        "allowed_scopes": ["generic", "ssh"],
        "source_refs": ["internal:test/graph"],
        "license": "Project-authored",
        "attribution": "Noxalyt project",
    }
    data.update(overrides)
    return data


class InMemoryKnowledgeGraphTests(unittest.TestCase):
    def setUp(self):
        self.corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        self.graph = InMemoryKnowledgeGraph()

    def test_reference_ingestion_query_provenance_and_scopes(self):
        counts = self.graph.ingest_corpus(self.corpus)
        self.assertEqual(counts["documents"], 68)
        self.assertEqual(counts["chunks"], self.corpus.manifest.chunk_count)
        self.assertGreaterEqual(counts["edges"], 10)
        again = self.graph.ingest_corpus(self.corpus)
        self.assertEqual(counts, again)

        ssh_facts = self.graph.query_facts(
            "SSH brute force authentication failures", scopes=["ssh"], limit=5
        )
        self.assertTrue(ssh_facts)
        self.assertTrue(all(fact.source_refs for fact in ssh_facts))
        self.assertTrue(any(fact.subject == "runbook-ssh-bruteforce-triage" for fact in ssh_facts))
        self.assertFalse(any(fact.object == "T1110" for fact in ssh_facts))
        self.assertLessEqual(len(ssh_facts), 5)

        auth_facts = self.graph.query_facts(
            "brute force authentication", scopes=["auth"], limit=5
        )
        self.assertTrue(any(fact.object == "T1110" for fact in auth_facts))

        web_facts = self.graph.query_facts("web application request", scopes=["web"], limit=5)
        self.assertTrue(web_facts)
        self.assertTrue(all("T1110" not in fact.object for fact in web_facts))
        self.assertTrue(any(fact.object == "CWE-22" or fact.object == "T1190" for fact in web_facts))

        self.assertEqual(self.graph.query_facts("path traversal", scopes=["not-a-scope"]), [])
        self.assertEqual(self.graph.query_facts("SSH", limit=0), [])
        with self.assertRaises(ValueError):
            self.graph.query_facts("SSH", limit=-1)
        with self.assertRaises(ValueError):
            self.graph.query_facts("SSH", scopes="ssh")

    def test_observed_entities_require_evidence_and_scope_by_case(self):
        self.graph.ingest_corpus(self.corpus)
        entities = [
            ObservedEntity("alert", "alert:alert-1", "SSH anomaly", ("evt-1",)),
            ObservedEntity("host", "host:web-01", "web-01", ("evt-1",)),
            ObservedEntity("user", "user:alice", "alice", ("evt-1",)),
        ]
        relationships = [
            ObservedRelationship("alert:alert-1", "observed_on", "host:web-01", ("evt-1",)),
            ObservedRelationship("alert:alert-1", "related_to", "user:alice", ("evt-1",)),
        ]
        result = self.graph.ingest_observed("case-1", entities, relationships)
        self.assertEqual(result, {"entities": 3, "relationships": 2})
        facts = self.graph.query_facts("web-01", case_id="case-1", limit=5)
        self.assertTrue(any(fact.subject == "alert:alert-1" and
                            fact.predicate == "OBSERVED_ON" and
                            fact.object == "host:web-01" for fact in facts))
        self.assertTrue(all(fact.evidence_ids == ["evt-1"] for fact in facts))
        self.assertEqual(self.graph.query_facts("web-01", case_id="case-other"), [])

        # Re-ingesting the same case is idempotent.
        self.graph.ingest_observed("case-1", entities, relationships)
        repeated = self.graph.query_facts("web-01", case_id="case-1", limit=10)
        self.assertEqual(len(facts), len(repeated))

    def test_rejects_unsafe_or_unbounded_observed_inputs(self):
        entity = ObservedEntity("host", "host:web-01", "web-01", ("evt-1",))
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed("case-1", [ObservedEntity("host", "host:x", "x", ())])
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case-1", [ObservedEntity("host", "host:x", "password: supersecret", ("evt-1",))]
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case-1", [ObservedEntity("hypothesis", "hyp:x", "guess", ("evt-1",))]
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case-1",
                [entity],
                [ObservedRelationship("host:web-01", "model_suggested", "host:web-01", ("evt-1",))],
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case-1",
                [entity],
                [ObservedRelationship("host:web-01", "related_to", "host:missing", ("evt-1",))],
            )
        with self.assertRaises(KnowledgeGraphError):
            self.graph.ingest_observed(
                "case-1",
                [entity, entity],
            )

    def test_rejects_unredacted_corpus_before_graph_ingestion(self):
        leaky, _ = document_from_mapping(
            metadata(document_id="runbook-graph-leaky"),
            "Graph guidance password: supersecret",
            apply_redaction=False,
        )
        corpus = build_corpus([leaky], created_at="2026-12-24T00:00:00+00:00")
        with self.assertRaises(KnowledgeValidationError):
            self.graph.ingest_corpus(corpus)


class Neo4jIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("NOXALYT_TEST_NEO4J_URI"),
        "set NOXALYT_TEST_NEO4J_URI/USER/PASSWORD to run the Neo4j integration test",
    )
    def test_neo4j_schema_ingestion_query_and_observed_entities(self):
        uri = os.environ["NOXALYT_TEST_NEO4J_URI"]
        user = os.environ.get("NOXALYT_TEST_NEO4J_USER", "neo4j")
        password = os.environ.get("NOXALYT_TEST_NEO4J_PASSWORD", "noxalyt-local-dev")
        corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        with Neo4jKnowledgeGraph(uri, user, password) as graph:
            graph.verify_connectivity()
            counts = graph.ingest_corpus(corpus, replace=True)
            self.assertEqual(counts["documents"], 68)
            self.assertEqual(counts["chunks"], corpus.manifest.chunk_count)
            facts = graph.query_facts(
                "SSH brute force authentication", scopes=["ssh"], limit=5
            )
            self.assertTrue(facts)
            self.assertTrue(any(fact.subject == "runbook-ssh-bruteforce-triage" for fact in facts))
            self.assertFalse(any(fact.object == "T1110" for fact in facts))
            self.assertTrue(all(fact.source_refs for fact in facts))
            auth_facts = graph.query_facts(
                "brute force authentication", scopes=["auth"], limit=5
            )
            self.assertTrue(any(fact.object == "T1110" for fact in auth_facts))
            graph.ingest_observed(
                "case-neo4j-test",
                [
                    ObservedEntity("alert", "alert:neo4j-1", "SSH anomaly", ("evt-1",)),
                    ObservedEntity("host", "host:neo4j-1", "host-1", ("evt-1",)),
                ],
                [ObservedRelationship(
                    "alert:neo4j-1", "observed_on", "host:neo4j-1", ("evt-1",)
                )],
            )
            observed = graph.query_facts("host-1", case_id="case-neo4j-test", limit=5)
            self.assertTrue(any(fact.object == "host:neo4j-1" for fact in observed))
            self.assertTrue(all(fact.evidence_ids == ["evt-1"] for fact in observed))
            graph.clear_reference_knowledge()


if __name__ == "__main__":
    unittest.main()
