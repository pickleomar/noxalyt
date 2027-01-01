"""Embedding adapter and local SQLite/NumPy vector-index tests."""

import json
import math
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.knowledge import (
    KnowledgeValidationError,
    VectorIndex,
    VectorIndexError,
    build_corpus,
    build_vector_index,
    document_from_mapping,
    ingest_directory,
)


def metadata(**overrides):
    data = {
        "document_id": "runbook-test-ssh",
        "title": "SSH brute force runbook",
        "source_type": "runbook",
        "source_id": "test-runbooks",
        "source_version": "1",
        "retrieved_at": "2026-12-24T00:00:00+00:00",
        "review_status": "approved",
        "allowed_scopes": ["generic", "ssh"],
        "source_refs": ["internal:test/ssh"],
        "license": "Project-authored",
        "attribution": "Noxalyt project",
    }
    data.update(overrides)
    return data


def document(**overrides):
    content = overrides.pop(
        "content",
        "SSH authentication failures repeated against a host should be triaged carefully.",
    )
    doc, _ = document_from_mapping(metadata(**overrides), content)
    return doc


class KeywordEmbeddingProvider:
    """Deterministic 4-D provider for offline index tests."""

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


class BadDimensionProvider(KeywordEmbeddingProvider):
    dimension = 4

    def embed(self, texts):
        return [[1.0, 0.0] for _ in texts]


class BadCountProvider(KeywordEmbeddingProvider):
    def embed(self, texts):
        return [[1.0, 0.0, 0.0, 0.0]]


class VectorIndexTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.index_path = self.root / "knowledge" / "index.sqlite3"
        self.provider = KeywordEmbeddingProvider()
        ssh = document(
            document_id="runbook-test-ssh",
            evidence_ids=["evt-ssh-1"],
            content="SSH brute force authentication failures require triage with login evidence.",
        )
        web = document(
            document_id="runbook-test-web",
            title="Web request triage",
            allowed_scopes=["generic", "web"],
            source_refs=["internal:test/web"],
            evidence_ids=["evt-web-1"],
            content="Web application request anomalies should be reviewed using normalized audit events.",
        )
        sql = document(
            document_id="cwe-test-sql",
            title="SQL injection weakness",
            source_type="cwe",
            source_id="test-cwe",
            allowed_scopes=["generic", "web"],
            source_refs=["https://example.invalid/cwe"],
            content="SQL injection database handling must avoid storing raw query text.",
        )
        self.corpus = build_corpus(
            [ssh, web, sql],
            created_at="2026-12-24T01:00:00+00:00",
        )

    def tearDown(self):
        self.temp.cleanup()

    def test_build_persists_provenance_and_reopens(self):
        with VectorIndex(self.index_path) as index:
            self.assertFalse(index.has_index())
            meta = index.build(
                self.corpus,
                self.provider,
                built_at="2026-12-24T02:00:00+00:00",
                index_version="test-index-v1",
            )
            self.assertEqual(meta["schema_version"], "1")
            self.assertEqual(meta["index_version"], "test-index-v1")
            self.assertEqual(meta["embedding_model"], "test-keyword-embedding")
            self.assertEqual(meta["embedding_dimension"], 4)
            self.assertEqual(meta["embedding_version"], "test-v1")
            self.assertEqual(meta["document_count"], 3)
            self.assertEqual(meta["chunk_count"], len(self.corpus.chunks))
            self.assertEqual(meta["ingestion_run_id"], self.corpus.manifest.ingestion_run_id)
            self.assertEqual(
                meta["source_snapshot_sha256"],
                self.corpus.manifest.source_snapshot_sha256,
            )
            self.assertEqual(len(meta["index_checksum"]), 64)
            self.assertTrue(index.has_index())

            hits = index.search_text("ssh authentication failures", self.provider, limit=2)
            self.assertGreaterEqual(len(hits), 1)
            self.assertEqual(hits[0].document_id, "runbook-test-ssh")
            self.assertGreater(hits[0].score, 0.99)
            self.assertEqual(hits[0].source_id, "test-runbooks")
            self.assertEqual(hits[0].source_version, "1")
            self.assertEqual(hits[0].allowed_scopes, ("generic", "ssh"))
            self.assertEqual(hits[0].source_refs, ("internal:test/ssh",))
            self.assertEqual(hits[0].evidence_ids, ("evt-ssh-1",))
            self.assertEqual(len(hits[0].content_sha256), 64)
            self.assertTrue(hits[0].chunk_id.startswith("runbook-test-ssh:"))

        with VectorIndex(self.index_path) as reopened:
            self.assertTrue(reopened.has_index())
            self.assertEqual(reopened.metadata()["index_checksum"], meta["index_checksum"])
            reopened_hits = reopened.search([1.0, 0.0, 0.0, 0.0], limit=2)
            self.assertEqual([hit.document_id for hit in reopened_hits][0], "runbook-test-ssh")

    def test_scope_filtering_limit_and_no_result_are_explicit(self):
        with VectorIndex(self.index_path, max_limit=2) as index:
            self.assertEqual(index.search([1.0, 0.0, 0.0, 0.0], limit=5), [])
            index.build(self.corpus, self.provider)
            ssh_only = index.search([1.0, 0.0, 0.0, 0.0], limit=5, scopes=["ssh"])
            self.assertEqual(len(ssh_only), 1)
            self.assertEqual(ssh_only[0].document_id, "runbook-test-ssh")
            web_only = index.search([0.0, 1.0, 0.0, 0.0], limit=5, scopes=["web"])
            self.assertEqual({hit.document_id for hit in web_only},
                             {"runbook-test-web", "cwe-test-sql"})
            self.assertEqual(len(web_only), 2)  # clamped to max_limit
            self.assertEqual(index.search([1.0, 0.0, 0.0, 0.0], limit=5,
                                          scopes=["not-present"]), [])
            self.assertEqual(index.search([1.0, 0.0, 0.0, 0.0], limit=0), [])
            self.assertEqual(index.search_text("   ", self.provider), [])
            self.assertEqual(index.search_text("ssh", self.provider, limit=1, min_score=2.0), [])
            with self.assertRaises(ValueError):
                index.search([1.0, 0.0, 0.0, 0.0], limit=-1)
            with self.assertRaises(ValueError):
                index.search([1.0, 0.0, 0.0, 0.0], scopes="ssh")
            with self.assertRaises(VectorIndexError):
                index.search([1.0, 0.0, 0.0], limit=1)

    def test_ties_are_ordered_by_chunk_id(self):
        first = document(
            document_id="runbook-tie-a",
            allowed_scopes=["generic", "tie"],
            content="SSH authentication login failures repeated.",
        )
        second = document(
            document_id="runbook-tie-b",
            allowed_scopes=["generic", "tie"],
            content="SSH authentication login failures repeated.",
        )
        corpus = build_corpus([first, second], created_at="2026-12-24T01:00:00+00:00")
        with VectorIndex(self.index_path) as index:
            index.build(corpus, self.provider)
            hits = index.search([1.0, 0.0, 0.0, 0.0], limit=2)
            self.assertEqual([hit.chunk_id for hit in hits],
                             sorted(hit.chunk_id for hit in hits))
            self.assertTrue(all(math.isclose(hit.score, 1.0) for hit in hits))

    def test_rebuild_is_logically_deterministic(self):
        with VectorIndex(self.index_path) as index:
            first = index.build(
                self.corpus,
                self.provider,
                built_at="2026-12-24T02:00:00+00:00",
            )
            first_rows = index._conn.execute(
                "SELECT chunk_id, content_sha256, embedding FROM chunks ORDER BY chunk_id"
            ).fetchall()
            second = index.build(
                self.corpus,
                self.provider,
                built_at="2026-12-24T03:00:00+00:00",
            )
            second_rows = index._conn.execute(
                "SELECT chunk_id, content_sha256, embedding FROM chunks ORDER BY chunk_id"
            ).fetchall()
            self.assertEqual(first["index_checksum"], second["index_checksum"])
            self.assertEqual([tuple(row) for row in first_rows],
                             [tuple(row) for row in second_rows])
            self.assertEqual(first["embedding_bytes"], second["embedding_bytes"])

    def test_rejects_unredacted_secret_and_bad_embeddings(self):
        leaky, _ = document_from_mapping(
            metadata(document_id="runbook-leaky"),
            "SSH guidance with password: supersecret",
            apply_redaction=False,
        )
        leaky_corpus = build_corpus([leaky], created_at="2026-12-24T01:00:00+00:00")
        with VectorIndex(self.index_path) as index:
            with self.assertRaises(KnowledgeValidationError):
                index.build(leaky_corpus, self.provider)
            with self.assertRaises(VectorIndexError):
                index.build(self.corpus, BadDimensionProvider())
            with self.assertRaises(VectorIndexError):
                index.build(self.corpus, BadCountProvider())
            self.assertFalse(index.has_index())

    def test_repository_corpus_and_convenience_builder(self):
        corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        with build_vector_index(
            corpus,
            self.provider,
            self.index_path,
            built_at="2026-12-24T02:00:00+00:00",
        ) as index:
            self.assertEqual(index.metadata()["document_count"], 68)
            hits = index.search_text("SSH brute force authentication", self.provider, limit=3)
            self.assertGreaterEqual(len(hits), 1)
            self.assertTrue(all(hit.source_refs for hit in hits))
            self.assertNotIn("supersecret", " ".join(hit.text for hit in hits))


class FastEmbedIntegrationTests(unittest.TestCase):
    @unittest.skipUnless(
        os.environ.get("NOXALYT_TEST_FASTEMBED") == "1",
        "set NOXALYT_TEST_FASTEMBED=1 with the retrieval venv to run the model smoke test",
    )
    def test_real_fastembed_embeds_repository_corpus(self):
        from noxalyt.knowledge import FastEmbedEmbeddingProvider

        cache_dir = os.environ.get("NOXALYT_EMBEDDING_CACHE") or None
        provider = FastEmbedEmbeddingProvider(cache_dir=cache_dir)
        self.assertEqual(provider.model_name, "BAAI/bge-small-en-v1.5")
        self.assertEqual(provider.dimension, 384)
        corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        with tempfile.TemporaryDirectory() as directory:
            index_path = Path(directory) / "index.sqlite3"
            with build_vector_index(corpus, provider, index_path) as index:
                meta = index.metadata()
                self.assertEqual(meta["embedding_dimension"], 384)
                self.assertEqual(meta["chunk_count"], corpus.manifest.chunk_count)
                hits = index.search_text(
                    "repeated failed SSH logins followed by a successful login",
                    provider,
                    limit=3,
                )
                self.assertEqual(len(hits), 3)
                self.assertTrue(all(len(hit.source_refs) > 0 for hit in hits))
                self.assertTrue(any(hit.source_type in {"runbook", "mitre_attack"} for hit in hits))


if __name__ == "__main__":
    unittest.main()
