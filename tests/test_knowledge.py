"""Knowledge ingestion, redaction, chunking, and provenance tests."""

import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.knowledge import (
    CHUNKING_VERSION,
    KnowledgeCorpus,
    KnowledgeDocument,
    KnowledgeValidationError,
    build_corpus,
    chunk_document,
    chunk_text,
    document_from_mapping,
    ingest_directory,
    load_source_directory,
    redact_text,
    sha256_text,
    validate_document,
)


def metadata(**overrides):
    data = {
        "document_id": "runbook-test-document",
        "title": "Test runbook",
        "source_type": "runbook",
        "source_id": "test-source",
        "source_version": "1",
        "retrieved_at": "2026-12-24T00:00:00+00:00",
        "review_status": "approved",
        "allowed_scopes": ["generic", "ssh"],
        "source_refs": ["internal:test"],
        "license": "Project-authored",
        "attribution": "Noxalyt project",
    }
    data.update(overrides)
    return data


class RedactionTests(unittest.TestCase):
    def test_redacts_common_secret_forms_and_preserves_public_text(self):
        text = (
            "Public triage guidance stays visible.\n"
            "Authorization: Bearer abcdefghijklmnop\n"
            "password: supersecret\n"
            "token = 'example-token-value'\n"
            "flag{example_flag}\n"
            "AKIAABCDEFGHIJKLMNOP\n"
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789\n"
            "sk-abcdefghijklmnopqrstuv\n"
            "xoxb-1234567890-abcdefghij\n"
            "-----BEGIN PRIVATE KEY-----\nprivate\n-----END PRIVATE KEY-----"
        )
        result = redact_text(text)
        self.assertIn("Public triage guidance stays visible.", result.text)
        for secret in (
            "abcdefghijklmnop", "supersecret", "example-token-value",
            "example_flag", "AKIAABCDEFGHIJKLMNOP",
            "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
            "sk-abcdefghijklmnopqrstuv", "xoxb-1234567890-abcdefghij",
            "BEGIN PRIVATE KEY", "private",
        ):
            self.assertNotIn(secret, result.text)
        self.assertGreaterEqual(len(result.redactions), 8)
        self.assertIn("private_key", result.redactions)
        self.assertIn("authorization_header", result.redactions)
        self.assertIn("secret_assignment", result.redactions)
        self.assertIn("flag", result.redactions)

    def test_redacts_jwt(self):
        token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signaturevalue123"
        result = redact_text(f"token: {token}")
        self.assertNotIn(token, result.text)
        self.assertIn("jwt", result.redactions)


class DocumentAndChunkTests(unittest.TestCase):
    def test_document_ingests_redacts_hashes_and_validates(self):
        document, redactions = document_from_mapping(
            metadata(title="Triage password: supersecret"),
            "Observed guidance.\n\napi_key = 'sk-abcdefghijklmnop'",
        )
        self.assertEqual(redactions, 2)
        self.assertNotIn("supersecret", document.title)
        self.assertNotIn("sk-abcdefghijklmnop", document.content)
        self.assertEqual(document.content_sha256, sha256_text(document.content))
        validate_document(document)

    def test_rejects_unapproved_missing_and_malformed_metadata(self):
        with self.assertRaises(KnowledgeValidationError):
            document_from_mapping(metadata(review_status="draft"), "text")
        with self.assertRaises(KnowledgeValidationError):
            document_from_mapping(metadata(unknown="value"), "text")
        with self.assertRaises(KnowledgeValidationError):
            document_from_mapping(metadata(retrieved_at="2026-12-24T00:00:00"), "text")
        with self.assertRaises(KnowledgeValidationError):
            document_from_mapping(metadata(source_type="other"), "text")
        with self.assertRaises(KnowledgeValidationError):
            document_from_mapping(metadata(source_refs=[]), "text")
        with self.assertRaises(KnowledgeValidationError):
            document_from_mapping(metadata(), "")

        document, _ = document_from_mapping(metadata(), "valid content")
        tampered = KnowledgeDocument(
            **{**document.__dict__, "content_sha256": "0" * 64}
        )
        with self.assertRaises(KnowledgeValidationError):
            validate_document(tampered)

    def test_chunking_is_deterministic_bounded_and_provenance_preserving(self):
        content = (
            "First paragraph about authentication failures and source context. "
            "It remains short enough to illustrate triage.\n\n"
            "Second paragraph about correlating observed events with missing "
            "telemetry and explaining limitations clearly.\n\n"
            "Third paragraph about keeping hypotheses separate from observed "
            "facts and citing exact evidence identifiers."
        )
        document, _ = document_from_mapping(metadata(), content)
        first = chunk_document(document, max_chars=120)
        second = chunk_document(document, max_chars=120)
        self.assertGreater(len(first), 1)
        self.assertEqual(first, second)
        self.assertEqual([chunk.chunk_index for chunk in first], list(range(len(first))))
        for chunk in first:
            self.assertTrue(chunk.text)
            self.assertLessEqual(len(chunk.text), 120)
            self.assertEqual(chunk.document_id, document.document_id)
            self.assertEqual(chunk.source_id, document.source_id)
            self.assertEqual(chunk.source_version, document.source_version)
            self.assertEqual(chunk.source_refs, document.source_refs)
            self.assertEqual(chunk.chunking_version, CHUNKING_VERSION)
            self.assertTrue(chunk.chunk_id.startswith(f"{document.document_id}:{CHUNKING_VERSION}:"))
            self.assertEqual(chunk.content_sha256, sha256_text(chunk.text))

        changed, _ = document_from_mapping(metadata(), content + " Extra detail.")
        changed_chunks = chunk_document(changed, max_chars=120)
        self.assertNotEqual(first[-1].chunk_id, changed_chunks[-1].chunk_id)

    def test_long_sentence_split_stays_within_bound(self):
        chunks = chunk_text("A" * 250, max_chars=100)
        self.assertEqual(len(chunks), 3)
        self.assertTrue(all(len(chunk) <= 100 for chunk in chunks))
        self.assertTrue(all(chunk for chunk in chunks))
        with self.assertRaises(ValueError):
            chunk_text("text", max_chars=10)


class SourceIngestionTests(unittest.TestCase):
    def test_directory_ingestion_redacts_and_is_reproducible(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "runbook.md").write_text(
                "---\n" + json.dumps(metadata(
                    document_id="runbook-temp-ssh",
                    title="Temp SSH runbook",
                )) + "\n---\n# Temp\n\npassword: supersecret\n",
                encoding="utf-8",
            )
            (root / "records.jsonl").write_text(
                json.dumps({
                    **metadata(
                        document_id="mitre-temp-technique",
                        title="Temp technique",
                        source_type="mitre_attack",
                        source_id="mitre-attack",
                        allowed_scopes=["generic", "auth"],
                    ),
                    "content": "Reference technique content for ingestion.",
                }) + "\n",
                encoding="utf-8",
            )
            first = ingest_directory(
                root,
                created_at="2026-12-24T00:00:00+00:00",
                embedding_model="BAAI/bge-small-en-v1.5",
                embedding_dimension=384,
                embedding_version="1",
                index_version="index-v1",
            )
            second = ingest_directory(root)
            self.assertIsInstance(first, KnowledgeCorpus)
            self.assertEqual(first.manifest.document_count, 2)
            self.assertEqual(first.manifest.document_ids,
                             ("mitre-temp-technique", "runbook-temp-ssh"))
            self.assertEqual(first.manifest.redaction_count, 1)
            self.assertTrue(first.manifest.redaction_applied)
            self.assertEqual(first.manifest.embedding_dimension, 384)
            self.assertEqual(first.manifest.embedding_model, "BAAI/bge-small-en-v1.5")
            self.assertEqual(first.manifest.index_version, "index-v1")
            self.assertEqual(first.manifest.chunking_version, CHUNKING_VERSION)
            self.assertEqual(first.manifest.ingestion_run_id, second.manifest.ingestion_run_id)
            self.assertEqual(first.manifest.source_snapshot_sha256,
                             second.manifest.source_snapshot_sha256)
            self.assertNotIn("supersecret", " ".join(chunk.text for chunk in first.chunks))
            self.assertEqual(len(first.chunks), first.manifest.chunk_count)

    def test_rejects_draft_and_duplicate_documents(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "draft.jsonl").write_text(
                json.dumps({
                    **metadata(review_status="draft"),
                    "content": "Not approved.",
                }) + "\n",
                encoding="utf-8",
            )
            with self.assertRaises(KnowledgeValidationError):
                load_source_directory(root)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            record = {
                **metadata(document_id="duplicate-doc"),
                "content": "One.",
            }
            (root / "one.json").write_text(json.dumps([record, record]), encoding="utf-8")
            with self.assertRaises(KnowledgeValidationError):
                load_source_directory(root)

    def test_build_corpus_rejects_empty_and_duplicate_ids(self):
        document, _ = document_from_mapping(metadata(), "Valid content.")
        with self.assertRaises(KnowledgeValidationError):
            build_corpus([], redaction_count=0)
        with self.assertRaises(KnowledgeValidationError):
            build_corpus([document, document], redaction_count=0)

    def test_repository_sources_are_approved_and_complete(self):
        corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
            embedding_model="BAAI/bge-small-en-v1.5",
            embedding_dimension=384,
        )
        self.assertEqual(corpus.manifest.document_count, 68)
        self.assertEqual(corpus.manifest.redaction_count, 0)
        self.assertEqual(len(corpus.documents), 68)
        self.assertEqual(len(corpus.chunks), corpus.manifest.chunk_count)
        source_types = {document.source_type for document in corpus.documents}
        self.assertEqual(source_types, {
            "runbook", "mitre_attack", "cwe", "cve", "owasp", "threat_intel",
        })
        self.assertTrue(all(document.review_status == "approved" for document in corpus.documents))
        self.assertTrue(all(chunk.text.strip() for chunk in corpus.chunks))
        self.assertTrue(all(chunk.source_refs for chunk in corpus.chunks))
        self.assertEqual(corpus.manifest.embedding_dimension, 384)
        self.assertNotIn("BEGIN PRIVATE KEY", " ".join(chunk.text for chunk in corpus.chunks))


if __name__ == "__main__":
    unittest.main()
