import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import ROOT, create_app
from noxalyt.knowledge import InMemoryKnowledgeGraph, build_vector_index, ingest_directory
from noxalyt.retrieval import LocalRetrievalService


class KeywordEmbeddingProvider:
    model_name = "test-keyword-embedding"
    version = "test-v1"
    dimension = 4

    def embed(self, texts):
        return [[1.0, 0.0, 0.0, 0.0] for _ in texts]


class RetrievalApiTests(unittest.TestCase):
    def test_injected_local_retrieval_flows_through_workflow_endpoint(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        data = root / "batch"
        data.mkdir()
        database = root / "cases.sqlite3"
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, data / name)
        raw = root / "data/samples/ssh/raw/login-sequence.txt"
        raw.parent.mkdir(parents=True)
        shutil.copy(ROOT / "data/samples/ssh/raw/login-sequence.txt", raw)
        alert = json.loads((data / "ssh-alerts.jsonl").read_text())

        corpus = ingest_directory(
            ROOT / "data/knowledge/sources",
            created_at="2026-12-24T00:00:00+00:00",
        )
        provider = KeywordEmbeddingProvider()
        index = build_vector_index(corpus, provider, root / "index.sqlite3")
        graph = InMemoryKnowledgeGraph()
        graph.ingest_corpus(corpus)
        service = LocalRetrievalService(index, graph, provider, max_limit=3)
        self.addCleanup(service.close)
        client = TestClient(create_app(data, database, root, retrieval_service=service))
        self.addCleanup(client.close)

        opened = client.post(f"/api/alerts/{alert['alert_id']}/case")
        self.assertEqual(opened.status_code, 201)
        case_id = opened.json()["case_id"]
        started = client.post(
            f"/api/cases/{case_id}/workflow-runs",
            json={"retrieval_mode": "hybrid", "agent_mode": "single"},
        )
        self.assertEqual(started.status_code, 201)
        result = started.json()["result"]
        self.assertTrue(result["retrieval_refs"])
        self.assertFalse(any(ref.startswith("phase-1-stub") for ref in result["retrieval_refs"]))
        self.assertEqual(result["tool_traces"][0]["passages"], 3)


if __name__ == "__main__":
    unittest.main()
