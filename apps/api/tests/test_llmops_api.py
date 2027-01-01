import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.auth import LocalAuth
from apps.api.main import ROOT, create_app
from noxalyt.llmops.ingest import ingest_benchmarks
from noxalyt.state.store import SqliteStateStore


def benchmark_summary():
    return {
        "split": "enpcs-replay",
        "projection": "web-audit-v1",
        "capture_groups": ["group-a"],
        "manifest_sha256": "a" * 64,
        "labels_sha256": "b" * 64,
        "models": {
            "mist": {
                "cases": 4,
                "accuracy": 0.5,
                "coverage": 1.0,
                "failure_reasons": {"truncated_json": 1},
                "latency_s": {"median": 1.25},
                "serving_config": {"secret": "RAW_SERVING_SECRET"},
            },
        },
        "inference_settings": {"context": 4096, "output_tokens": 512},
        "serving_registry_version": "serving-registry-v1",
        "serving_configs": {
            "mist": {
                "model_alias": "mist",
                "model": "mist",
                "model_config_id": "model:mist:v1",
                "prompt_version": "case-investigation-v4",
                "prompt_template_sha256": "c" * 64,
                "serving_config_id": "serving:test:mist:case-investigation-v4",
                "serving_registry_version": "serving-registry-v1",
                "runtime_backend": "vllm",
                "settings": {"num_ctx": 4096, "num_predict": 512},
            },
        },
        "git_revision": "abc123",
        "git_worktree_dirty": True,
    }


class LLMOpsApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "batch"
        self.data.mkdir()
        self.db = self.root / "cases.sqlite3"
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, self.data / name)
        raw = self.root / "data/samples/ssh/raw/login-sequence.txt"
        raw.parent.mkdir(parents=True)
        shutil.copy(ROOT / "data/samples/ssh/raw/login-sequence.txt", raw)
        self.raw = raw
        self.alert = json.loads((self.data / "ssh-alerts.jsonl").read_text())
        self.tokens = {
            "viewer-token": {"actor": "viewer-1", "role": "viewer"},
            "analyst-token": {"actor": "analyst-1", "role": "analyst"},
            "admin-token": {"actor": "admin-1", "role": "admin"},
        }
        self.auth = LocalAuth.from_mapping(self.tokens)

    def new_client(self, *, auth=None, slm_client=None):
        client = TestClient(create_app(
            self.data, self.db, self.root, auth=auth, slm_client=slm_client,
        ))
        self.addCleanup(client.close)
        return client

    def seed_benchmark(self):
        bench = self.root / "bench" / "run-1"
        bench.mkdir(parents=True)
        (bench / "summary.json").write_text(json.dumps(benchmark_summary()), encoding="utf-8")
        (bench / "results.jsonl").write_text(
            '{"case_id":"case-1","decision":"RAW_CASE_DECISION_SHOULD_NOT_LEAK"}\n',
            encoding="utf-8",
        )
        store = SqliteStateStore(self.db)
        report = ingest_benchmarks(store, self.root / "bench")
        self.assertEqual(report["inserted"], 1)
        return report["runs"][0]["run_id"]

    def open_case(self, client, headers=None):
        response = client.post(f"/api/alerts/{self.alert['alert_id']}/case", headers=headers or {})
        self.assertEqual(response.status_code, 201)
        return response.json()["case_id"]

    def test_benchmark_read_apis_filters_pagination_and_redaction(self):
        run_id = self.seed_benchmark()
        client = self.new_client()
        listed = client.get("/api/llmops/runs")
        self.assertEqual(listed.status_code, 200)
        body = listed.json()
        self.assertEqual(body["total"], 1)
        self.assertEqual(body["items"][0]["run_id"], run_id)
        self.assertEqual(body["items"][0]["source_type"], "benchmark")
        self.assertNotIn("detail", body["items"][0])
        self.assertTrue(body["items"][0]["config_version"].startswith("cfg:"))
        self.assertEqual(body["items"][0]["metrics"]["accuracy"], 0.5)
        self.assertNotIn("RAW_SERVING_SECRET", listed.text)

        filtered = client.get("/api/llmops/runs", params={
            "source_type": "benchmark", "dataset": "enpcs-replay:web-audit-v1",
            "model": "mist", "status": "completed", "limit": 1, "offset": 0,
        })
        self.assertEqual(filtered.status_code, 200)
        self.assertEqual(filtered.json()["total"], 1)
        self.assertEqual(client.get("/api/llmops/runs", params={"dataset": "wrong"}).json()["total"], 0)
        self.assertEqual(client.get("/api/llmops/runs", params={"limit": 0}).status_code, 422)
        self.assertEqual(client.get("/api/llmops/runs", params={"source_type": "bogus"}).status_code, 422)

        detail = client.get(f"/api/llmops/runs/{run_id}")
        self.assertEqual(detail.status_code, 200)
        payload = detail.json()
        self.assertEqual(payload["run"]["run_id"], run_id)
        self.assertEqual(payload["config"]["config_version"], payload["run"]["config_version"])
        self.assertEqual(payload["details"]["artifact"]["summary_path"], "run-1/summary.json")
        self.assertEqual(payload["details"]["artifact"]["results_path"], "run-1/results.jsonl")
        self.assertNotIn("RAW_CASE_DECISION_SHOULD_NOT_LEAK", detail.text)
        self.assertNotIn("RAW_SERVING_SECRET", detail.text)
        self.assertEqual(
            [event["event_type"] for event in payload["audit_events"]],
            ["llmops.run.ingested"],
        )
        self.assertEqual(client.get("/api/llmops/runs/missing").status_code, 404)

        versions = client.get("/api/llmops/config-versions").json()
        self.assertEqual(versions["total"], 1)
        self.assertEqual(versions["items"][0]["config_version"], payload["run"]["config_version"])
        version_detail = client.get(f"/api/llmops/config-versions/{payload['run']['config_version']}")
        self.assertEqual(version_detail.status_code, 200)
        self.assertEqual(version_detail.json()["config"]["prompt_version"], "case-investigation-v4")
        self.assertEqual(client.get("/api/llmops/config-versions/cfg:missing").status_code, 404)

        audit = client.get("/api/audit-events", params={"event_type": "llmops.run.ingested"})
        self.assertEqual(audit.status_code, 200)
        self.assertEqual(audit.json()["total"], 1)
        self.assertEqual(audit.json()["items"][0]["run_id"], run_id)
        self.assertEqual(client.get("/api/audit-events", params={"run_id": "missing"}).json()["total"], 0)
        paged = client.get("/api/audit-events", params={"limit": 1, "offset": 0}).json()
        self.assertEqual((paged["limit"], paged["offset"], paged["total"]), (1, 0, 1))
        self.assertEqual(client.get("/api/audit-events", params={"limit": 500}).status_code, 422)

    def test_workflow_run_is_registered_and_detail_projects_context_proposals_and_receipts(self):
        client = self.new_client()
        case_id = self.open_case(client)
        started = client.post(
            f"/api/cases/{case_id}/workflow-runs", json={"retrieval_mode": "none"}
        )
        self.assertEqual(started.status_code, 201)
        workflow_run_id = started.json()["run_id"]
        proposal_id = started.json()["result"]["proposed_actions"][0]["proposal_id"]

        listed = client.get("/api/llmops/runs", params={"source_type": "workflow"}).json()
        self.assertEqual(listed["total"], 1)
        self.assertEqual(listed["items"][0]["run_id"], workflow_run_id)
        self.assertEqual(listed["items"][0]["source_ref"], case_id)
        self.assertEqual(listed["items"][0]["metrics"]["proposed_actions"], 1)

        detail = client.get(f"/api/llmops/runs/{workflow_run_id}")
        self.assertEqual(detail.status_code, 200)
        body = detail.json()
        self.assertEqual(body["details"]["workflow"]["status"], "completed")
        self.assertIn("tool_traces", body["details"]["workflow"])
        self.assertIn("retrieval_provenance", body["details"]["workflow"])
        self.assertEqual(len(body["details"]["proposals"]), 1)
        self.assertEqual(body["details"]["proposals"][0]["proposal"]["proposal_id"], proposal_id)
        self.assertEqual(body["details"]["proposals"][0]["approvals"], [])
        self.assertEqual(body["details"]["proposals"][0]["receipts"], [])
        self.assertEqual(
            [event["event_type"] for event in body["audit_events"]],
            ["workflow.completed", "proposal.created"],
        )
        self.assertNotIn("Accepted password", detail.text)

        approved = client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "approved", "actor": "analyst-1"},
        )
        self.assertEqual(approved.status_code, 200)
        executed = client.post(f"/api/proposals/{proposal_id}/execute")
        self.assertEqual(executed.status_code, 200)
        after = client.get(f"/api/llmops/runs/{workflow_run_id}").json()
        proposal = after["details"]["proposals"][0]
        self.assertEqual(proposal["approvals"][0]["decision"], "approved")
        self.assertEqual(proposal["receipts"][0]["status"], "succeeded")
        self.assertEqual(proposal["receipts"][0]["verification_refs"], ["sandbox:noop"])
        self.assertEqual(
            [event["event_type"] for event in after["audit_events"]],
            ["workflow.completed", "proposal.created", "proposal.approved", "execution.succeeded"],
        )

    def test_slm_investigation_is_registered_with_safe_decision_and_audit(self):
        from noxalyt.slm.investigate import validate_decision

        class FakeClient:
            def investigate(self, model, packet):
                event = packet["events"][0]
                decision = validate_decision({
                    "verdict": "review", "risk": "medium",
                    "limitations": ["Identity is unverified."],
                    "claims": [{"kind": event["kind"], "text": "Observed a login failure.",
                                "evidence_ids": [event["evidence_id"]]}],
                }, packet)
                return {"decision": decision, "metrics": {
                    "model": model, "source": "test", "elapsed_s": 0,
                }}

        client = self.new_client(slm_client=FakeClient())
        case_id = self.open_case(client)
        started = client.post(f"/api/cases/{case_id}/slm-investigations")
        self.assertEqual(started.status_code, 202)
        job_id = started.json()["run_id"]
        runs = client.get("/api/llmops/runs", params={"source_type": "slm_investigation"})
        self.assertEqual(runs.status_code, 200)
        self.assertEqual(runs.json()["total"], 1)
        self.assertEqual(runs.json()["items"][0]["run_id"], job_id)
        self.assertEqual(runs.json()["items"][0]["status"], "completed")
        detail = client.get(f"/api/llmops/runs/{job_id}").json()
        self.assertEqual(detail["details"]["decision"]["verdict"], "review")
        self.assertEqual(
            [event["event_type"] for event in detail["audit_events"]],
            ["slm.started", "slm.completed"],
        )

    def test_llmops_reads_require_viewer_authentication_when_enabled(self):
        run_id = self.seed_benchmark()
        client = self.new_client(auth=self.auth)
        viewer = {"Authorization": "Bearer viewer-token"}
        analyst = {"Authorization": "Bearer analyst-token"}
        admin = {"Authorization": "Bearer admin-token"}
        for path in ("/api/llmops/runs", f"/api/llmops/runs/{run_id}",
                     "/api/llmops/config-versions", "/api/audit-events"):
            self.assertEqual(client.get(path).status_code, 401)
            self.assertEqual(client.get(path, headers={"Authorization": "Bearer invalid"}).status_code, 401)
            self.assertEqual(client.get(path, headers=viewer).status_code, 200)
            self.assertEqual(client.get(path, headers=analyst).status_code, 200)
            self.assertEqual(client.get(path, headers=admin).status_code, 200)
        self.assertEqual(client.post("/api/llmops/runs", headers=viewer).status_code, 405)


if __name__ == "__main__":
    unittest.main()
