import json
import os
from unittest.mock import patch
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import ROOT, create_app
from noxalyt.agents.runner import StatefulWorkflowRunner
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SqliteStateStore


class StatefulWorkflowApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "batch"
        self.data.mkdir()
        self.db = self.root / "cases.sqlite3"
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, self.data / name)
        self.alert = json.loads((self.data / "ssh-alerts.jsonl").read_text())
        self.store = SqliteStateStore(self.db)
        runner = StatefulWorkflowRunner(self.store, stop_after_node="rag")
        self.client = TestClient(create_app(
            self.data, self.db, self.root,
            state_store=self.store,
            retrieval_service=FakeRetrievalService(),
            workflow_runner=runner,
        ))
        self.addCleanup(self.client.close)

    def open_case(self):
        response = self.client.post(f"/api/alerts/{self.alert['alert_id']}/case")
        self.assertEqual(response.status_code, 201)
        return response.json()["case_id"]

    def test_pause_resume_through_api_with_checkpoints_and_audit(self):
        case_id = self.open_case()
        started = self.client.post(
            f"/api/cases/{case_id}/workflow-runs",
            json={"retrieval_mode": "hybrid", "agent_mode": "multi"},
        )
        self.assertEqual(started.status_code, 201)
        body = started.json()
        self.assertEqual(body["status"], "paused")
        self.assertEqual([item["node"] for item in body["result"]["checkpoints"]],
                         ["triage", "investigation", "rag"])
        run_id = body["run_id"]

        checkpoints = self.client.get(f"/api/workflow-runs/{run_id}/checkpoints")
        self.assertEqual(checkpoints.status_code, 200)
        self.assertEqual([item["node"] for item in checkpoints.json()["items"]],
                         ["triage", "investigation", "rag"])
        run = self.client.get(f"/api/workflow-runs/{run_id}").json()
        self.assertEqual(run["status"], "paused")
        events = self.client.get(f"/api/cases/{case_id}/audit-events").json()["items"]
        self.assertEqual([event["event_type"] for event in events], ["workflow.paused"])

        resumed = self.client.post(f"/api/workflow-runs/{run_id}/resume")
        self.assertEqual(resumed.status_code, 200)
        resumed_body = resumed.json()
        self.assertEqual(resumed_body["status"], "completed")
        self.assertEqual([item["node"] for item in resumed_body["result"]["checkpoints"]],
                         ["triage", "investigation", "rag", "knowledge_graph",
                          "threat_intelligence", "response"])
        self.assertTrue(resumed_body["result"]["findings"])
        self.assertEqual(
            resumed_body["result"]["retrieval_refs"],
            ["phase-1-stub-passage", f"{case_id}:has_stub_context:phase-1-stub"],
        )

        final_run = self.client.get(f"/api/workflow-runs/{run_id}").json()
        self.assertEqual(final_run["status"], "completed")
        final_checkpoints = self.client.get(
            f"/api/workflow-runs/{run_id}/checkpoints"
        ).json()["items"]
        self.assertEqual(len(final_checkpoints), 6)
        events = self.client.get(f"/api/cases/{case_id}/audit-events").json()["items"]
        self.assertEqual([event["event_type"] for event in events], [
            "workflow.paused", "workflow.resumed", "workflow.completed",
        ])
        # Checked-in state must not include raw evidence references or payload text.
        latest = self.store.get_latest_checkpoint(run_id)
        self.assertNotIn("raw_refs", json.dumps(latest["state"]))
        self.assertNotIn(self.alert["source_ip"], json.dumps(latest["state"]))

        duplicate = self.client.post(f"/api/workflow-runs/{run_id}/resume")
        self.assertEqual(duplicate.status_code, 409)

    def test_explicit_serving_profile_and_config_mismatch(self):
        path = ROOT / "experiments/inference/profiles/fake.json"
        with patch.dict(os.environ, {"NOXALYT_SERVING_PROFILE": str(path)}):
            app = create_app(self.data, self.db, ROOT, state_store=self.store)
        case = self.open_case()
        url = f"/api/cases/{case}/workflow-runs"
        with TestClient(app) as client:
            self.assertEqual(client.post(url, json={"model": "phi"}).status_code, 422)
            response = client.post(url, json={"retrieval_mode": "none"})
            self.assertEqual(response.status_code, 201)
            body = response.json()
            self.assertIn("serving:fake:mist:", body["config"]["serving_config_id"])
            self.assertEqual(body["status"], "completed")
            traces = body["result"]["tool_traces"]
            self.assertTrue(any(t.get("provider") == "fake" for t in traces))
            proposals = body["result"]["proposed_actions"]
            self.assertEqual(len(proposals), 1)
            self.assertEqual(proposals[0]["action_type"], "sandbox_noop")
            self.assertEqual(proposals[0]["target"], "stub-sandbox")
            self.assertEqual(proposals[0]["status"], "proposed")
            proposal_id = proposals[0]["proposal_id"]
            approved = client.post(
                f"/api/proposals/{proposal_id}/decision",
                json={"decision": "approved", "reason": "test approval", "actor": "tester"},
            )
            self.assertEqual(approved.status_code, 200)
            executed = client.post(f"/api/proposals/{proposal_id}/execute", json={})
            self.assertEqual(executed.status_code, 200)
            self.assertEqual(executed.json()["receipt"]["status"], "succeeded")

    def test_missing_workflow_resources_return_404(self):
        self.assertEqual(
            self.client.post("/api/workflow-runs/missing/resume").status_code, 404
        )
        self.assertEqual(
            self.client.get("/api/workflow-runs/missing/checkpoints").status_code, 404
        )

    def test_fake_runner_exposes_no_resume_but_keeps_completed_flow(self):
        client = TestClient(create_app(self.data, self.root / "fake.sqlite3", self.root))
        self.addCleanup(client.close)
        case_id = client.post(
            f"/api/alerts/{self.alert['alert_id']}/case"
        ).json()["case_id"]
        started = client.post(
            f"/api/cases/{case_id}/workflow-runs", json={"retrieval_mode": "none"}
        )
        self.assertEqual(started.status_code, 201)
        run_id = started.json()["run_id"]
        self.assertEqual(
            client.post(f"/api/workflow-runs/{run_id}/resume").status_code, 409
        )


if __name__ == "__main__":
    unittest.main()
