import json
import shutil
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from apps.api.main import ROOT, create_app


class FoundationApiTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.data = self.root / "batch"
        self.data.mkdir()
        self.db = self.root / "cases.sqlite3"
        for name in ("ssh-alerts.jsonl", "ssh-investigations.jsonl", "ssh-evidence.json"):
            shutil.copy(ROOT / "data/samples/ssh/normalized" / name, self.data / name)
        self.raw = self.root / "data/samples/ssh/raw/login-sequence.txt"
        self.raw.parent.mkdir(parents=True)
        shutil.copy(ROOT / self.raw.relative_to(self.root), self.raw)
        self.alert = json.loads((self.data / "ssh-alerts.jsonl").read_text())
        self.client = self.new_client()

    def new_client(self):
        client = TestClient(create_app(self.data, self.db, self.root))
        self.addCleanup(client.close)
        return client

    def open_case(self):
        response = self.client.post(f"/api/alerts/{self.alert['alert_id']}/case")
        self.assertEqual(response.status_code, 201)
        return response.json()["case_id"]

    def test_walking_skeleton_approval_execution_audit_and_reload(self):
        case_id = self.open_case()
        endpoint = f"/api/cases/{case_id}/workflow-runs"
        started = self.client.post(endpoint, json={"retrieval_mode": "hybrid", "agent_mode": "single"})
        self.assertEqual(started.status_code, 201)
        body = started.json()
        self.assertEqual(body["status"], "completed")
        self.assertEqual(body["config"]["model"], "stub")
        self.assertEqual(body["config"]["retrieval_mode"], "hybrid")
        result = body["result"]
        self.assertEqual(result["case_id"], case_id)
        self.assertEqual(result["evidence_ids"], self.alert["evidence_ids"])
        self.assertEqual(result["retrieval_refs"], [
            "phase-1-stub-passage", f"{case_id}:has_stub_context:phase-1-stub"
        ])
        self.assertEqual(len(result["proposed_actions"]), 1)
        proposal_id = result["proposed_actions"][0]["proposal_id"]
        run_id = body["run_id"]

        listed = self.client.get(endpoint).json()["items"]
        self.assertEqual([item["run_id"] for item in listed], [run_id])
        self.assertEqual(self.client.get(f"/api/workflow-runs/{run_id}").json()["run_id"], run_id)
        self.assertEqual(len(self.client.get(f"/api/cases/{case_id}/proposals").json()["items"]), 1)
        proposal_before = self.client.get(f"/api/proposals/{proposal_id}").json()
        self.assertEqual(proposal_before["proposal"]["status"], "proposed")
        self.assertEqual(proposal_before["approvals"], [])
        self.assertEqual(proposal_before["receipts"], [])

        proposal_hash = proposal_before["proposal"]["proposal_sha256"]
        self.assertEqual(len(proposal_hash), 64)
        self.assertTrue(proposal_before["proposal"]["proposal_hash_valid"])

        decision = self.client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "approved", "actor": "analyst-1", "reason": "Reviewed stub flow."},
        )
        self.assertEqual(decision.status_code, 200)
        decided = decision.json()
        self.assertEqual(decided["decision"]["decision"], "approved")
        self.assertEqual(decided["decision"]["proposal_sha256"], proposal_hash)
        self.assertEqual(decided["proposal"]["status"], "approved")
        self.assertIsNone(decided["receipt"])
        self.assertEqual(self.client.get(f"/api/proposals/{proposal_id}").json()["receipts"], [])

        duplicate = self.client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "rejected", "actor": "analyst-1"},
        )
        self.assertEqual(duplicate.status_code, 409)

        executed = self.client.post(f"/api/proposals/{proposal_id}/execute")
        self.assertEqual(executed.status_code, 200)
        body = executed.json()
        self.assertFalse(body["idempotent"])
        self.assertEqual(body["proposal"]["status"], "executed")
        self.assertEqual(body["receipt"]["status"], "succeeded")
        self.assertEqual(body["receipt"]["verification_refs"], ["sandbox:noop"])
        self.assertEqual(body["receipt"]["proposal_sha256"], proposal_hash)
        self.assertEqual(body["receipt"]["idempotency_key"], f"{proposal_id}:{proposal_hash}")
        replay = self.client.post(f"/api/proposals/{proposal_id}/execute")
        self.assertEqual(replay.status_code, 200)
        self.assertTrue(replay.json()["idempotent"])
        self.assertEqual(replay.json()["receipt"], body["receipt"])
        receipts = self.client.get(f"/api/proposals/{proposal_id}/receipts").json()["items"]
        self.assertEqual(len(receipts), 1)
        self.assertEqual(receipts[0]["idempotency_key"], f"{proposal_id}:{proposal_hash}")

        events = self.client.get(f"/api/cases/{case_id}/audit-events").json()["items"]
        self.assertEqual([event["event_type"] for event in events], [
            "workflow.completed", "proposal.created", "proposal.approved", "execution.succeeded"
        ])
        self.assertTrue(all(event["case_id"] == case_id for event in events))

        reopened = self.new_client()
        reloaded = reopened.get(f"/api/proposals/{proposal_id}").json()
        self.assertEqual(reloaded["proposal"]["status"], "executed")
        self.assertEqual(reloaded["approvals"][0]["actor"], "analyst-1")
        self.assertEqual(reloaded["receipts"][0]["status"], "succeeded")
        self.assertEqual(
            [event["event_type"] for event in
             reopened.get(f"/api/cases/{case_id}/audit-events").json()["items"]],
            [event["event_type"] for event in events],
        )

    def test_rejection_records_decision_without_receipt_or_execution(self):
        case_id = self.open_case()
        started = self.client.post(
            f"/api/cases/{case_id}/workflow-runs", json={"retrieval_mode": "none"}
        )
        self.assertEqual(started.status_code, 201)
        proposal = started.json()["result"]["proposed_actions"][0]
        proposal_id = proposal["proposal_id"]

        decision = self.client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "rejected", "actor": "analyst-1", "reason": "Not needed in stub."},
        )
        self.assertEqual(decision.status_code, 200)
        body = decision.json()
        self.assertIsNone(body["receipt"])
        self.assertEqual(body["proposal"]["status"], "rejected")
        detail = self.client.get(f"/api/proposals/{proposal_id}").json()
        self.assertEqual(detail["approvals"][0]["decision"], "rejected")
        self.assertEqual(detail["receipts"], [])
        event_types = [
            event["event_type"]
            for event in self.client.get(f"/api/cases/{case_id}/audit-events").json()["items"]
        ]
        self.assertEqual(event_types, [
            "workflow.completed", "proposal.created", "proposal.rejected"
        ])

    def test_foundation_validation_and_missing_resources(self):
        self.assertEqual(self.client.post(
            "/api/cases/missing/workflow-runs", json={}
        ).status_code, 404)
        case_id = self.open_case()
        endpoint = f"/api/cases/{case_id}/workflow-runs"
        self.assertEqual(self.client.post(endpoint, json={"retrieval_mode": "bogus"}).status_code, 422)
        self.assertEqual(self.client.post(endpoint, json={"unknown": 1}).status_code, 422)
        self.assertEqual(self.client.post("/api/proposals/missing/decision", json={
            "decision": "approved", "actor": "analyst-1"
        }).status_code, 404)
        started = self.client.post(endpoint, json={"retrieval_mode": "none"}).json()
        proposal_id = started["result"]["proposed_actions"][0]["proposal_id"]
        self.assertEqual(self.client.post(f"/api/proposals/{proposal_id}/decision", json={
            "decision": "maybe", "actor": "analyst-1"
        }).status_code, 422)
        self.assertEqual(self.client.post(f"/api/proposals/{proposal_id}/decision", json={
            "decision": "approved", "actor": ""
        }).status_code, 422)
        self.assertEqual(self.client.post(f"/api/proposals/{proposal_id}/decision", json={
            "decision": "approved", "actor": "analyst-1", "extra": True
        }).status_code, 422)


if __name__ == "__main__":
    unittest.main()
