from contextlib import closing
import json
import shutil
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Lock

from fastapi.testclient import TestClient

from apps.api.auth import LocalAuth
from apps.api.main import ROOT, create_app
from noxalyt.contracts import ActionProposal
from noxalyt.response.fake import AllowListedSandboxExecutor
from noxalyt.response.policy import proposal_sha256
from noxalyt.state.store import SqliteStateStore


class CountingExecutor:
    def __init__(self):
        self.inner = AllowListedSandboxExecutor()
        self.calls = 0
        self.lock = Lock()

    def execute(self, proposal, decision):
        with self.lock:
            self.calls += 1
        return self.inner.execute(proposal, decision)


class FailingExecutor:
    def __init__(self):
        self.calls = 0

    def execute(self, proposal, decision):
        self.calls += 1
        raise RuntimeError("provider secret detail")


class ControlledResponseApiTests(unittest.TestCase):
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
        self.tokens = mapping = {
            "viewer-token": {"actor": "viewer-1", "role": "viewer"},
            "analyst-token": {"actor": "analyst-1", "role": "analyst"},
            "admin-token": {"actor": "admin-1", "role": "admin"},
        }
        self.auth = LocalAuth.from_mapping(mapping)

    def new_client(self, *, auth=None, sandbox_executor=None):
        client = TestClient(create_app(
            self.data, self.db, self.root, auth=auth, sandbox_executor=sandbox_executor
        ))
        self.addCleanup(client.close)
        return client

    def open_case(self, client, headers=None):
        response = client.post(f"/api/alerts/{self.alert['alert_id']}/case", headers=headers or {})
        self.assertEqual(response.status_code, 201)
        return response.json()["case_id"]

    def start_proposal(self, client, case_id, headers=None):
        response = client.post(
            f"/api/cases/{case_id}/workflow-runs",
            json={"retrieval_mode": "none"},
            headers=headers or {},
        )
        self.assertEqual(response.status_code, 201)
        return response.json()["result"]["proposed_actions"][0]["proposal_id"]

    def approve(self, client, proposal_id, *, headers=None, actor="analyst-1"):
        payload = {"decision": "approved", "reason": "Reviewed."}
        if actor is not None:
            payload["actor"] = actor
        return client.post(
            f"/api/proposals/{proposal_id}/decision", json=payload, headers=headers or {}
        )

    def test_execution_is_separate_idempotent_and_at_most_once(self):
        executor = CountingExecutor()
        client = self.new_client(sandbox_executor=executor)
        before = self.open_case(client)
        proposal_id = self.start_proposal(client, before)
        self.assertEqual(client.post(f"/api/proposals/{proposal_id}/execute").status_code, 409)

        approved = self.approve(client, proposal_id)
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["proposal"]["status"], "approved")
        self.assertIsNone(approved.json()["receipt"])
        self.assertEqual(executor.calls, 0)

        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(
                lambda _: client.post(f"/api/proposals/{proposal_id}/execute"), range(4)
            ))
        self.assertTrue(all(response.status_code == 200 for response in responses))
        self.assertEqual(executor.calls, 1)
        bodies = [response.json() for response in responses]
        self.assertEqual(sum(not body["idempotent"] for body in bodies), 1)
        self.assertEqual(sum(body["idempotent"] for body in bodies), 3)
        self.assertTrue(all(
            body["receipt"]["idempotency_key"] == bodies[0]["receipt"]["idempotency_key"]
            for body in bodies
        ))
        receipts = client.get(f"/api/proposals/{proposal_id}/receipts").json()["items"]
        self.assertEqual(len(receipts), 1)
        events = [
            event["event_type"]
            for event in client.get(f"/api/cases/{before}/audit-events").json()["items"]
        ]
        self.assertEqual(events.count("execution.succeeded"), 1)
        self.assertIn("proposal.approved", events)

    def test_modified_or_tampered_proposal_cannot_execute(self):
        client = self.new_client()
        store = SqliteStateStore(self.db)
        case_id = self.open_case(client)

        proposal_id = self.start_proposal(client, case_id)
        self.assertEqual(self.approve(client, proposal_id).status_code, 200)
        current = client.get(f"/api/proposals/{proposal_id}").json()["proposal"]
        store.revise_proposal(proposal_id, ActionProposal(
            proposal_id=proposal_id, case_id=case_id, action_type="sandbox_noop",
            target="stub-sandbox", parameters=current["parameters"],
            evidence_ids=current["evidence_ids"], rationale="Revised after approval.",
            risk="low",
        ))
        failed = client.post(f"/api/proposals/{proposal_id}/execute")
        self.assertEqual(failed.status_code, 409)
        self.assertEqual(client.get(f"/api/proposals/{proposal_id}").json()["receipts"], [])

        tampered_id = self.start_proposal(client, case_id)
        self.assertEqual(self.approve(client, tampered_id).status_code, 200)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "UPDATE action_proposals SET parameters_json = ? WHERE proposal_id = ?",
                (json.dumps({"mode": "tampered"}), tampered_id),
            )
        tampered = client.post(f"/api/proposals/{tampered_id}/execute")
        self.assertEqual(tampered.status_code, 409)
        detail = client.get(f"/api/proposals/{tampered_id}").json()
        self.assertFalse(detail["proposal"]["proposal_hash_valid"])
        self.assertEqual(detail["receipts"], [])

        stale_id = self.start_proposal(client, case_id)
        self.assertEqual(self.approve(client, stale_id).status_code, 200)
        stale = client.get(f"/api/proposals/{stale_id}").json()["proposal"]
        changed = ActionProposal(
            proposal_id=stale_id, case_id=case_id, action_type="sandbox_noop",
            target="stub-sandbox", parameters={"case_id": case_id, "mode": "new-mode"},
            evidence_ids=stale["evidence_ids"], rationale=stale["rationale"], risk="low",
        )
        new_hash = proposal_sha256(changed)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                """UPDATE action_proposals
                   SET parameters_json = ?, proposal_sha256 = ? WHERE proposal_id = ?""",
                (json.dumps(changed.parameters), new_hash, stale_id),
            )
        conflict = client.post(f"/api/proposals/{stale_id}/execute")
        self.assertEqual(conflict.status_code, 409)
        self.assertIn("Approval does not match", conflict.json()["detail"])
        self.assertEqual(
            client.get(f"/api/proposals/{stale_id}").json()["receipts"], []
        )

    def test_out_of_scope_actions_and_targets_cannot_be_approved(self):
        client = self.new_client()
        store = SqliteStateStore(self.db)
        case_id = self.open_case(client)

        for action_type, target, parameters in (
            ("shell", "stub-sandbox", {"case_id": case_id, "command": "whoami"}),
            ("sandbox_noop", "real-lab-host", {"case_id": case_id}),
            ("sandbox_noop", "stub-sandbox", {"case_id": case_id, "extra": "value"}),
        ):
            with self.subTest(action_type=action_type, target=target):
                proposal_id = self.start_proposal(client, case_id)
                current = client.get(f"/api/proposals/{proposal_id}").json()["proposal"]
                store.revise_proposal(proposal_id, ActionProposal(
                    proposal_id=proposal_id, case_id=case_id, action_type=action_type,
                    target=target, parameters=parameters,
                    evidence_ids=current["evidence_ids"], rationale="Synthetic invalid action.",
                    risk="high",
                ))
                denied = self.approve(client, proposal_id)
                self.assertEqual(denied.status_code, 422)
                self.assertEqual(
                    client.get(f"/api/proposals/{proposal_id}").json()["proposal"]["status"],
                    "proposed",
                )
                rejected = client.post(
                    f"/api/proposals/{proposal_id}/decision",
                    json={"decision": "rejected", "actor": "analyst-1"},
                )
                self.assertEqual(rejected.status_code, 200)
                self.assertEqual(rejected.json()["proposal"]["status"], "rejected")
                self.assertEqual(
                    client.post(f"/api/proposals/{proposal_id}/execute").status_code, 409
                )

    def test_failed_execution_is_recorded_and_retry_is_idempotent(self):
        executor = FailingExecutor()
        client = self.new_client(sandbox_executor=executor)
        case_id = self.open_case(client)
        proposal_id = self.start_proposal(client, case_id)
        self.assertEqual(self.approve(client, proposal_id).status_code, 200)
        failed = client.post(f"/api/proposals/{proposal_id}/execute")
        self.assertEqual(failed.status_code, 200)
        body = failed.json()
        self.assertFalse(body["idempotent"])
        self.assertEqual(body["proposal"]["status"], "failed")
        self.assertEqual(body["receipt"]["status"], "failed")
        self.assertEqual(body["receipt"]["verification_refs"], [])
        self.assertNotIn("provider secret detail", body["receipt"]["outcome"])
        self.assertIn("RuntimeError", body["receipt"]["outcome"])
        self.assertEqual(executor.calls, 1)

        retry = client.post(f"/api/proposals/{proposal_id}/execute")
        self.assertEqual(retry.status_code, 200)
        self.assertTrue(retry.json()["idempotent"])
        self.assertEqual(retry.json()["receipt"], body["receipt"])
        self.assertEqual(executor.calls, 1)
        detail = client.get(f"/api/proposals/{proposal_id}").json()
        self.assertEqual(len(detail["receipts"]), 1)
        events = [
            event["event_type"]
            for event in client.get(f"/api/cases/{case_id}/audit-events").json()["items"]
        ]
        self.assertIn("execution.failed", events)
        self.assertNotIn("execution.succeeded", events)

    def test_auth_roles_actor_derivation_and_execute_permission(self):
        client = self.new_client(auth=self.auth)
        viewer = {"Authorization": "Bearer viewer-token"}
        analyst = {"Authorization": "Bearer analyst-token"}
        admin = {"Authorization": "Bearer admin-token"}

        self.assertEqual(client.get("/api/status").status_code, 401)
        self.assertEqual(client.get(
            "/api/status", headers={"Authorization": "Bearer invalid"}
        ).status_code, 401)
        self.assertEqual(client.get("/api/status", headers=viewer).status_code, 200)
        self.assertEqual(client.post(
            f"/api/alerts/{self.alert['alert_id']}/case", headers=viewer
        ).status_code, 403)

        case_id = self.open_case(client, analyst)
        proposal_id = self.start_proposal(client, case_id, analyst)
        self.assertEqual(client.get(
            f"/api/cases/{case_id}/proposals", headers=viewer
        ).status_code, 200)
        self.assertEqual(client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "approved"}, headers=viewer,
        ).status_code, 403)
        spoofed = client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "approved", "actor": "spoofed-analyst"}, headers=analyst,
        )
        self.assertEqual(spoofed.status_code, 422)
        approved = client.post(
            f"/api/proposals/{proposal_id}/decision",
            json={"decision": "approved", "reason": "Authenticated review."},
            headers=analyst,
        )
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["decision"]["actor"], "analyst-1")
        self.assertEqual(approved.json()["proposal"]["status"], "approved")
        self.assertEqual(client.post(
            f"/api/proposals/{proposal_id}/execute", headers=analyst
        ).status_code, 403)
        executed = client.post(f"/api/proposals/{proposal_id}/execute", headers=admin)
        self.assertEqual(executed.status_code, 200)
        self.assertEqual(executed.json()["proposal"]["status"], "executed")
        self.assertEqual(client.get(
            f"/api/proposals/{proposal_id}/receipts", headers=viewer
        ).status_code, 200)


if __name__ == "__main__":
    unittest.main()
