"""Contract, stub, and SQLite state-store tests for Phase 1."""

import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.agents.fake import FakeWorkflowRunner
from noxalyt.contracts import (
    ActionProposal,
    ApprovalDecision,
    AuditEvent,
    ExecutionReceipt,
    RetrievalRequest,
    WorkflowConfig,
)
from noxalyt.response.fake import FakeApprovalGate, FakeSandboxExecutor
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SCHEMA_VERSION, SqliteStateStore


class ContractAndStubTests(unittest.TestCase):
    def setUp(self):
        self.retrieval = FakeRetrievalService()
        self.config = WorkflowConfig(
            model="stub",
            prompt_version="phase-1-stub",
            retrieval_mode="hybrid",
            agent_mode="single",
        )
        self.case = {"alert": {"evidence_ids": ["evt-1", "evt-2"]}}

    def test_contracts_keep_shared_shape(self):
        proposal = ActionProposal(
            proposal_id="prop-1", case_id="case-1", action_type="sandbox_noop",
            target="stub-sandbox", parameters={"mode": "test"}, evidence_ids=["evt-1"],
            rationale="test", risk="low",
        )
        self.assertEqual(proposal.status, "proposed")
        self.assertEqual(RetrievalRequest(query="q").mode, "hybrid")
        self.assertEqual(RetrievalRequest(query="q").limit, 5)
        self.assertEqual(WorkflowConfig("stub", "v", "none", "single").serving_config_id, None)

    def test_fake_retrieval_supports_all_four_modes(self):
        none = self.retrieval.retrieve(RetrievalRequest("case", case_id="case-1", mode="none"))
        vector = self.retrieval.retrieve(RetrievalRequest("case", case_id="case-1", mode="vector"))
        graph = self.retrieval.retrieve(RetrievalRequest("case", case_id="case-1", mode="graph"))
        hybrid = self.retrieval.retrieve(RetrievalRequest("case", case_id="case-1", mode="hybrid"))
        self.assertEqual((none.passages, none.graph_facts), ([], []))
        self.assertEqual((len(vector.passages), len(vector.graph_facts)), (1, 0))
        self.assertEqual((len(graph.passages), len(graph.graph_facts)), (0, 1))
        self.assertEqual((len(hybrid.passages), len(hybrid.graph_facts)), (1, 1))
        self.assertEqual(hybrid.provenance[0]["backend"], "phase-1-stub")
        with self.assertRaises(ValueError):
            self.retrieval.retrieve(RetrievalRequest("case", mode="invalid"))
        with self.assertRaises(ValueError):
            self.retrieval.retrieve(RetrievalRequest("case", limit=-1))

    def test_fake_workflow_exercises_contracts_and_retrieval(self):
        result = FakeWorkflowRunner().run("case-1", self.config, self.case, self.retrieval)
        self.assertEqual(result.case_id, "case-1")
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.evidence_ids, ["evt-1", "evt-2"])
        self.assertEqual(result.retrieval_refs, ["phase-1-stub-passage", "case-1:has_stub_context:phase-1-stub"])
        self.assertEqual(len(result.proposed_actions), 1)
        self.assertEqual(result.proposed_actions[0].action_type, "sandbox_noop")
        self.assertEqual(result.tool_traces[0]["passages"], 1)
        self.assertEqual(result.tool_traces[0]["graph_facts"], 1)
        self.assertTrue(result.limitations)
        with self.assertRaises(ValueError):
            FakeWorkflowRunner().run("case-1", WorkflowConfig("stub", "v", "bogus", "single"),
                                     self.case, self.retrieval)

    def test_fake_approval_and_executor_enforce_exact_proposal(self):
        proposal = ActionProposal(
            proposal_id="prop-1", case_id="case-1", action_type="sandbox_noop",
            target="stub-sandbox", parameters={"case_id": "case-1"}, evidence_ids=["evt-1"],
            rationale="test", risk="low",
        )
        gate = FakeApprovalGate()
        executor = FakeSandboxExecutor()
        approved = gate.decide(proposal, decision="approved", actor="analyst-1", reason="test")
        self.assertEqual(approved.decision, "approved")
        self.assertEqual(approved.proposal_id, "prop-1")
        receipt = executor.execute(proposal, approved)
        self.assertEqual(receipt.status, "succeeded")
        self.assertEqual(receipt.verification_refs, ["sandbox:noop"])
        self.assertEqual(receipt.proposal_sha256, approved.proposal_sha256)
        self.assertEqual(receipt.idempotency_key, f"prop-1:{approved.proposal_sha256}")

        rejected = gate.decide(proposal, decision="rejected", actor="analyst-1")
        self.assertEqual(rejected.decision, "rejected")
        with self.assertRaises(ValueError):
            executor.execute(proposal, rejected)

        other = ActionProposal(
            proposal_id="prop-2", case_id="case-1", action_type="sandbox_noop",
            target="stub-sandbox", parameters={}, evidence_ids=[], rationale="test", risk="low",
        )
        with self.assertRaises(ValueError):
            executor.execute(other, approved)

        dangerous = ActionProposal(
            proposal_id="prop-3", case_id="case-1", action_type="shell",
            target="stub-sandbox", parameters={}, evidence_ids=[], rationale="test", risk="high",
        )
        with self.assertRaises(ValueError):
            gate.decide(dangerous, decision="approved", actor="analyst-1")

    def test_state_store_is_idempotent_and_persists_lifecycle(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "state.sqlite3"
            store = SqliteStateStore(database)
            self.assertEqual(store.schema_versions(), list(range(1, SCHEMA_VERSION + 1)))
            SqliteStateStore(database)
            self.assertEqual(store.schema_versions(), list(range(1, SCHEMA_VERSION + 1)))

            with sqlite3.connect(database) as db:
                db.execute(
                    "INSERT INTO cases(case_id, alert_id, created_at, snapshot) VALUES (?, ?, ?, ?)",
                    ("case-1", "alert-1", "2026-12-23T00:00:00+00:00",
                     json.dumps({"alert": {"evidence_ids": ["evt-1"]}})),
                )
            case = store.get_case("case-1")
            self.assertEqual(case["alert"]["evidence_ids"], ["evt-1"])
            self.assertIsNone(store.get_case("missing"))

            result = FakeWorkflowRunner().run(
                "case-1", self.config, case, FakeRetrievalService()
            )
            store.save_workflow_run(self.config, result)
            saved_run = store.get_workflow_run(result.run_id)
            self.assertEqual(saved_run["result"]["run_id"], result.run_id)
            self.assertEqual(saved_run["config"]["retrieval_mode"], "hybrid")
            self.assertEqual(len(store.list_workflow_runs("case-1")), 1)
            proposal_id = result.proposed_actions[0].proposal_id
            proposal = store.get_proposal(proposal_id)
            self.assertEqual(proposal["status"], "proposed")
            self.assertEqual(proposal["parameters"]["mode"], "walking_skeleton")
            self.assertEqual(len(store.list_proposals("case-1")), 1)

            decision = ApprovalDecision(
                proposal_id=proposal_id, decision="approved", actor="analyst-1",
                timestamp="2026-12-23T00:01:00+00:00", reason="reviewed",
            )
            store.save_approval(decision, proposal_status="approved")
            self.assertEqual(store.get_proposal(proposal_id)["status"], "approved")
            self.assertEqual(store.list_approvals(proposal_id)[0]["actor"], "analyst-1")

            receipt = ExecutionReceipt(
                proposal_id=proposal_id, status="succeeded", outcome="stub done",
                verification_refs=["stub:noop"], timestamp="2026-12-23T00:02:00+00:00",
            )
            store.save_receipt(receipt, proposal_status="executed")
            self.assertEqual(store.get_proposal(proposal_id)["status"], "executed")
            self.assertEqual(store.list_receipts(proposal_id)[0]["status"], "succeeded")

            store.append_audit(AuditEvent(
                run_id=result.run_id, case_id="case-1", event_type="workflow.completed",
                payload_ref=f"run:{result.run_id}", timestamp="2026-12-23T00:03:00+00:00",
            ), payload={"status": "completed"})
            store.append_audit(AuditEvent(
                run_id=result.run_id, case_id="case-1", event_type="execution.succeeded",
                payload_ref=f"receipt:{proposal_id}", timestamp="2026-12-23T00:04:00+00:00",
            ))
            events = store.list_audit_events(case_id="case-1")
            self.assertEqual([event["event_type"] for event in events],
                             ["workflow.completed", "execution.succeeded"])
            self.assertEqual(events[0]["payload"], {"status": "completed"})
            self.assertEqual(len(store.list_audit_events(run_id=result.run_id)), 2)
            self.assertEqual(store.list_audit_events(case_id="other"), [])

            reopened = SqliteStateStore(database)
            self.assertEqual(reopened.get_workflow_run(result.run_id)["status"], "completed")
            self.assertEqual(reopened.get_proposal(proposal_id)["status"], "executed")


if __name__ == "__main__":
    unittest.main()
