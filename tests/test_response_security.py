"""Controlled-response policy, exact-proposal binding, and auth tests."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from fastapi import HTTPException

from apps.api.auth import LocalAuth
from noxalyt.agents.fake import FakeWorkflowRunner
from noxalyt.contracts import (
    ActionProposal,
    ApprovalDecision,
    ExecutionReceipt,
    WorkflowConfig,
)
from noxalyt.response.fake import AllowListedSandboxExecutor
from noxalyt.response.policy import (
    PolicyApprovalGate,
    ProposalValidationError,
    ResponsePolicy,
    proposal_sha256,
)
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SCHEMA_VERSION, SqliteStateStore


def proposal(**overrides):
    values = {
        "proposal_id": "prop-1",
        "case_id": "case-1",
        "action_type": "sandbox_noop",
        "target": "stub-sandbox",
        "parameters": {"case_id": "case-1", "mode": "test"},
        "evidence_ids": ["evt-1"],
        "rationale": "Run the allow-listed sandbox no-op.",
        "risk": "low",
    }
    values.update(overrides)
    return ActionProposal(**values)


class ResponsePolicyTests(unittest.TestCase):
    def test_hash_is_canonical_and_covers_exact_proposal_content(self):
        first = proposal(parameters={"mode": "test", "case_id": "case-1"})
        second = proposal(parameters={"case_id": "case-1", "mode": "test"})
        self.assertEqual(proposal_sha256(first), proposal_sha256(second))
        self.assertEqual(len(proposal_sha256(first)), 64)
        self.assertEqual(proposal_sha256(first), proposal_sha256(proposal(
            parameters={"case_id": "case-1", "mode": "test"}, status="approved"
        )))
        for change in (
            {"target": "other"},
            {"parameters": {"case_id": "case-1", "mode": "changed"}},
            {"evidence_ids": ["evt-2"]},
            {"rationale": "Changed rationale."},
            {"risk": "high"},
        ):
            with self.subTest(change=change):
                self.assertNotEqual(proposal_sha256(first), proposal_sha256(proposal(**change)))

    def test_allow_list_rejects_unsupported_actions_targets_and_parameters(self):
        policy = ResponsePolicy()
        policy.validate(proposal())
        invalid = (
            {"action_type": "shell"},
            {"target": "real-lab-host"},
            {"parameters": {"case_id": "case-1", "command": "whoami"}},
            {"parameters": {"case_id": "other-case"}},
            {"parameters": {"case_id": "case-1", "mode": "bad\nvalue"}},
            {"parameters": {"case_id": "case-1", "agent_mode": "many"}},
            {"evidence_ids": []},
            {"evidence_ids": ["evt-1", "evt-1"]},
            {"evidence_ids": [{"id": "evt-1"}]},
            {"rationale": ""},
            {"risk": "critical"},
            {"risk": ["high"]},
            {"parameters": {"mode": 12}},
        )
        for change in invalid:
            with self.subTest(change=change):
                with self.assertRaises(ProposalValidationError):
                    policy.validate(proposal(**change))

    def test_gate_binds_hash_and_rejection_never_authorizes_execution(self):
        gate = PolicyApprovalGate()
        executor = AllowListedSandboxExecutor()
        original = proposal()
        approved = gate.decide(original, decision="approved", actor="analyst-1")
        self.assertEqual(approved.proposal_sha256, proposal_sha256(original))
        self.assertEqual(approved.decision, "approved")

        changed = proposal(rationale="Changed after approval.")
        with self.assertRaises(ProposalValidationError):
            executor.execute(changed, approved)
        with self.assertRaises(ProposalValidationError):
            executor.execute(original, ApprovalDecision(
                proposal_id="prop-1", decision="approved", actor="analyst-1",
                timestamp="2026-12-31T00:00:00+00:00",
            ))
        dangerous = proposal(proposal_id="prop-danger", action_type="shell",
                             target="stub-sandbox", parameters={}, risk="high")
        with self.assertRaises(ProposalValidationError):
            gate.decide(dangerous, decision="approved", actor="analyst-1")
        rejected = gate.decide(dangerous, decision="rejected", actor="analyst-1")
        self.assertEqual(rejected.decision, "rejected")
        with self.assertRaises(ProposalValidationError):
            executor.execute(dangerous, rejected)
        with self.assertRaises(ProposalValidationError):
            gate.decide(proposal(), decision="approved", actor="")

    def test_executor_fails_closed_without_leaking_adapter_errors(self):
        gate = PolicyApprovalGate()
        valid = proposal()
        approved = gate.decide(valid, decision="approved", actor="analyst-1")

        def bad_adapter(proposal_obj, decision, idempotency_key):
            raise RuntimeError("TOP_SECRET_TOKEN_VALUE")

        executor = AllowListedSandboxExecutor(adapters={
            ("sandbox_noop", "stub-sandbox"): bad_adapter,
        })
        failed = executor.execute(valid, approved)
        self.assertEqual(failed.status, "failed")
        self.assertEqual(failed.verification_refs, [])
        self.assertNotIn("TOP_SECRET_TOKEN_VALUE", failed.outcome)
        self.assertIn("RuntimeError", failed.outcome)

        no_refs = AllowListedSandboxExecutor(adapters={
            ("sandbox_noop", "stub-sandbox"): lambda p, d, k: ("succeeded", "done", []),
        }).execute(valid, approved)
        self.assertEqual(no_refs.status, "failed")
        self.assertEqual(no_refs.verification_refs, [])

    def test_store_migrates_hashes_and_guards_idempotent_receipts(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "state.sqlite3"
            store = SqliteStateStore(database)
            self.assertEqual(store.schema_versions(), list(range(1, SCHEMA_VERSION + 1)))
            self.assertIn(3, store.schema_versions())
            with closing(sqlite3.connect(database)) as db, db:
                db.execute(
                    "INSERT INTO cases(case_id, alert_id, created_at, snapshot) VALUES (?, ?, ?, ?)",
                    ("case-1", "alert-1", "2026-12-31T00:00:00+00:00",
                     json.dumps({"alert": {"evidence_ids": ["evt-1"]}})),
                )
            result = FakeWorkflowRunner().run(
                "case-1",
                WorkflowConfig("stub", "phase-1-stub", "none", "single"),
                store.get_case("case-1"),
                FakeRetrievalService(),
            )
            store.save_workflow_run(
                WorkflowConfig("stub", "phase-1-stub", "none", "single"), result
            )
            proposal_id = result.proposed_actions[0].proposal_id
            saved = store.get_proposal(proposal_id)
            self.assertTrue(saved["proposal_hash_valid"])
            self.assertEqual(saved["proposal_version"], 1)

            store.save_approval(ApprovalDecision(
                proposal_id=proposal_id, decision="approved", actor="analyst-1",
                timestamp="2026-12-31T00:01:00+00:00",
            ), proposal_status="approved")
            self.assertEqual(
                store.list_approvals(proposal_id)[0]["proposal_sha256"],
                saved["proposal_sha256"],
            )

            revised = store.revise_proposal(proposal_id, ActionProposal(
                proposal_id=proposal_id, case_id="case-1", action_type="sandbox_noop",
                target="stub-sandbox", parameters={"mode": "revised"},
                evidence_ids=["evt-1"], rationale="Revised proposal.", risk="low",
            ))
            self.assertEqual(revised["status"], "proposed")
            self.assertEqual(revised["proposal_version"], 2)
            self.assertNotEqual(revised["proposal_sha256"], saved["proposal_sha256"])
            self.assertNotEqual(
                store.list_approvals(proposal_id)[0]["proposal_sha256"],
                revised["proposal_sha256"],
            )

            store.save_approval(ApprovalDecision(
                proposal_id=proposal_id, decision="approved", actor="analyst-2",
                timestamp="2026-12-31T00:02:00+00:00",
                proposal_sha256=revised["proposal_sha256"],
            ), proposal_status="approved")
            receipt = ExecutionReceipt(
                proposal_id=proposal_id, status="succeeded", outcome="noop",
                verification_refs=["sandbox:noop"],
                timestamp="2026-12-31T00:03:00+00:00",
                proposal_sha256=revised["proposal_sha256"],
                idempotency_key=f"{proposal_id}:{revised['proposal_sha256']}",
            )
            first = store.save_receipt(receipt, proposal_status="executed")
            second = store.save_receipt(receipt, proposal_status="failed")
            self.assertEqual(first, second)
            self.assertEqual(len(store.list_receipts(proposal_id)), 1)
            self.assertEqual(store.get_proposal(proposal_id)["status"], "executed")


class LocalAuthTests(unittest.TestCase):
    def test_local_tokens_enforce_roles_and_fail_closed(self):
        auth = LocalAuth.from_mapping({
            "viewer-token": {"actor": "viewer-1", "role": "viewer"},
            "analyst-token": {"actor": "analyst-1", "role": "analyst"},
            "admin-token": {"actor": "admin-1", "role": "admin"},
        })
        self.assertEqual(
            auth.require("Bearer viewer-token", "viewer").actor, "viewer-1"
        )
        with self.assertRaises(HTTPException) as denied:
            auth.require("Bearer viewer-token", "analyst")
        self.assertEqual(denied.exception.status_code, 403)
        with self.assertRaises(HTTPException) as missing:
            auth.require(None, "viewer")
        self.assertEqual(missing.exception.status_code, 401)
        with self.assertRaises(HTTPException) as wrong:
            auth.require("Bearer wrong-token", "viewer")
        self.assertEqual(wrong.exception.status_code, 401)

        disabled = LocalAuth.disabled()
        self.assertFalse(disabled.enabled)
        self.assertEqual(disabled.require(None, "admin").role, "admin")

    def test_environment_configuration_is_validated(self):
        configured = LocalAuth.from_env({
            "NOXALYT_AUTH_TOKENS": json.dumps({
                "token": {"actor": "analyst-1", "role": "analyst"}
            })
        })
        self.assertTrue(configured.enabled)
        self.assertFalse(LocalAuth.from_env({
            "NOXALYT_AUTH_MODE": "disabled",
            "NOXALYT_AUTH_TOKENS": json.dumps({
                "token": {"actor": "analyst-1", "role": "analyst"}
            }),
        }).enabled)
        with self.assertRaises(RuntimeError):
            LocalAuth.from_env({"NOXALYT_AUTH_MODE": "required"})
        with self.assertRaises(RuntimeError):
            LocalAuth.from_env({"NOXALYT_AUTH_REQUIRED": "1"})
        with self.assertRaises(RuntimeError):
            LocalAuth.from_env({"NOXALYT_AUTH_MODE": "bogus"})
        with self.assertRaises(RuntimeError):
            LocalAuth.from_env({"NOXALYT_AUTH_TOKENS": "not-json"})
        with self.assertRaises(ValueError):
            LocalAuth.from_mapping({
                "a": {"actor": "same", "role": "viewer"},
                "b": {"actor": "same", "role": "analyst"},
            })
        with self.assertRaises(ValueError):
            LocalAuth.from_mapping({"token": {"actor": "a", "role": "root"}})


if __name__ == "__main__":
    unittest.main()
