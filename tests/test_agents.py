"""Phase 3.1 workflow, checkpoint, resume, and validation tests."""

from contextlib import closing
from dataclasses import asdict
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.agents.graph import LANGGRAPH_AVAILABLE
from noxalyt.agents.runner import StatefulWorkflowRunner
from noxalyt.agents.state import (
    NODE_SEQUENCE,
    make_finding,
    validate_findings,
)
from noxalyt.contracts import (
    GraphFact,
    Passage,
    RetrievalRequest,
    RetrievalResult,
    WorkflowConfig,
)
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SCHEMA_VERSION, SqliteStateStore


class TrackingRetrieval:
    def __init__(self, *, failures: int = 0):
        self.delegate = FakeRetrievalService()
        self.calls: list[RetrievalRequest] = []
        self.failures = failures

    def retrieve(self, request: RetrievalRequest) -> RetrievalResult:
        self.calls.append(request)
        if self.failures:
            self.failures -= 1
            raise RuntimeError("SECRET_TRANSPORT_DETAIL")
        return self.delegate.retrieve(request)


class CheckpointStoreTests(unittest.TestCase):
    def test_checkpoint_migration_roundtrip_integrity_and_run_locks(self):
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "state.sqlite3"
            store = SqliteStateStore(database)
            self.assertEqual(store.schema_versions(), list(range(1, SCHEMA_VERSION + 1)))
            self.assertIsNone(store.get_latest_checkpoint("missing"))

            state = {"run_id": "run-1", "case_id": "case-1", "stage": "triage"}
            config = {"model": "stub", "prompt_version": "v1",
                      "retrieval_mode": "none", "agent_mode": "single",
                      "serving_config_id": None}
            saved = store.save_workflow_checkpoint(
                run_id="run-1", case_id="case-1", sequence=1, node="triage",
                status="completed", state=state, config=config,
                case_snapshot_sha256="a" * 64,
            )
            self.assertEqual(saved["state"], state)
            self.assertEqual(saved["config"], config)
            self.assertEqual(saved["checkpoint_id"], "run-1:0001")
            self.assertEqual(len(store.list_workflow_checkpoints("run-1")), 1)

            # Same sequence/state is idempotent; same sequence/different state is rejected.
            again = store.save_workflow_checkpoint(
                run_id="run-1", case_id="case-1", sequence=1, node="triage",
                status="completed", state=state, config=config,
                case_snapshot_sha256="a" * 64,
            )
            self.assertEqual(again["state_sha256"], saved["state_sha256"])
            with self.assertRaises(ValueError):
                store.save_workflow_checkpoint(
                    run_id="run-1", case_id="case-1", sequence=1, node="triage",
                    status="completed", state={**state, "stage": "tampered"},
                    config=config, case_snapshot_sha256="a" * 64,
                )

            self.assertTrue(store.acquire_run_lock("run-1", "owner-1", ttl_seconds=60))
            self.assertFalse(store.acquire_run_lock("run-1", "owner-2", ttl_seconds=60))
            self.assertTrue(store.acquire_run_lock("run-1", "owner-1", ttl_seconds=60))
            self.assertFalse(store.release_run_lock("run-1", "owner-2"))
            self.assertTrue(store.release_run_lock("run-1", "owner-1"))
            self.assertTrue(store.acquire_run_lock("run-1", "owner-2", ttl_seconds=60))
            self.assertTrue(store.release_run_lock("run-1", "owner-2"))

            with closing(sqlite3.connect(database)) as db, db:
                db.execute(
                    "UPDATE workflow_checkpoints SET state_json = ? WHERE checkpoint_id = ?",
                    ('{"stage": "tampered"}', saved["checkpoint_id"]),
                )
            with self.assertRaises(ValueError):
                store.get_latest_checkpoint("run-1")


class WorkflowRunnerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.database = Path(self.temporary.name) / "state.sqlite3"
        self.store = SqliteStateStore(self.database)
        self.case = {
            "alert": {
                "alert_id": "alert-1",
                "rule_id": "rule-ssh-1",
                "triggered_at": "2026-12-29T00:00:00+00:00",
                "username": "analyst-visible",
                "source_ip": "203.0.113.10",
                "evidence_ids": ["evt-1", "evt-2"],
            },
            "investigation": {"finding": "SECRET_RAW_CASE_MARKER"},
            "evidence": {"evt-1": {"raw_refs": [{"path": "raw/secret.txt", "line": 1}]}},
        }

    def config(self, mode: str = "hybrid", agent_mode: str = "single") -> WorkflowConfig:
        return WorkflowConfig(
            model="stub",
            prompt_version="phase-3-deterministic",
            retrieval_mode=mode,
            agent_mode=agent_mode,
        )

    def test_all_retrieval_and_agent_modes_complete_with_citations(self):
        runner = StatefulWorkflowRunner(self.store)
        self.assertEqual(
            runner.engine_name,
            "langgraph" if LANGGRAPH_AVAILABLE else "sequential-fallback",
        )
        for mode in ("none", "vector", "graph", "hybrid"):
            for agent_mode in ("single", "multi"):
                with self.subTest(mode=mode, agent_mode=agent_mode):
                    retrieval = TrackingRetrieval()
                    result = runner.run("case-1", self.config(mode, agent_mode),
                                        self.case, retrieval)
                    self.assertEqual(result.status, "completed")
                    self.assertEqual(result.case_id, "case-1")
                    self.assertEqual(result.evidence_ids, ["evt-1", "evt-2"])
                    self.assertEqual([item["node"] for item in result.checkpoints],
                                     list(NODE_SEQUENCE))
                    self.assertEqual(len(result.checkpoints), 6)
                    self.assertEqual(
                        [call.mode for call in retrieval.calls],
                        {"none": [], "vector": ["vector"], "graph": ["graph"],
                         "hybrid": ["vector", "graph"]}[mode],
                    )
                    self.assertEqual(
                        result.retrieval_refs,
                        {
                            "none": [],
                            "vector": ["phase-1-stub-passage"],
                            "graph": ["case-1:has_stub_context:phase-1-stub"],
                            "hybrid": ["phase-1-stub-passage",
                                       "case-1:has_stub_context:phase-1-stub"],
                        }[mode],
                    )
                    self.assertTrue(result.findings)
                    observed = [f for f in result.findings
                                if f["epistemic_status"] == "observed"]
                    references = [f for f in result.findings
                                  if f["epistemic_status"] == "reference"]
                    self.assertTrue(observed)
                    self.assertTrue(all(f["evidence_ids"] for f in observed))
                    if mode != "none":
                        self.assertTrue(references)
                        self.assertTrue(all(f["retrieval_refs"] for f in references))
                    triage_trace = next(t for t in result.tool_traces
                                        if t["node"] == "triage")
                    expected_actor = "single-agent" if agent_mode == "single" else "triage-agent"
                    self.assertEqual(triage_trace["actor"], expected_actor)

                    latest = self.store.get_latest_checkpoint(result.run_id)
                    self.assertIsNotNone(latest)
                    state = latest["state"]
                    self.assertTrue(all(f["epistemic_status"] == "observed"
                                        for f in state["observed_facts"]))
                    self.assertEqual(state["hypotheses"], [])

                    serialized = json.dumps(
                        {"result": asdict(result), "state": state},
                        ensure_ascii=True,
                    )
                    self.assertNotIn("SECRET_RAW_CASE_MARKER", serialized)
                    self.assertNotIn("raw/secret.txt", serialized)
                    self.assertNotIn("203.0.113.10", serialized)
                    self.assertNotIn("approved reference knowledge", serialized)
                    self.assertNotIn("approved knowledge graph facts", serialized)

    def test_pause_and_resume_continue_without_rerunning_completed_nodes(self):
        retrieval = TrackingRetrieval()
        paused_runner = StatefulWorkflowRunner(self.store, stop_after_node="rag")
        paused = paused_runner.start(
            "case-1", self.config("hybrid", "multi"), self.case, retrieval
        )
        self.assertEqual(paused.status, "paused")
        self.assertEqual([item["node"] for item in paused.checkpoints],
                         ["triage", "investigation", "rag"])
        self.assertEqual(len(retrieval.calls), 1)
        self.assertIsNone(self.store.get_workflow_run(paused.run_id))

        resumed_runner = StatefulWorkflowRunner(self.store)
        resumed = resumed_runner.resume(paused.run_id, self.case, retrieval)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual([item["node"] for item in resumed.checkpoints],
                         list(NODE_SEQUENCE))
        # RAG was checkpointed before the pause and must not call retrieval again.
        self.assertEqual([call.mode for call in retrieval.calls], ["vector", "graph"])
        self.assertEqual(resumed.retrieval_refs, [
            "phase-1-stub-passage", "case-1:has_stub_context:phase-1-stub",
        ])
        self.assertTrue(resumed.findings)
        self.assertEqual(self.store.get_latest_checkpoint(paused.run_id)["state"]["status"],
                         "running")

        checkpoint_count = len(self.store.list_workflow_checkpoints(paused.run_id))
        call_count = len(retrieval.calls)
        completed_again = resumed_runner.resume(paused.run_id, self.case, retrieval)
        self.assertEqual(completed_again.status, "completed")
        self.assertEqual(completed_again.run_id, paused.run_id)
        self.assertEqual(len(self.store.list_workflow_checkpoints(paused.run_id)),
                         checkpoint_count)
        self.assertEqual(len(retrieval.calls), call_count)

        # Snapshot mismatch must be rejected without executing nodes.
        paused_again = paused_runner.start(
            "case-1", self.config("hybrid", "single"), self.case, TrackingRetrieval()
        )
        altered = json.loads(json.dumps(self.case))
        altered["alert"]["evidence_ids"] = ["evt-1"]
        with self.assertRaises(ValueError):
            resumed_runner.resume(paused_again.run_id, altered, TrackingRetrieval())
        with self.assertRaises(ValueError):
            resumed_runner.resume("missing-run", self.case, TrackingRetrieval())

        # A locked run must not be resumed concurrently.
        self.assertTrue(self.store.acquire_run_lock(paused_again.run_id, "other-runner",
                                                    ttl_seconds=60))
        with self.assertRaises(ValueError):
            resumed_runner.resume(paused_again.run_id, self.case, TrackingRetrieval())
        self.assertTrue(self.store.release_run_lock(paused_again.run_id, "other-runner"))
        recovered = resumed_runner.resume(paused_again.run_id, self.case,
                                          TrackingRetrieval())
        self.assertEqual(recovered.status, "completed")

    def test_retrieval_failure_is_recorded_without_fabricated_reference(self):
        retrieval = TrackingRetrieval(failures=1)
        result = StatefulWorkflowRunner(self.store).run(
            "case-1", self.config("vector"), self.case, retrieval
        )
        self.assertEqual(result.status, "completed")
        self.assertEqual(result.retrieval_refs, [])
        self.assertFalse(any(f["epistemic_status"] == "reference" for f in result.findings))
        self.assertTrue(any("RuntimeError" in item for item in result.limitations))
        self.assertNotIn("SECRET_TRANSPORT_DETAIL", json.dumps(asdict(result)))
        rag_trace = next(t for t in result.tool_traces if t["node"] == "rag")
        self.assertEqual(rag_trace["status"], "error")
        self.assertEqual(rag_trace["error_type"], "RuntimeError")

    def test_rag_plan_uses_observed_evidence_topics_and_scopes(self):
        case = {
            "alert": {
                "alert_id": "alert-rag-1",
                "rule_id": "web-token-algorithm-mismatch",
                "evidence_ids": ["evt-1"],
            },
            "evidence": {},
        }

        def evidence(arguments):
            return {
                "events": [{
                    "evidence_id": "evt-1",
                    "kind": "web_token_rejected",
                    "timestamp": "2026-12-30T10:00:00Z",
                    "outcome": "alg_mismatch",
                }],
                "unavailable_evidence_count": 0,
                "projection": "safe-evidence-v2",
            }

        retrieval = TrackingRetrieval()
        runner = StatefulWorkflowRunner(
            self.store, evidence_search_provider=evidence,
        )
        result = runner.run(
            "case-rag-1", self.config("hybrid"), case, retrieval,
        )
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(retrieval.calls), 2)
        self.assertIn("JWT", retrieval.calls[0].query)
        self.assertEqual(retrieval.calls[0].scopes, ["jwt"])
        self.assertEqual(retrieval.calls[1].scopes, ["jwt"])
        self.assertIn("JWT", retrieval.calls[1].query)
        state = self.store.get_latest_checkpoint(result.run_id)["state"]
        self.assertEqual(state["retrieval_topics"], ["jwt"])
        self.assertNotIn("raw/", json.dumps(state))
        self.assertNotIn("alg_mismatch", json.dumps(state["retrieval_topics"]))

    def test_rag_plan_falls_back_to_safe_rule_context_without_evidence(self):
        case = {
            "alert": {
                "alert_id": "alert-rag-2",
                "rule_id": "web-sql-outfile-write",
                "evidence_ids": ["evt-1"],
            },
            "evidence": {},
        }
        retrieval = TrackingRetrieval()
        result = StatefulWorkflowRunner(self.store).run(
            "case-rag-2", self.config("vector"), case, retrieval,
        )
        self.assertEqual(result.status, "completed")
        self.assertEqual(retrieval.calls[0].scopes, ["filesystem", "injection"])
        self.assertIn("SQL injection", retrieval.calls[0].query)
        self.assertIn("path traversal", retrieval.calls[0].query)
        self.assertNotIn("case-rag-2", retrieval.calls[0].query)

    def test_optional_threat_intel_and_proposal_paths_are_cited_and_redacted(self):
        def lookup(query: str, case_id: str) -> RetrievalResult:
            self.assertEqual(case_id, "case-1")
            self.assertIn(case_id, query)
            return RetrievalResult(
                mode="hybrid",
                passages=[Passage(
                    passage_id="ti-passage-1",
                    text="Approved threat intelligence fixture.",
                    source_id="threat-intel-fixture",
                    source_version="1",
                )],
                graph_facts=[GraphFact(
                    subject="threat:actor", predicate="targets", object="sector",
                    source_refs=["threat-intel-fixture"],
                )],
                provenance=[{
                    "backend": "fake-threat-intel",
                    "status": "ok",
                    "mode": "hybrid",
                    "query": "RAW_PROVIDER_QUERY_MUST_NOT_LEAK",
                    "passage_count": 1,
                    "graph_fact_count": 1,
                }],
            )

        runner = StatefulWorkflowRunner(
            self.store, propose_action=True, threat_intel_lookup=lookup
        )
        result = runner.run("case-1", self.config("vector"), self.case,
                            TrackingRetrieval())
        self.assertEqual(result.status, "completed")
        self.assertIn("ti-passage-1", result.retrieval_refs)
        self.assertIn("threat:actor:targets:sector", result.retrieval_refs)
        self.assertTrue(any(f["finding_id"] == "threat-intel-reference-1"
                            for f in result.findings))
        self.assertTrue(any(f["finding_id"] == "threat-intel-graph-1"
                            for f in result.findings))
        self.assertEqual(len(result.proposed_actions), 1)
        self.assertEqual(result.proposed_actions[0].action_type, "sandbox_noop")
        self.assertEqual(result.proposed_actions[0].evidence_ids, ["evt-1", "evt-2"])
        serialized = json.dumps(asdict(result))
        self.assertNotIn("RAW_PROVIDER_QUERY_MUST_NOT_LEAK", serialized)
        self.assertNotIn("RAW_PROVIDER_QUERY_MUST_NOT_LEAK",
                         json.dumps(self.store.get_latest_checkpoint(result.run_id)["state"]))
        self.assertFalse(any("Threat-intelligence lookup is unavailable"
                             in item for item in result.limitations))

    def test_finding_validation_separates_observed_facts_and_hypotheses(self):
        valid_evidence = ["evt-1"]
        valid_refs = ["passage-1"]
        observed = make_finding("obs-1", "observed", "Observed evidence.",
                                evidence_ids=["evt-1"])
        reference = make_finding("ref-1", "reference", "Approved reference.",
                                 retrieval_refs=["passage-1"])
        hypothesis = make_finding("hyp-1", "hypothesis", "Unconfirmed idea.",
                                  evidence_ids=["evt-1"])
        validate_findings([observed, reference, hypothesis],
                          valid_evidence_ids=valid_evidence,
                          valid_retrieval_refs=valid_refs)

        with self.assertRaises(ValueError):
            validate_findings([make_finding("obs-2", "observed", "No citation.")],
                              valid_evidence_ids=valid_evidence,
                              valid_retrieval_refs=valid_refs)
        with self.assertRaises(ValueError):
            validate_findings([make_finding("obs-3", "observed", "Invented citation.",
                                            evidence_ids=["evt-unknown"])],
                              valid_evidence_ids=valid_evidence,
                              valid_retrieval_refs=valid_refs)
        with self.assertRaises(ValueError):
            validate_findings([make_finding("ref-2", "reference", "No provenance.")],
                              valid_evidence_ids=valid_evidence,
                              valid_retrieval_refs=valid_refs)
        with self.assertRaises(ValueError):
            validate_findings([make_finding("hyp-2", "hypothesis", "Unsupported.")],
                              valid_evidence_ids=valid_evidence,
                              valid_retrieval_refs=valid_refs)
        with self.assertRaises(ValueError):
            make_finding("bad", "invented", "text")
        with self.assertRaises(ValueError):
            make_finding("bad", "observed", "x" * 501)
        with self.assertRaises(ValueError):
            validate_findings([observed, observed],
                              valid_evidence_ids=valid_evidence,
                              valid_retrieval_refs=valid_refs)

    @unittest.skipUnless(importlib.util.find_spec("langgraph"), "langgraph not installed")
    def test_langgraph_engine_is_used_when_dependency_is_present(self):
        self.assertTrue(LANGGRAPH_AVAILABLE)
        runner = StatefulWorkflowRunner(self.store)
        self.assertEqual(runner.engine_name, "langgraph")
        result = runner.run("case-1", self.config("none"), self.case,
                            TrackingRetrieval())
        self.assertEqual(result.status, "completed")
        self.assertEqual(len(result.checkpoints), 6)


if __name__ == "__main__":
    unittest.main()
