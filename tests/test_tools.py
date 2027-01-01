"""Phase 3.2 read-only tool gateway unit, integration, and security tests."""

import hashlib
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from noxalyt.agents.runner import StatefulWorkflowRunner
from noxalyt.contracts import Passage, RetrievalRequest, RetrievalResult, WorkflowConfig
from noxalyt.retrieval.fake import FakeRetrievalService
from noxalyt.state.store import SqliteStateStore
from noxalyt.tools import (
    READ_ONLY_TOOLS,
    ReadOnlyToolGateway,
    ToolPolicy,
    ToolValidationError,
    VerifiedEvidenceSearch,
    policy_for_workflow,
    validate_tool_arguments,
)


class RecordingRetrieval:
    def __init__(self, *, delay: float = 0.0, failure: Exception | None = None):
        self.delegate = FakeRetrievalService()
        self.calls: list[RetrievalRequest] = []
        self.delay = delay
        self.failure = failure

    def retrieve(self, request: RetrievalRequest) -> RetrievalResult:
        self.calls.append(request)
        if self.delay:
            time.sleep(self.delay)
        if self.failure is not None:
            raise self.failure
        return self.delegate.retrieve(request)


def _retrieval_result(*, query: str = "q") -> RetrievalResult:
    return RetrievalResult(
        mode="vector",
        passages=[Passage(
            passage_id="passage-1",
            text="Approved reference text.",
            source_id="policy-1",
            source_version="v1",
            score=0.5,
        )],
        graph_facts=[],
        provenance=[{
            "backend": "fake",
            "kind": "passage",
            "status": "ok",
            "mode": "vector",
            "query_sha256": hashlib.sha256(query.encode()).hexdigest(),
            "limit_requested": 3,
            "limit_applied": 1,
            "allowed_scopes": ["public"],
        }],
    )


class SchemaAndPolicyTests(unittest.TestCase):
    def test_registry_is_read_only_and_excludes_response_tools(self):
        self.assertTrue(ReadOnlyToolGateway.READ_ONLY)
        self.assertEqual(
            READ_ONLY_TOOLS,
            frozenset({
                "evidence.search",
                "retrieval.search",
                "graph.query",
                "threat_intel.lookup",
            }),
        )
        self.assertNotIn("response.execute", READ_ONLY_TOOLS)
        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "hybrid"),
        )
        self.assertEqual(gateway.tools, tuple(sorted(READ_ONLY_TOOLS)))

    def test_schema_rejects_unknown_fields_bad_types_and_oversized_inputs(self):
        valid = validate_tool_arguments("retrieval.search", {
            "case_id": "case-1", "query": "q", "mode": "vector", "limit": 3,
            "scopes": ["jwt", "auth"],
        })
        self.assertEqual(valid["limit"], 3)
        self.assertEqual(valid["scopes"], ["jwt", "auth"])
        cases = [
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": "vector", "limit": 3, "extra": "SECRET"}),
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": "none", "limit": 3}),
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": ["vector"], "limit": 3}),
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": "vector", "limit": True}),
            ("retrieval.search", {"case_id": "case-1", "query": "q" * 513,
                                  "mode": "vector"}),
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": "vector", "scopes": ["Bad Scope"]}),
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": "vector", "scopes": ["jwt", "jwt"]}),
            ("retrieval.search", {"case_id": "case-1", "query": "q",
                                  "mode": "vector", "scopes": "jwt"}),
            ("graph.query", {"case_id": "case-1", "query": "q",
                             "scopes": ["../secret"]}),
            ("evidence.search", {"case_id": "case-1",
                                 "evidence_ids": [f"e{i}" for i in range(33)]}),
            ("graph.query", {"case_id": "case-1", "query": "q", "limit": 6}),
            ("threat_intel.lookup", {"case_id": "case-1", "query": "q", "limit": 0}),
            ("evidence.search", ["not", "an", "object"]),
        ]
        for tool, arguments in cases:
            with self.subTest(tool=tool, arguments=arguments):
                with self.assertRaises(ToolValidationError) as context:
                    validate_tool_arguments(tool, arguments)
                self.assertNotIn("SECRET", str(context.exception))

    def test_permissions_and_case_scope_fail_closed_without_invoking_provider(self):
        retrieval = RecordingRetrieval()
        evidence_calls: list[dict] = []

        def evidence(args):
            evidence_calls.append(args)
            return {"events": [], "unavailable_evidence_count": 0}

        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("multi", "vector"),
            retrieval=retrieval,
            evidence_provider=evidence,
            allowed_evidence_ids=["evt-1"],
        )
        denied = gateway.call(
            "retrieval.search",
            {"case_id": "case-1", "query": "SECRET_QUERY", "mode": "vector"},
            actor="triage-agent",
            node="triage",
        )
        self.assertEqual(denied.status, "denied")
        self.assertEqual(denied.trace["reason"], "actor_not_permitted")
        self.assertFalse(denied.trace["budget_consumed"])
        self.assertEqual(retrieval.calls, [])

        out_of_scope = gateway.call(
            "evidence.search",
            {"case_id": "case-1", "evidence_ids": ["evt-other"]},
            actor="investigation-agent",
            node="investigation",
        )
        self.assertEqual(out_of_scope.status, "denied")
        self.assertEqual(out_of_scope.trace["reason"], "evidence_id_out_of_scope")
        self.assertEqual(evidence_calls, [])
        self.assertNotIn("evt-other", json.dumps(out_of_scope.trace))

        wrong_case = gateway.call(
            "evidence.search",
            {"case_id": "case-2", "evidence_ids": ["evt-1"]},
            actor="investigation-agent",
            node="investigation",
        )
        self.assertEqual(wrong_case.status, "denied")
        self.assertEqual(wrong_case.trace["reason"], "case_scope_mismatch")

        unknown = gateway.call("response.execute", {}, actor="single-agent", node="response")
        self.assertEqual(unknown.status, "denied")
        self.assertEqual(unknown.trace["reason"], "unknown_tool")
        self.assertEqual(unknown.trace["tool"], "unknown")

        mode_denied = gateway.call(
            "retrieval.search",
            {"case_id": "case-1", "query": "SECRET_QUERY", "mode": "graph"},
            actor="knowledge-agent",
            node="rag",
        )
        self.assertEqual(mode_denied.status, "denied")
        self.assertEqual(mode_denied.trace["reason"], "mode_not_allowed")

    def test_graph_mode_policy_scopes_tools_by_mode_and_actor(self):
        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "graph"),
            retrieval=RecordingRetrieval(),
        )
        denied = gateway.call(
            "retrieval.search",
            {"case_id": "case-1", "query": "q", "mode": "vector"},
            actor="single-agent",
            node="rag",
        )
        self.assertEqual(denied.status, "denied")
        self.assertEqual(denied.trace["reason"], "actor_not_permitted")
        allowed = gateway.call(
            "graph.query",
            {"case_id": "case-1", "query": "q", "limit": 3},
            actor="single-agent",
            node="knowledge_graph",
        )
        self.assertEqual(allowed.status, "ok")
        self.assertEqual(allowed.trace["mode"], "graph")

    def test_invalid_policy_configuration_is_rejected(self):
        with self.assertRaises(ValueError):
            policy_for_workflow("single", "unsupported")
        with self.assertRaises(ValueError):
            ToolPolicy(
                permissions={"single-agent": frozenset({"response.execute"})},
                retrieval_search_modes=frozenset(),
            )
        with self.assertRaises(ValueError):
            policy_for_workflow("single", "vector", max_calls_per_run=0)
        with self.assertRaises(ValueError):
            policy_for_workflow("single", "vector", timeout_seconds=0)


class GatewayBehaviorTests(unittest.TestCase):
    def test_retrieval_trace_is_bounded_redacted_and_typed(self):
        retrieval = RecordingRetrieval()
        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "vector"),
            retrieval=retrieval,
        )
        outcome = gateway.call(
            "retrieval.search",
            {"case_id": "case-1", "query": "SECRET_QUERY_BODY",
             "mode": "vector", "limit": 3, "scopes": ["jwt"]},
            actor="single-agent",
            node="rag",
        )
        self.assertEqual(outcome.status, "ok")
        self.assertIsInstance(outcome.value, RetrievalResult)
        trace = outcome.trace
        self.assertEqual(trace["gateway"], "read-only-v1")
        self.assertEqual(trace["tool"], "retrieval.search")
        self.assertEqual(trace["mode"], "vector")
        self.assertEqual(trace["limit"], 3)
        self.assertEqual(trace["backend"], "phase-1-stub")
        self.assertEqual(trace["result_count"], 1)
        self.assertEqual(trace["passage_count"], 1)
        self.assertEqual(trace["provenance_count"], 1)
        self.assertTrue(trace["budget_consumed"])
        self.assertTrue(trace["args_sha256"])
        self.assertTrue(trace["query_sha256"])
        self.assertNotIn("SECRET_QUERY_BODY", json.dumps(trace))
        self.assertNotIn("Approved reference text", json.dumps(trace))
        self.assertEqual(retrieval.calls[0].scopes, ["jwt"])

    def test_provider_errors_and_timeouts_do_not_leak_details(self):
        failing = RecordingRetrieval(failure=RuntimeError("SECRET_TRANSPORT_DETAIL"))
        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "vector"),
            retrieval=failing,
        )
        outcome = gateway.call(
            "retrieval.search",
            {"case_id": "case-1", "query": "SECRET_QUERY_BODY", "mode": "vector"},
            actor="single-agent",
            node="rag",
        )
        self.assertEqual(outcome.status, "error")
        self.assertIsNone(outcome.value)
        self.assertEqual(outcome.trace["error_type"], "RuntimeError")
        self.assertEqual(outcome.trace["reason"], "provider_error")
        self.assertNotIn("SECRET_TRANSPORT_DETAIL", json.dumps(outcome.trace))
        self.assertNotIn("SECRET_QUERY_BODY", json.dumps(outcome.trace))

        def slow_provider(args):
            time.sleep(0.2)
            return {"events": [], "unavailable_evidence_count": 0}

        timeout_gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "none", timeout_seconds=0.02),
            evidence_provider=slow_provider,
            allowed_evidence_ids=["evt-1"],
        )
        started = time.monotonic()
        timed_out = timeout_gateway.call(
            "evidence.search",
            {"case_id": "case-1", "evidence_ids": ["evt-1"]},
            actor="single-agent",
            node="investigation",
        )
        elapsed = time.monotonic() - started
        self.assertEqual(timed_out.status, "timeout")
        self.assertEqual(timed_out.trace["error_type"], "TimeoutError")
        self.assertLess(elapsed, 0.15)

    def test_call_budgets_and_resume_seed_from_traces(self):
        calls: list[dict] = []

        def evidence(args):
            calls.append(args)
            return {"events": [], "unavailable_evidence_count": 0}

        policy = policy_for_workflow(
            "single", "none",
            max_calls_per_run=1, max_calls_per_tool=1, max_calls_per_node=1,
        )
        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy,
            evidence_provider=evidence,
            allowed_evidence_ids=["evt-1"],
        )
        first = gateway.call(
            "evidence.search",
            {"case_id": "case-1", "evidence_ids": ["evt-1"]},
            actor="single-agent",
            node="investigation",
        )
        self.assertEqual(first.status, "ok")
        second = gateway.call(
            "evidence.search",
            {"case_id": "case-1", "evidence_ids": ["evt-1"]},
            actor="single-agent",
            node="investigation",
        )
        self.assertEqual(second.status, "limit_exceeded")
        self.assertEqual(second.trace["reason"], "max_calls_per_run")
        self.assertFalse(second.trace["budget_consumed"])
        self.assertEqual(len(calls), 1)

        resumed = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy,
            evidence_provider=evidence,
            allowed_evidence_ids=["evt-1"],
            initial_traces=[first.trace, second.trace],
        )
        third = resumed.call(
            "evidence.search",
            {"case_id": "case-1", "evidence_ids": ["evt-1"]},
            actor="single-agent",
            node="investigation",
        )
        self.assertEqual(third.status, "limit_exceeded")
        self.assertEqual(third.trace["reason"], "max_calls_per_run")
        self.assertEqual(third.trace["call_index"], 3)
        self.assertEqual(len(calls), 1)

        per_tool = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow(
                "single", "none", max_calls_per_run=5,
                max_calls_per_tool=1, max_calls_per_node=5,
            ),
            evidence_provider=evidence,
            allowed_evidence_ids=["evt-1"],
        )
        self.assertEqual(per_tool.call(
            "evidence.search", {"case_id": "case-1"},
            actor="single-agent", node="investigation",
        ).status, "ok")
        limited_tool = per_tool.call(
            "evidence.search", {"case_id": "case-1"},
            actor="single-agent", node="triage",
        )
        self.assertEqual(limited_tool.status, "limit_exceeded")
        self.assertEqual(limited_tool.trace["reason"], "max_calls_per_tool")

        per_node = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow(
                "single", "none", max_calls_per_run=5,
                max_calls_per_tool=5, max_calls_per_node=1,
            ),
            evidence_provider=evidence,
            allowed_evidence_ids=["evt-1"],
        )
        self.assertEqual(per_node.call(
            "evidence.search", {"case_id": "case-1"},
            actor="single-agent", node="investigation",
        ).status, "ok")
        limited_node = per_node.call(
            "evidence.search", {"case_id": "case-1"},
            actor="single-agent", node="investigation",
        )
        self.assertEqual(limited_node.status, "limit_exceeded")
        self.assertEqual(limited_node.trace["reason"], "max_calls_per_node")
        self.assertEqual(per_node.call(
            "evidence.search", {"case_id": "case-1"},
            actor="single-agent", node="triage",
        ).status, "ok")

    def test_threat_intel_provider_is_optional_and_safely_traced(self):
        unavailable = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "vector"),
        )
        missing = unavailable.call(
            "threat_intel.lookup",
            {"case_id": "case-1", "query": "SECRET_QUERY_BODY"},
            actor="single-agent",
            node="threat_intelligence",
        )
        self.assertEqual(missing.status, "unavailable")
        self.assertEqual(missing.trace["reason"], "provider_not_configured")

        gateway = ReadOnlyToolGateway(
            bound_case_id="case-1",
            policy=policy_for_workflow("single", "vector"),
            threat_intel_lookup=lambda query, case_id: _retrieval_result(query=query),
        )
        outcome = gateway.call(
            "threat_intel.lookup",
            {"case_id": "case-1", "query": "SECRET_QUERY_BODY", "limit": 3},
            actor="single-agent",
            node="threat_intelligence",
        )
        self.assertEqual(outcome.status, "ok")
        self.assertIsInstance(outcome.value, RetrievalResult)
        self.assertEqual(outcome.trace["passage_count"], 1)
        self.assertNotIn("SECRET_QUERY_BODY", json.dumps(outcome.trace))


class EvidenceAdapterTests(unittest.TestCase):
    def _case(self, root: Path, raw_line: str) -> dict:
        relative = Path("raw") / "ssh.log"
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw_line + "\n", encoding="utf-8")
        digest = hashlib.sha256(raw_line.encode("utf-8")).hexdigest()
        return {
            "alert": {"alert_id": "alert-1", "evidence_ids": ["evt-1"]},
            "evidence": {
                "evt-1": {
                    "raw_refs": [{"path": relative.as_posix(), "line": 1}],
                    "raw_sha256": digest,
                },
            },
        }

    def test_adapter_reuses_safe_evidence_projection_without_raw_values(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_line = (
                "2026-12-29T00:00:01Z sshd[1]: Accepted password for "
                "secret-user from 203.0.113.9 port 22"
            )
            case = self._case(root, raw_line)
            adapter = VerifiedEvidenceSearch(case, root)
            outcome = adapter.search({"evidence_ids": ["evt-1"], "max_records": 32})
            self.assertEqual(outcome["unavailable_evidence_count"], 0)
            self.assertEqual(outcome["returned_count"], 1)
            self.assertEqual(outcome["truncated_count"], 0)
            self.assertEqual(len(outcome["events"]), 1)
            serialized = json.dumps(outcome)
            self.assertNotIn("secret-user", serialized)
            self.assertNotIn("203.0.113.9", serialized)
            self.assertEqual(outcome["events"][0]["actor"], "actor-1")

            gateway = ReadOnlyToolGateway(
                bound_case_id="case-1",
                policy=policy_for_workflow("single", "none"),
                evidence_provider=adapter,
                allowed_evidence_ids=["evt-1"],
            )
            result = gateway.call(
                "evidence.search",
                {"case_id": "case-1", "evidence_ids": ["evt-1"], "max_records": 32},
                actor="single-agent",
                node="investigation",
            )
            self.assertEqual(result.status, "ok")
            self.assertEqual(result.trace["returned_count"], 1)
            self.assertEqual(result.trace["unavailable_evidence_count"], 0)
            self.assertNotIn("secret-user", json.dumps(result.trace))
            self.assertNotIn("203.0.113.9", json.dumps(result.trace))
            self.assertNotIn("evt-1", json.dumps(result.trace))

    def test_runner_uses_verified_evidence_tool_and_reports_missing_records(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            raw_line = (
                "2026-12-29T00:00:01Z sshd[1]: Accepted password for "
                "secret-user from 203.0.113.9 port 22"
            )
            case = self._case(root, raw_line)
            store = SqliteStateStore(Path(directory) / "state.sqlite3")
            config = WorkflowConfig(
                model="stub",
                prompt_version="phase-3-deterministic",
                retrieval_mode="none",
                agent_mode="single",
            )
            runner = StatefulWorkflowRunner(store, evidence_root=root)
            result = runner.run("case-1", config, case, RecordingRetrieval())
            self.assertEqual(result.status, "completed")
            verified = [f for f in result.findings
                        if f["finding_id"] == "investigation-verified-evidence"]
            self.assertEqual(len(verified), 1)
            self.assertEqual(verified[0]["evidence_ids"], ["evt-1"])
            trace = next(t for t in result.tool_traces
                         if t.get("gateway") == "read-only-v1"
                         and t.get("tool") == "evidence.search")
            self.assertEqual(trace["status"], "ok")
            self.assertEqual(trace["returned_count"], 1)
            self.assertEqual(trace["unavailable_evidence_count"], 0)
            self.assertEqual(trace["projection"], "safe-evidence-v1")
            serialized = json.dumps({
                "findings": result.findings,
                "traces": result.tool_traces,
                "limitations": result.limitations,
            })
            self.assertNotIn("secret-user", serialized)
            self.assertNotIn("203.0.113.9", serialized)
            self.assertFalse(any("unavailable cited record" in item
                                 for item in result.limitations))

            broken_case = json.loads(json.dumps(case))
            broken_case["evidence"]["evt-1"]["raw_sha256"] = "0" * 64
            broken = runner.run("case-2", config, broken_case, RecordingRetrieval())
            self.assertEqual(broken.status, "completed")
            self.assertFalse(any(f["finding_id"] == "investigation-verified-evidence"
                                 for f in broken.findings))
            broken_trace = next(t for t in broken.tool_traces
                                if t.get("gateway") == "read-only-v1"
                                and t.get("tool") == "evidence.search")
            self.assertEqual(broken_trace["unavailable_evidence_count"], 1)
            self.assertTrue(any("1 unavailable cited record" in item
                                for item in broken.limitations))


class WorkflowBudgetResumeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.store = SqliteStateStore(Path(self.temporary.name) / "state.sqlite3")
        self.case = {
            "alert": {
                "alert_id": "alert-1",
                "rule_id": "rule-ssh-1",
                "evidence_ids": ["evt-1"],
            },
            "evidence": {},
        }
        self.config = WorkflowConfig(
            model="stub",
            prompt_version="phase-3-deterministic",
            retrieval_mode="hybrid",
            agent_mode="single",
        )

    def test_budget_state_survives_pause_and_resume(self):
        retrieval = RecordingRetrieval()
        policy = policy_for_workflow("single", "hybrid", max_calls_per_run=3)
        paused_runner = StatefulWorkflowRunner(
            self.store, stop_after_node="rag", tool_policy=policy,
        )
        paused = paused_runner.start("case-1", self.config, self.case, retrieval)
        self.assertEqual(paused.status, "paused")
        self.assertEqual([call.mode for call in retrieval.calls], ["vector"])

        resumed_runner = StatefulWorkflowRunner(self.store, tool_policy=policy)
        resumed = resumed_runner.resume(paused.run_id, self.case, retrieval)
        self.assertEqual(resumed.status, "completed")
        self.assertEqual([call.mode for call in retrieval.calls], ["vector", "graph"])
        gateway_traces = [t for t in resumed.tool_traces
                          if t.get("gateway") == "read-only-v1"]
        self.assertEqual([t["call_index"] for t in gateway_traces], [1, 2, 3, 4])
        self.assertEqual(
            [t["tool"] for t in gateway_traces],
            ["evidence.search", "retrieval.search", "graph.query",
             "threat_intel.lookup"],
        )
        self.assertEqual(
            [t["budget_consumed"] for t in gateway_traces],
            [True, True, True, False],
        )
        self.assertEqual(gateway_traces[-1]["status"], "limit_exceeded")
        self.assertEqual(gateway_traces[-1]["reason"], "max_calls_per_run")
        self.assertTrue(any("tool call budget was reached" in item
                            for item in resumed.limitations))
