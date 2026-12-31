"""Checkpointed, resumable workflow runner for Phase 3.1."""

from pathlib import Path
from typing import Any
from uuid import uuid4

from noxalyt.agents.graph import LANGGRAPH_AVAILABLE, WorkflowGraph
from noxalyt.agents.nodes import NodeDependencies
from noxalyt.agents.state import (
    END_NODE,
    NODE_SEQUENCE,
    STATE_SCHEMA_VERSION,
    build_investigation_result,
    case_snapshot_sha256,
    config_from_dict,
    config_hash,
    config_to_dict,
    new_workflow_state,
    next_node_after,
    validate_findings,
)
from noxalyt.contracts import InvestigationResult, WorkflowConfig
from noxalyt.retrieval.service import RetrievalService
from noxalyt.serving import VersionedServingAdapter
from noxalyt.state.store import SqliteStateStore
from noxalyt.tools.adapters import VerifiedEvidenceSearch
from noxalyt.tools.gateway import (
    EvidenceSearchProvider,
    ReadOnlyToolGateway,
    ThreatIntelLookup,
)
from noxalyt.tools.policy import ToolPolicy, policy_for_workflow

VALID_RETRIEVAL_MODES = {"none", "vector", "graph", "hybrid"}
VALID_AGENT_MODES = {"single", "multi"}


class StatefulWorkflowRunner:
    """Run the six-node investigation workflow with durable checkpoints.

    ``run`` starts a new run and ``resume`` continues from the latest completed
    node checkpoint. Completed nodes are never rerun. Checkpoints are persisted
    even when no final ``workflow_runs`` row exists yet, so an interrupted
    process can resume before the API finishes persisting the run.
    """

    def __init__(
        self,
        state_store: SqliteStateStore,
        *,
        propose_action: bool = False,
        inference: VersionedServingAdapter | None = None,
        threat_intel_lookup: ThreatIntelLookup | None = None,
        evidence_search_provider: EvidenceSearchProvider | None = None,
        evidence_root: str | Path | None = None,
        tool_policy: ToolPolicy | None = None,
        stop_after_node: str | None = None,
        lock_ttl_seconds: int = 300,
    ) -> None:
        if not isinstance(state_store, SqliteStateStore):
            raise ValueError("state_store must be a SqliteStateStore")
        if stop_after_node is not None and stop_after_node not in NODE_SEQUENCE:
            raise ValueError(f"unknown stop_after_node: {stop_after_node}")
        if type(lock_ttl_seconds) is not int or lock_ttl_seconds < 1:
            raise ValueError("lock_ttl_seconds must be a positive integer")
        if evidence_search_provider is not None and not callable(evidence_search_provider):
            raise ValueError("evidence_search_provider must be callable")
        if tool_policy is not None and not isinstance(tool_policy, ToolPolicy):
            raise ValueError("tool_policy must be a ToolPolicy")
        self.inference = inference
        if inference and (not inference.profile or inference.settings.timeout >= lock_ttl_seconds):
            raise ValueError("Workflow inference requires a profile and timeout below the run lease")
        self.state_store = state_store
        self.propose_action = propose_action
        self.threat_intel_lookup = threat_intel_lookup
        self.evidence_search_provider = evidence_search_provider
        self.evidence_root = Path(evidence_root) if evidence_root is not None else None
        self.tool_policy = tool_policy
        self.stop_after_node = stop_after_node
        self.lock_ttl_seconds = lock_ttl_seconds
        self.engine_name = "langgraph" if LANGGRAPH_AVAILABLE else "sequential-fallback"

    def _validate_config(self, config: WorkflowConfig) -> dict[str, Any]:
        if not isinstance(config, WorkflowConfig):
            raise ValueError("config must be a WorkflowConfig")
        if config.retrieval_mode not in VALID_RETRIEVAL_MODES:
            raise ValueError(f"unsupported retrieval mode: {config.retrieval_mode}")
        if config.agent_mode not in VALID_AGENT_MODES:
            raise ValueError(f"unsupported agent mode: {config.agent_mode}")
        if self.inference:
            profile = self.inference.profile
            expected = self.inference.config(profile.alias)
            if (config.model != profile.alias or config.prompt_version != expected.prompt_config.prompt_version
                    or config.serving_config_id != expected.serving_config_id):
                raise ValueError("Workflow configuration differs from deployed inference profile")
        return config_to_dict(config)

    def _evidence_provider_for_case(
        self,
        case: dict[str, Any],
    ) -> EvidenceSearchProvider | None:
        if self.evidence_search_provider is not None:
            return self.evidence_search_provider
        if self.evidence_root is not None:
            return VerifiedEvidenceSearch(case, self.evidence_root).search
        return None

    def _dependencies(
        self,
        retrieval: RetrievalService,
        state: dict[str, Any],
        evidence_provider: EvidenceSearchProvider | None,
    ) -> NodeDependencies:
        config = state.get("config", {})
        policy = self.tool_policy or policy_for_workflow(
            str(config.get("agent_mode", "single")),
            str(config.get("retrieval_mode", "none")),
        )
        gateway = ReadOnlyToolGateway(
            bound_case_id=state["case_id"],
            policy=policy,
            retrieval=retrieval,
            evidence_provider=evidence_provider,
            threat_intel_lookup=self.threat_intel_lookup,
            allowed_evidence_ids=state.get("evidence_ids", []),
            initial_traces=state.get("tool_traces", []),
        )
        return NodeDependencies(gateway=gateway, propose_action=self.propose_action, inference=self.inference)

    def start(
        self,
        case_id: str,
        config: WorkflowConfig,
        case: dict[str, Any],
        retrieval: RetrievalService,
    ) -> InvestigationResult:
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError("case_id must be a non-empty string")
        if not isinstance(case, dict):
            raise ValueError("case must be an object")
        config_data = self._validate_config(config)
        run_id = str(uuid4())
        state = new_workflow_state(run_id, case_id, config, case)
        if self.inference:
            state["inference_profile"] = self.inference.profile.fingerprint
        evidence_provider = self._evidence_provider_for_case(case)
        owner = f"runner:{uuid4()}"
        if not self.state_store.acquire_run_lock(run_id, owner, ttl_seconds=self.lock_ttl_seconds):
            raise ValueError("workflow run is already locked")
        try:
            return self._execute(
                state,
                config_data=config_data,
                case_snapshot=case_snapshot_sha256(case),
                retrieval=retrieval,
                evidence_provider=evidence_provider,
            )
        finally:
            self.state_store.release_run_lock(run_id, owner)

    def run(
        self,
        case_id: str,
        config: WorkflowConfig,
        case: dict[str, Any],
        retrieval: RetrievalService,
    ) -> InvestigationResult:
        return self.start(case_id, config, case, retrieval)

    def resume(
        self,
        run_id: str,
        case: dict[str, Any],
        retrieval: RetrievalService,
    ) -> InvestigationResult:
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(case, dict):
            raise ValueError("case must be an object")
        checkpoint = self.state_store.get_latest_checkpoint(run_id)
        if checkpoint is None:
            raise ValueError("workflow checkpoint not found")
        state = checkpoint.get("state")
        config_data = checkpoint.get("config")
        if not isinstance(state, dict) or not isinstance(config_data, dict):
            raise ValueError("workflow checkpoint is malformed")
        if state.get("schema_version") != STATE_SCHEMA_VERSION:
            raise ValueError("workflow checkpoint schema is unsupported")
        if state.get("run_id") != run_id or state.get("case_id") != checkpoint.get("case_id"):
            raise ValueError("workflow checkpoint identity mismatch")
        if config_hash(config_data) != checkpoint.get("config_hash"):
            raise ValueError("workflow checkpoint config integrity check failed")
        if state.get("config_hash") != checkpoint.get("config_hash"):
            raise ValueError("workflow checkpoint config hash mismatch")
        if state.get("config") != config_data:
            raise ValueError("workflow checkpoint config mismatch")
        self._validate_config(config_from_dict(config_data))
        if state.get("inference_profile") != (self.inference.profile.fingerprint if self.inference else None):
            raise ValueError("Workflow inference profile changed")
        snapshot_hash = case_snapshot_sha256(case)
        if snapshot_hash != checkpoint.get("case_snapshot_sha256") or snapshot_hash != state.get(
            "case_snapshot_sha256"
        ):
            raise ValueError("case snapshot does not match the workflow checkpoint")

        completed_nodes = state.get("completed_nodes", [])
        if not isinstance(completed_nodes, list) or len(completed_nodes) != len(set(completed_nodes)):
            raise ValueError("workflow checkpoint completed nodes are invalid")
        if any(node not in NODE_SEQUENCE for node in completed_nodes):
            raise ValueError("workflow checkpoint contains an unknown node")
        if completed_nodes != list(NODE_SEQUENCE[:len(completed_nodes)]):
            raise ValueError("workflow checkpoint nodes are out of order")
        if checkpoint.get("sequence") != len(completed_nodes):
            raise ValueError("workflow checkpoint sequence mismatch")
        expected_next = (
            next_node_after(completed_nodes[-1]) if completed_nodes else NODE_SEQUENCE[0]
        )
        if state.get("next_node") != expected_next:
            raise ValueError("workflow checkpoint next node mismatch")
        validate_findings(
            state.get("findings", []),
            valid_evidence_ids=state.get("evidence_ids", []),
            valid_retrieval_refs=state.get("retrieval_refs", []),
        )
        if state.get("status") == "completed" or expected_next == END_NODE:
            if completed_nodes != list(NODE_SEQUENCE):
                raise ValueError("workflow checkpoint is not fully complete")
            # A process can stop after the final node checkpoint but before the
            # API persists workflow_runs. Return the completed snapshot without
            # rerunning any node or creating duplicate proposals/checkpoints.
            completed_state = dict(state)
            completed_state["status"] = "completed"
            return build_investigation_result(
                completed_state,
                checkpoints=self.state_store.list_workflow_checkpoints(run_id),
                status="completed",
            )

        owner = f"runner:{uuid4()}"
        if not self.state_store.acquire_run_lock(run_id, owner, ttl_seconds=self.lock_ttl_seconds):
            raise ValueError("workflow run is already locked")
        try:
            return self._execute(
                state,
                config_data=config_data,
                case_snapshot=snapshot_hash,
                retrieval=retrieval,
                evidence_provider=self._evidence_provider_for_case(case),
            )
        finally:
            self.state_store.release_run_lock(run_id, owner)

    def _execute(
        self,
        state: dict[str, Any],
        *,
        config_data: dict[str, Any],
        case_snapshot: str,
        retrieval: RetrievalService,
        evidence_provider: EvidenceSearchProvider | None,
    ) -> InvestigationResult:
        run_id = state["run_id"]
        case_id = state["case_id"]
        graph = WorkflowGraph(self._dependencies(retrieval, state, evidence_provider))
        current = state
        try:
            for updated in graph.stream(current):
                if not isinstance(updated, dict):
                    raise ValueError("workflow node returned malformed state")
                completed = updated.get("completed_nodes", [])
                node = updated.get("last_completed_node")
                if node not in NODE_SEQUENCE:
                    raise ValueError("workflow node completed with an unknown node")
                if completed != list(NODE_SEQUENCE[:len(completed)]):
                    raise ValueError("workflow completed nodes are out of order")
                sequence = len(completed)
                self.state_store.save_workflow_checkpoint(
                    run_id=run_id,
                    case_id=case_id,
                    sequence=sequence,
                    node=node,
                    status="completed",
                    state=updated,
                    config=config_data,
                    case_snapshot_sha256=case_snapshot,
                )
                current = updated
                if self.stop_after_node == node:
                    return build_investigation_result(
                        current,
                        checkpoints=self.state_store.list_workflow_checkpoints(run_id),
                        status="paused",
                    )
        except Exception as exc:  # noqa: BLE001 - return sanitized failure, not raw error text
            failed = dict(current)
            failed["status"] = "failed"
            failed["failure"] = {
                "node": current.get("next_node") or "unknown",
                "reason": type(exc).__name__,
            }
            return build_investigation_result(
                failed,
                checkpoints=self.state_store.list_workflow_checkpoints(run_id),
                status="failed",
            )

        completed_nodes = current.get("completed_nodes", [])
        if completed_nodes != list(NODE_SEQUENCE):
            failed = dict(current)
            failed["status"] = "failed"
            failed["failure"] = {"node": current.get("next_node") or "unknown", "reason": "incomplete"}
            return build_investigation_result(
                failed,
                checkpoints=self.state_store.list_workflow_checkpoints(run_id),
                status="failed",
            )
        completed_state = dict(current)
        completed_state["status"] = "completed"
        return build_investigation_result(
            completed_state,
            checkpoints=self.state_store.list_workflow_checkpoints(run_id),
            status="completed",
        )
