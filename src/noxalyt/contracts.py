"""Shared Phase 1 contracts for the Noxalyt investigation system.

These types are the stable boundaries between the analyst API, workflow,
retrieval, controlled-response, and audit/LLMOps components. Keep them
lab-agnostic: lab-specific projections such as ``web-audit-v1`` belong in
adapters, not here.
"""

from dataclasses import dataclass, field
from typing import Literal

RetrievalMode = Literal["none", "vector", "graph", "hybrid"]
AgentMode = Literal["single", "multi"]
Decision = Literal["approved", "rejected"]
ExecutionStatus = Literal["succeeded", "failed", "rejected"]


@dataclass
class RetrievalRequest:
    query: str
    case_id: str | None = None
    mode: RetrievalMode = "hybrid"
    limit: int = 5
    scopes: list[str] | None = None


#One returned knowledge passage: ID, text, source ID/version, optional score, and related evidence IDs if any.
@dataclass
class Passage:
    passage_id: str
    text: str
    source_id: str
    source_version: str
    score: float | None = None
    evidence_ids: list[str] = field(default_factory=list)

#One structured fact: subject - predicate - object, plus source references and evidence IDs.
@dataclass
class GraphFact:
    subject: str
    predicate: str
    object: str
    source_refs: list[str] = field(default_factory=list)
    evidence_ids: list[str] = field(default_factory=list)


@dataclass
class RetrievalResult:
    mode: RetrievalMode
    passages: list[Passage]
    graph_facts: list[GraphFact]
    provenance: list[dict]


#Controls how an investigation runs: model, prompt version, retrieval mode, 
# agent mode (single/multi), and optional serving config ID.
@dataclass
class WorkflowConfig:
    model: str
    prompt_version: str
    retrieval_mode: RetrievalMode
    agent_mode: AgentMode
    serving_config_id: str | None = None


@dataclass
class ActionProposal:
    proposal_id: str
    case_id: str
    action_type: str
    target: str
    parameters: dict
    evidence_ids: list[str]
    rationale: str
    risk: str
    status: str = "proposed"

 # The final output of a workflow run: status, findings, evidence IDs, 
 # retrieval references, proposed actions, checkpoints, tool traces, and limitations.
@dataclass
class InvestigationResult:
    run_id: str
    case_id: str
    status: str
    findings: list[dict]
    evidence_ids: list[str]
    retrieval_refs: list[str]
    proposed_actions: list[ActionProposal]
    checkpoints: list[dict]
    tool_traces: list[dict]
    limitations: list[str]
    retrieval_provenance: list[dict] = field(default_factory=list)


@dataclass
class ApprovalDecision:
    proposal_id: str
    decision: Decision
    actor: str
    timestamp: str
    reason: str | None = None
    proposal_sha256: str | None = None


@dataclass
class ExecutionReceipt:
    proposal_id: str
    status: ExecutionStatus
    outcome: str
    verification_refs: list[str]
    timestamp: str
    proposal_sha256: str | None = None
    idempotency_key: str | None = None


@dataclass
class RunRecord:
    run_id: str
    config_version: str
    dataset: str
    model: str
    prompt_version: str
    retrieval_mode: str
    agent_mode: str
    metrics: dict
    failures: list[str]


@dataclass
class AuditEvent:
    run_id: str
    case_id: str | None
    event_type: str
    payload_ref: str
    timestamp: str
