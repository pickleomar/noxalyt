"""Deterministic Phase 1 approval and execution stubs.

These classes validate the exact proposal/decision contract and an allow-list
of action types. They do not touch any lab; Phase 4 replaces the fake action
with an allow-listed, reversible sandbox adapter.
"""

from datetime import datetime, timezone

from noxalyt.contracts import ActionProposal, ApprovalDecision, ExecutionReceipt

VALID_DECISIONS = {"approved", "rejected"}
DEFAULT_ALLOWED_ACTIONS = frozenset({"sandbox_noop"})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class FakeApprovalGate:
    """Gate that enforces exact proposal decisions and an action allow-list."""

    def __init__(self, allowed_actions=frozenset(DEFAULT_ALLOWED_ACTIONS)):
        self.allowed_actions = frozenset(allowed_actions)

    def decide(self, proposal: ActionProposal, *, decision: str, actor: str,
               reason: str | None = None) -> ApprovalDecision:
        if decision not in VALID_DECISIONS:
            raise ValueError("decision must be approved or rejected")
        if not isinstance(actor, str) or not actor.strip():
            raise ValueError("actor is required")
        if not proposal.proposal_id or not proposal.case_id:
            raise ValueError("proposal is missing its identity")
        if not proposal.action_type or not proposal.target:
            raise ValueError("proposal is missing its action or target")
        if proposal.status != "proposed":
            raise ValueError("proposal is not awaiting a decision")
        if decision == "approved" and proposal.action_type not in self.allowed_actions:
            raise ValueError(f"action type is not allow-listed: {proposal.action_type}")
        return ApprovalDecision(
            proposal_id=proposal.proposal_id,
            decision=decision,
            actor=actor.strip(),
            timestamp=_now(),
            reason=reason,
        )


class FakeSandboxExecutor:
    """Execute only the Phase 1 no-op action after an exact approval."""

    def __init__(self, allowed_actions=frozenset(DEFAULT_ALLOWED_ACTIONS)):
        self.allowed_actions = frozenset(allowed_actions)

    def execute(self, proposal: ActionProposal, decision: ApprovalDecision) -> ExecutionReceipt:
        if decision.proposal_id != proposal.proposal_id:
            raise ValueError("approval decision does not match this proposal")
        if decision.decision != "approved":
            raise ValueError("proposal was not approved")
        if proposal.action_type not in self.allowed_actions:
            raise ValueError(f"action type is not allow-listed: {proposal.action_type}")
        if proposal.target != "stub-sandbox":
            raise ValueError("target is not allow-listed for this executor")
        return ExecutionReceipt(
            proposal_id=proposal.proposal_id,
            status="succeeded",
            outcome=f"Stub sandbox action completed for {proposal.action_type}.",
            verification_refs=["stub:noop"],
            timestamp=_now(),
        )
