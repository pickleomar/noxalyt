"""Controlled-response boundaries."""

from typing import Protocol

from noxalyt.contracts import ActionProposal, ApprovalDecision, ExecutionReceipt


class ApprovalGate(Protocol):
    """Policy and human-approval boundary for one exact action proposal."""

    def decide(self, proposal: ActionProposal, *, decision: str, actor: str,
               reason: str | None = None) -> ApprovalDecision:
        """Record an approval or rejection for the exact proposal version."""
        ...


class SandboxExecutor(Protocol):
    """Restricted executor for approved sandbox actions."""

    def execute(self, proposal: ActionProposal, decision: ApprovalDecision) -> ExecutionReceipt:
        """Execute an approved action and return a receipt."""
        ...
