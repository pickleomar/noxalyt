"""Allow-listed controlled-response gate and sandbox executor.

The historical module name is kept for compatibility. The default executor
runs only the deterministic ``sandbox_noop`` action and never touches a lab.
Lab-specific adapters can be supplied to the executor without changing the
approval or receipt contract.
"""

from datetime import datetime, timezone

from noxalyt.contracts import ActionProposal, ApprovalDecision, ExecutionReceipt
from noxalyt.response.policy import (
    PolicyApprovalGate,
    ProposalValidationError,
    ResponsePolicy,
    VALID_DECISIONS,
    proposal_sha256,
)

DEFAULT_ALLOWED_ACTIONS = frozenset({"sandbox_noop"})
DEFAULT_VERIFICATION_REF = "sandbox:noop"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _noop_adapter(proposal: ActionProposal, decision: ApprovalDecision,
                  idempotency_key: str) -> tuple[str, str, list[str]]:
    """Perform the explicit no-op sandbox action."""
    return (
        "succeeded",
        "Allow-listed sandbox no-op completed; no lab state changed.",
        [DEFAULT_VERIFICATION_REF],
    )


class AllowListedSandboxExecutor:
    """Execute only approved, hash-matching proposals through allowed adapters."""

    def __init__(
        self,
        policy: ResponsePolicy | None = None,
        adapters: dict[tuple[str, str], object] | None = None,
    ):
        self.policy = policy or ResponsePolicy()
        self.adapters = dict(adapters or {
            ("sandbox_noop", "stub-sandbox"): _noop_adapter,
        })

    def execute(self, proposal: ActionProposal, decision: ApprovalDecision) -> ExecutionReceipt:
        if not isinstance(proposal, ActionProposal):
            raise ProposalValidationError("proposal must be an ActionProposal")
        if not isinstance(decision, ApprovalDecision):
            raise ProposalValidationError("approval decision is required")
        if decision.proposal_id != proposal.proposal_id:
            raise ProposalValidationError("approval decision does not match this proposal")
        if decision.decision != "approved":
            raise ProposalValidationError("proposal was not approved")
        current_hash = proposal_sha256(proposal)
        if decision.proposal_sha256 != current_hash:
            raise ProposalValidationError("approval does not match the current proposal content")
        self.policy.validate(proposal)
        adapter = self.adapters.get((proposal.action_type, proposal.target))
        if adapter is None:
            raise ProposalValidationError("target is not allow-listed for execution")
        idempotency_key = f"{proposal.proposal_id}:{current_hash}"
        try:
            status, outcome, verification_refs = adapter(proposal, decision, idempotency_key)
        except Exception as exc:  # adapters fail closed; do not leak provider text
            status, outcome, verification_refs = (
                "failed",
                f"Sandbox adapter failed ({type(exc).__name__}).",
                [],
            )
        if status not in {"succeeded", "failed"}:
            status = "failed"
            outcome = "Sandbox adapter returned an invalid status."
            verification_refs = []
        if not isinstance(outcome, str) or not outcome.strip():
            outcome = "Sandbox adapter returned an empty outcome."
            status = "failed"
        if (not isinstance(verification_refs, list)
                or not all(isinstance(item, str) and item.strip() for item in verification_refs)):
            status = "failed"
            outcome = "Sandbox adapter returned invalid verification references."
            verification_refs = []
        if status == "succeeded" and not verification_refs:
            status = "failed"
            outcome = "Sandbox adapter returned no verification reference."
        return ExecutionReceipt(
            proposal_id=proposal.proposal_id,
            status=status,
            outcome=outcome.strip(),
            verification_refs=list(verification_refs),
            timestamp=_now(),
            proposal_sha256=current_hash,
            idempotency_key=idempotency_key,
        )


# Backwards-compatible names used by early Phase 1 tests and callers.
FakeApprovalGate = PolicyApprovalGate
FakeSandboxExecutor = AllowListedSandboxExecutor

__all__ = [
    "AllowListedSandboxExecutor",
    "DEFAULT_ALLOWED_ACTIONS",
    "DEFAULT_VERIFICATION_REF",
    "FakeApprovalGate",
    "FakeSandboxExecutor",
    "PolicyApprovalGate",
    "VALID_DECISIONS",
]
