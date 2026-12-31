"""Controlled-response boundaries and orchestration."""

from dataclasses import asdict
from datetime import datetime, timezone
from threading import RLock
from typing import Any, Protocol

from noxalyt.contracts import (
    ActionProposal,
    ApprovalDecision,
    AuditEvent,
    ExecutionReceipt,
)
from noxalyt.response.fake import AllowListedSandboxExecutor
from noxalyt.response.policy import (
    PolicyApprovalGate,
    ProposalValidationError,
    proposal_sha256,
)


class ResponseNotFoundError(LookupError):
    """The requested proposal does not exist."""


class ResponseConflictError(ValueError):
    """The proposal lifecycle or exact-content approval check failed."""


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


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def proposal_from_dict(data: dict[str, Any]) -> ActionProposal:
    return ActionProposal(
        proposal_id=data["proposal_id"],
        case_id=data["case_id"],
        action_type=data["action_type"],
        target=data["target"],
        parameters=data["parameters"],
        evidence_ids=data["evidence_ids"],
        rationale=data["rationale"],
        risk=data["risk"],
        status=data["status"],
    )


class ControlledResponseService:
    """Enforce exact-proposal approval, separate execution, and idempotent receipts."""

    def __init__(
        self,
        store: Any,
        *,
        gate: ApprovalGate | None = None,
        executor: SandboxExecutor | None = None,
    ):
        self.store = store
        self.gate = gate or PolicyApprovalGate()
        self.executor = executor or AllowListedSandboxExecutor()
        self._decision_lock = RLock()
        self._execution_lock = RLock()

    def _require_proposal(self, proposal_id: str) -> dict[str, Any]:
        proposal = self.store.get_proposal(proposal_id)
        if proposal is None:
            raise ResponseNotFoundError("Proposal not found.")
        if not proposal.get("proposal_hash_valid"):
            raise ResponseConflictError("Proposal content integrity check failed.")
        return proposal

    def decide(self, proposal_id: str, *, decision: str, actor: str,
               reason: str | None = None) -> dict[str, Any]:
        with self._decision_lock:
            proposal_data = self._require_proposal(proposal_id)
            if proposal_data["status"] != "proposed":
                raise ResponseConflictError("Proposal is not awaiting a decision.")
            proposal = proposal_from_dict(proposal_data)
            # ProposalValidationError propagates for a 422 response: invalid
            # action/target/parameter choices are request errors, not races.
            decision_obj = self.gate.decide(
                proposal, decision=decision, actor=actor, reason=reason
            )
            try:
                updated = self.store.save_approval(decision_obj, proposal_status=decision)
            except KeyError as exc:
                raise ResponseNotFoundError("Proposal not found.") from exc
            except ValueError as exc:
                raise ResponseConflictError(str(exc)) from exc
            self.store.append_audit(AuditEvent(
                run_id=proposal_data["run_id"],
                case_id=proposal_data["case_id"],
                event_type=f"proposal.{decision}",
                payload_ref=f"decision:{proposal_id}",
                timestamp=_now(),
            ), payload={
                "decision": decision,
                "actor": decision_obj.actor,
                "proposal_sha256": decision_obj.proposal_sha256,
                "proposal_version": proposal_data["proposal_version"],
            })
            return {
                "proposal": updated,
                "decision": asdict(decision_obj),
                "receipt": None,
            }

    def execute(self, proposal_id: str) -> dict[str, Any]:
        with self._execution_lock:
            proposal_data = self._require_proposal(proposal_id)
            proposal = proposal_from_dict(proposal_data)
            current_hash = proposal_sha256(proposal)
            approvals = self.store.list_approvals(proposal_id)
            matching_approvals = [
                item for item in approvals
                if item["decision"] == "approved"
                and item["proposal_sha256"] == current_hash
            ]

            existing = self.store.get_receipt(proposal_id, current_hash)
            if existing is not None:
                decision = matching_approvals[-1] if matching_approvals else None
                return {
                    "proposal": proposal_data,
                    "decision": decision,
                    "receipt": existing,
                    "idempotent": True,
                }

            if proposal_data["status"] != "approved":
                raise ResponseConflictError("Proposal is not approved for execution.")
            if not approvals or approvals[-1]["decision"] != "approved":
                raise ResponseConflictError("Approval does not match the current proposal content.")
            approval = approvals[-1]
            if approval["proposal_sha256"] != current_hash:
                raise ResponseConflictError("Approval does not match the current proposal content.")
            decision_obj = ApprovalDecision(
                proposal_id=approval["proposal_id"],
                decision=approval["decision"],
                actor=approval["actor"],
                timestamp=approval["timestamp"],
                reason=approval["reason"],
                proposal_sha256=approval["proposal_sha256"],
            )
            idempotency_key = f"{proposal_id}:{current_hash}"
            claimed, raced_receipt = self.store.claim_execution(
                idempotency_key, proposal_id, current_hash
            )
            if not claimed:
                if raced_receipt is not None:
                    decision = matching_approvals[-1] if matching_approvals else None
                    return {
                        "proposal": self.store.get_proposal(proposal_id),
                        "decision": decision,
                        "receipt": raced_receipt,
                        "idempotent": True,
                    }
                raise ResponseConflictError("Execution is already in progress for this proposal.")
            try:
                try:
                    receipt = self.executor.execute(proposal, decision_obj)
                except ProposalValidationError as exc:
                    raise ResponseConflictError(str(exc)) from exc
                except Exception as exc:  # fail closed and persist a failed receipt
                    receipt = ExecutionReceipt(
                        proposal_id=proposal_id,
                        status="failed",
                        outcome=f"Sandbox executor failed ({type(exc).__name__}).",
                        verification_refs=[],
                        timestamp=_now(),
                        proposal_sha256=current_hash,
                        idempotency_key=idempotency_key,
                    )
                if not isinstance(receipt, ExecutionReceipt):
                    raise ResponseConflictError("Sandbox executor returned an invalid receipt.")
                if receipt.proposal_id != proposal_id:
                    raise ResponseConflictError("Execution receipt does not match this proposal.")
                if receipt.status not in {"succeeded", "failed"}:
                    raise ResponseConflictError("Sandbox executor returned an invalid receipt status.")
                if not isinstance(receipt.outcome, str) or not receipt.outcome.strip():
                    raise ResponseConflictError("Sandbox executor returned an empty outcome.")
                if (not isinstance(receipt.verification_refs, list)
                        or not all(isinstance(item, str) and item.strip()
                                   for item in receipt.verification_refs)):
                    raise ResponseConflictError(
                        "Sandbox executor returned invalid verification references."
                    )
                if receipt.status == "succeeded" and not receipt.verification_refs:
                    raise ResponseConflictError("Sandbox executor returned no verification reference.")
                if receipt.proposal_sha256 is not None and receipt.proposal_sha256 != current_hash:
                    raise ResponseConflictError(
                        "Execution receipt does not match the current proposal."
                    )
                if (receipt.idempotency_key is not None
                        and receipt.idempotency_key != idempotency_key):
                    raise ResponseConflictError(
                        "Execution receipt has an unexpected idempotency key."
                    )
                normalized = ExecutionReceipt(
                    proposal_id=proposal_id,
                    status=receipt.status,
                    outcome=receipt.outcome,
                    verification_refs=list(receipt.verification_refs),
                    timestamp=receipt.timestamp,
                    proposal_sha256=current_hash,
                    idempotency_key=idempotency_key,
                )
                proposal_status = "executed" if normalized.status == "succeeded" else "failed"
                try:
                    stored_receipt = self.store.save_receipt(
                        normalized, proposal_status=proposal_status
                    )
                except KeyError as exc:
                    raise ResponseNotFoundError("Proposal not found.") from exc
                except ValueError as exc:
                    raise ResponseConflictError(str(exc)) from exc
                self.store.append_audit(AuditEvent(
                    run_id=proposal_data["run_id"],
                    case_id=proposal_data["case_id"],
                    event_type=f"execution.{normalized.status}",
                    payload_ref=f"receipt:{proposal_id}",
                    timestamp=_now(),
                ), payload={
                    "status": normalized.status,
                    "proposal_sha256": current_hash,
                    "idempotency_key": normalized.idempotency_key,
                    "verification_refs": normalized.verification_refs,
                })
                return {
                    "proposal": self.store.get_proposal(proposal_id),
                    "decision": asdict(decision_obj),
                    "receipt": stored_receipt,
                    "idempotent": False,
                }
            except Exception:
                self.store.release_execution_claim(idempotency_key)
                raise
