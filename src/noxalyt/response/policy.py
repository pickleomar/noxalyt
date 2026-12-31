"""Validation and allow-listed policy for controlled-response proposals.

Proposals are data, not commands. A proposal may only enter the approval path
when its shape, action type, target, and parameters match an explicit policy.
The canonical proposal hash binds every approval to one exact proposal content.
"""

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re

from noxalyt.contracts import ActionProposal, ApprovalDecision

VALID_DECISIONS = {"approved", "rejected"}
VALID_RISKS = {"low", "medium", "high", "unknown"}
VALID_AGENT_MODES = {"single", "multi"}
MAX_IDENTIFIER = 128
MAX_RATIONALE = 1000
MAX_EVIDENCE_IDS = 64
_PARAMETER_TEXT = re.compile(r"[ -~]{1,128}")


class ProposalValidationError(ValueError):
    """A proposal, decision, or execution request failed policy validation."""


@dataclass(frozen=True)
class ActionRule:
    """Allow-listed target and parameter keys for one action type."""

    targets: frozenset[str]
    parameter_keys: frozenset[str]


DEFAULT_ACTION_RULES = {
    "sandbox_noop": ActionRule(
        targets=frozenset({"stub-sandbox"}),
        parameter_keys=frozenset({"case_id", "mode", "agent_mode"}),
    ),
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _text(value, field: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ProposalValidationError(f"{field} must be a non-empty string")
    if len(value) > limit:
        raise ProposalValidationError(f"{field} is too long")
    return value


def _identifier(value, field: str) -> str:
    return _text(value, field, MAX_IDENTIFIER)


def canonical_proposal_payload(proposal: ActionProposal) -> dict:
    """Return the exact content covered by a proposal hash.

    Status, timestamps, versions, and approval state are intentionally excluded:
    they describe lifecycle, not what the analyst approved.
    """
    return {
        "proposal_id": proposal.proposal_id,
        "case_id": proposal.case_id,
        "action_type": proposal.action_type,
        "target": proposal.target,
        "parameters": proposal.parameters,
        "evidence_ids": proposal.evidence_ids,
        "rationale": proposal.rationale,
        "risk": proposal.risk,
    }


def canonical_proposal_json(proposal: ActionProposal) -> str:
    try:
        return json.dumps(
            canonical_proposal_payload(proposal),
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ProposalValidationError("proposal content must be JSON serializable") from exc


def proposal_sha256(proposal: ActionProposal) -> str:
    """Return the stable SHA-256 hash for one exact proposal content."""
    return hashlib.sha256(canonical_proposal_json(proposal).encode("utf-8")).hexdigest()


class ResponsePolicy:
    """Explicit allow-list for controlled-response proposals."""

    def __init__(self, rules: dict[str, ActionRule] | None = None):
        self.rules = dict(DEFAULT_ACTION_RULES if rules is None else rules)

    def validate(self, proposal: ActionProposal, *, require_proposed: bool = False) -> None:
        if not isinstance(proposal, ActionProposal):
            raise ProposalValidationError("proposal must be an ActionProposal")
        _identifier(proposal.proposal_id, "proposal_id")
        _identifier(proposal.case_id, "case_id")
        _identifier(proposal.action_type, "action_type")
        _identifier(proposal.target, "target")
        if not isinstance(proposal.parameters, dict):
            raise ProposalValidationError("parameters must be a JSON object")
        if not isinstance(proposal.evidence_ids, list) or not proposal.evidence_ids:
            raise ProposalValidationError("evidence_ids must be a non-empty list")
        if len(proposal.evidence_ids) > MAX_EVIDENCE_IDS:
            raise ProposalValidationError("evidence_ids contains too many entries")
        for evidence_id in proposal.evidence_ids:
            _identifier(evidence_id, "evidence_id")
        if len(set(proposal.evidence_ids)) != len(proposal.evidence_ids):
            raise ProposalValidationError("evidence_ids must not contain duplicates")
        _text(proposal.rationale, "rationale", MAX_RATIONALE)
        if not isinstance(proposal.risk, str) or proposal.risk not in VALID_RISKS:
            raise ProposalValidationError("risk must be low, medium, high, or unknown")
        if require_proposed and proposal.status != "proposed":
            raise ProposalValidationError("proposal is not awaiting a decision")

        rule = self.rules.get(proposal.action_type)
        if rule is None:
            raise ProposalValidationError(f"action type is not allow-listed: {proposal.action_type}")
        if proposal.target not in rule.targets:
            raise ProposalValidationError("target is not allow-listed for this action")
        unknown = set(proposal.parameters) - rule.parameter_keys
        if unknown:
            raise ProposalValidationError("parameters contain unsupported fields")
        for key, value in proposal.parameters.items():
            if not isinstance(key, str) or not _PARAMETER_TEXT.fullmatch(key):
                raise ProposalValidationError("parameter key is invalid")
            if not isinstance(value, str) or not _PARAMETER_TEXT.fullmatch(value):
                raise ProposalValidationError("parameter value must be a short string")
        parameter_case = proposal.parameters.get("case_id")
        if parameter_case is not None and parameter_case != proposal.case_id:
            raise ProposalValidationError("parameter case_id does not match the proposal case")
        agent_mode = proposal.parameters.get("agent_mode")
        if agent_mode is not None and agent_mode not in VALID_AGENT_MODES:
            raise ProposalValidationError("agent_mode parameter is invalid")

    def validate_for_approval(self, proposal: ActionProposal, decision: str, actor: str,
                              reason: str | None) -> None:
        if not isinstance(decision, str) or decision not in VALID_DECISIONS:
            raise ProposalValidationError("decision must be approved or rejected")
        _identifier(actor, "actor")
        if reason is not None:
            if not isinstance(reason, str):
                raise ProposalValidationError("reason must be a string or null")
            if len(reason) > MAX_RATIONALE:
                raise ProposalValidationError("reason is too long")
        if not isinstance(proposal, ActionProposal):
            raise ProposalValidationError("proposal must be an ActionProposal")
        _identifier(proposal.proposal_id, "proposal_id")
        _identifier(proposal.case_id, "case_id")
        if not isinstance(proposal.status, str) or proposal.status != "proposed":
            raise ProposalValidationError("proposal is not awaiting a decision")
        # A rejection records a decision without granting authority, so it is
        # allowed even if the proposed action would not be executable.
        if decision == "approved":
            self.validate(proposal, require_proposed=True)


class PolicyApprovalGate:
    """Deterministic policy gate for rejected/approved exact proposals."""

    def __init__(self, policy: ResponsePolicy | None = None):
        self.policy = policy or ResponsePolicy()

    def decide(self, proposal: ActionProposal, *, decision: str, actor: str,
               reason: str | None = None) -> ApprovalDecision:
        self.policy.validate_for_approval(proposal, decision, actor, reason)
        return ApprovalDecision(
            proposal_id=proposal.proposal_id,
            decision=decision,
            actor=actor.strip(),
            timestamp=_now(),
            reason=reason,
            proposal_sha256=proposal_sha256(proposal),
        )
