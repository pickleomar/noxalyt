"""Read-only adapters wrapped by the workflow tool gateway."""

from pathlib import Path
from typing import Any

from noxalyt.slm.evidence import MAX_RECORDS, build_packet


class VerifiedEvidenceSearch:
    """Project verified case evidence through the safe allow-listed packet view.

    The adapter never exposes raw incident payloads. It reuses the Phase 1
    evidence projection so record and byte bounds stay consistent with the
    benchmark and SLM packet builder.
    """

    def __init__(self, case: dict[str, Any], evidence_root: str | Path, *,
                 web_audit: bool = False) -> None:
        if not isinstance(case, dict):
            raise ValueError("case must be an object")
        evidence = case.get("evidence", {})
        if not isinstance(evidence, dict):
            evidence = {}
        self._evidence = dict(evidence)
        self._root = Path(evidence_root)
        self._web_audit = bool(web_audit)

    def __call__(self, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.search(arguments)

    def search(self, arguments: dict[str, Any]) -> dict[str, Any]:
        evidence_ids = arguments.get("evidence_ids")
        max_records = arguments.get("max_records", MAX_RECORDS)
        if not isinstance(evidence_ids, list) or not all(
            isinstance(item, str) and item for item in evidence_ids
        ):
            raise ValueError("evidence_ids must be a list of strings")
        if type(max_records) is not int or not 1 <= max_records <= MAX_RECORDS:
            raise ValueError("max_records is outside the allowed range")
        unique_ids = list(dict.fromkeys(evidence_ids))
        selected = unique_ids[:max_records]
        packet = build_packet(
            selected,
            self._evidence,
            self._root,
            web_audit=self._web_audit,
        )
        events = packet.get("events", [])
        if not isinstance(events, list):
            events = []
        unavailable = packet.get("unavailable_evidence_count", 0)
        if type(unavailable) is not int or unavailable < 0:
            unavailable = len(selected)
        return {
            "events": events,
            "unavailable_evidence_count": unavailable,
            "requested_count": len(unique_ids),
            "returned_count": len(events),
            "truncated_count": max(0, len(unique_ids) - max_records),
            "projection": "safe-evidence-v1",
        }
