"""Read-only adapters wrapped by the workflow tool gateway."""

from pathlib import Path
from typing import Any

from noxalyt.slm.evidence import (
    MAX_RECORDS,
    build_packet,
    case_priority_ids,
    case_projection,
    resolve_projection,
)


class VerifiedEvidenceSearch:
    """Project verified case evidence through the safe allow-listed packet view.

    The adapter never exposes raw incident payloads. It reuses the Phase 1
    evidence projection so record and byte bounds stay consistent with the
    benchmark and SLM packet builder.
    """

    def __init__(self, case: dict[str, Any], evidence_root: str | Path, *,
                 web_audit: bool | None = None, projection: str | None = None) -> None:
        if not isinstance(case, dict):
            raise ValueError("case must be an object")
        evidence = case.get("evidence", {})
        if not isinstance(evidence, dict):
            evidence = {}
        self._evidence = dict(evidence)
        self._root = Path(evidence_root)
        if projection is not None:
            resolved = projection
        elif web_audit is not None:
            resolved = "web-audit-v1" if web_audit else "safe-evidence-v1"
        else:
            resolved = case_projection(case)
        name, _, _, public = resolve_projection(
            resolved, web_audit=bool(web_audit) if web_audit is not None else False,
        )
        self._projection = name
        self._public_projection = public
        self._web_audit = name.startswith("web-audit") or public == "safe-evidence-v2"
        self._priority_ids = case_priority_ids(case)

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
        if self._public_projection == "safe-evidence-v2":
            packet = build_packet(
                unique_ids,
                self._evidence,
                self._root,
                web_audit=self._web_audit,
                projection=self._projection,
                max_records=max_records,
                priority_ids=self._priority_ids,
            )
            events = packet.get("events", [])
            if not isinstance(events, list):
                events = []
            unavailable = packet.get("unavailable_evidence_count", 0)
            if type(unavailable) is not int or unavailable < 0:
                unavailable = len(unique_ids)
            omitted = packet.get("omitted_evidence_count", 0)
            if type(omitted) is not int or omitted < 0:
                omitted = 0
            return {
                "events": events,
                "unavailable_evidence_count": unavailable,
                "omitted_evidence_count": omitted,
                "requested_count": len(unique_ids),
                "returned_count": len(events),
                "truncated_count": omitted,
                "projection": self._public_projection,
            }
        selected = unique_ids[:max_records]
        packet = build_packet(
            selected,
            self._evidence,
            self._root,
            web_audit=self._web_audit,
            projection=self._projection,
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
            "projection": self._public_projection,
        }
