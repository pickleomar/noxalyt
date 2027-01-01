"""Strict argument schemas for the read-only workflow tool gateway.

Validators are intentionally dependency-light and fail closed: only documented
fields are accepted, scalar/list bounds are enforced, and error messages never
include caller-supplied values.
"""

import re
from typing import Any

MAX_CASE_ID_LENGTH = 128
MAX_QUERY_LENGTH = 512
MAX_EVIDENCE_ID_LENGTH = 160
MAX_EVIDENCE_IDS = 32
MAX_RETRIEVAL_LIMIT = 5
MAX_SCOPES = 8
_SCOPE_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{1,31}$")


class ToolValidationError(ValueError):
    """Raised when tool arguments do not match the declared schema."""


def _require_object(arguments: Any, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(arguments, dict):
        raise ToolValidationError("arguments must be a JSON object")
    if set(arguments) - allowed:
        raise ToolValidationError("arguments contain unsupported fields")
    return arguments


def _required_string(arguments: dict[str, Any], name: str, *, max_length: int) -> str:
    value = arguments.get(name)
    if not isinstance(value, str):
        raise ToolValidationError(f"{name} must be a string")
    value = value.strip()
    if not value:
        raise ToolValidationError(f"{name} must be non-empty")
    if len(value) > max_length:
        raise ToolValidationError(f"{name} exceeds the maximum length")
    if "\x00" in value:
        raise ToolValidationError(f"{name} contains an invalid character")
    return value


def _optional_int(arguments: dict[str, Any], name: str, default: int, *,
                  minimum: int, maximum: int) -> int:
    if name not in arguments:
        return default
    value = arguments[name]
    if type(value) is not int:
        raise ToolValidationError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ToolValidationError(f"{name} is outside the allowed range")
    return value


def _optional_evidence_ids(arguments: dict[str, Any]) -> list[str] | None:
    if "evidence_ids" not in arguments:
        return None
    value = arguments["evidence_ids"]
    if not isinstance(value, list):
        raise ToolValidationError("evidence_ids must be a list")
    if len(value) > MAX_EVIDENCE_IDS:
        raise ToolValidationError("evidence_ids exceeds the maximum count")
    result: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not item or len(item) > MAX_EVIDENCE_ID_LENGTH:
            raise ToolValidationError("evidence_ids contains an invalid entry")
        if "\x00" in item:
            raise ToolValidationError("evidence_ids contains an invalid character")
        if item in seen:
            raise ToolValidationError("evidence_ids must not contain duplicates")
        seen.add(item)
        result.append(item)
    return result


def _optional_scopes(arguments: dict[str, Any]) -> list[str] | None:
    if "scopes" not in arguments:
        return None
    value = arguments["scopes"]
    if not isinstance(value, list):
        raise ToolValidationError("scopes must be a list")
    if len(value) > MAX_SCOPES:
        raise ToolValidationError("scopes exceeds the maximum count")
    result: list[str] = []
    seen: set[str] = set()
    for item in value:
        if not isinstance(item, str) or not _SCOPE_PATTERN.fullmatch(item):
            raise ToolValidationError("scopes contains an invalid entry")
        if item in seen:
            raise ToolValidationError("scopes must not contain duplicates")
        seen.add(item)
        result.append(item)
    return result


def _validate_evidence_search(arguments: Any) -> dict[str, Any]:
    args = _require_object(arguments, {"case_id", "evidence_ids", "max_records"})
    result: dict[str, Any] = {
        "case_id": _required_string(args, "case_id", max_length=MAX_CASE_ID_LENGTH),
        "max_records": _optional_int(
            args, "max_records", MAX_EVIDENCE_IDS,
            minimum=1, maximum=MAX_EVIDENCE_IDS,
        ),
    }
    evidence_ids = _optional_evidence_ids(args)
    if evidence_ids is not None:
        result["evidence_ids"] = evidence_ids
    return result


def _validate_retrieval_search(arguments: Any) -> dict[str, Any]:
    args = _require_object(arguments, {"case_id", "query", "mode", "limit", "scopes"})
    result: dict[str, Any] = {
        "case_id": _required_string(args, "case_id", max_length=MAX_CASE_ID_LENGTH),
        "query": _required_string(args, "query", max_length=MAX_QUERY_LENGTH),
        "limit": _optional_int(
            args, "limit", 3, minimum=1, maximum=MAX_RETRIEVAL_LIMIT,
        ),
    }
    mode = args.get("mode")
    if not isinstance(mode, str) or mode not in {"vector", "graph", "hybrid"}:
        raise ToolValidationError("mode must be vector, graph, or hybrid")
    result["mode"] = mode
    scopes = _optional_scopes(args)
    if scopes is not None:
        result["scopes"] = scopes
    return result


def _validate_graph_query(arguments: Any) -> dict[str, Any]:
    args = _require_object(arguments, {"case_id", "query", "limit", "scopes"})
    result = {
        "case_id": _required_string(args, "case_id", max_length=MAX_CASE_ID_LENGTH),
        "query": _required_string(args, "query", max_length=MAX_QUERY_LENGTH),
        "limit": _optional_int(
            args, "limit", 3, minimum=1, maximum=MAX_RETRIEVAL_LIMIT,
        ),
    }
    scopes = _optional_scopes(args)
    if scopes is not None:
        result["scopes"] = scopes
    return result


def _validate_threat_intel(arguments: Any) -> dict[str, Any]:
    args = _require_object(arguments, {"case_id", "query", "limit"})
    return {
        "case_id": _required_string(args, "case_id", max_length=MAX_CASE_ID_LENGTH),
        "query": _required_string(args, "query", max_length=MAX_QUERY_LENGTH),
        "limit": _optional_int(
            args, "limit", 3, minimum=1, maximum=MAX_RETRIEVAL_LIMIT,
        ),
    }


_VALIDATORS = {
    "evidence.search": _validate_evidence_search,
    "retrieval.search": _validate_retrieval_search,
    "graph.query": _validate_graph_query,
    "threat_intel.lookup": _validate_threat_intel,
}


def validate_tool_arguments(tool: str, arguments: Any) -> dict[str, Any]:
    """Validate and normalize arguments for one registered read-only tool."""
    if not isinstance(tool, str):
        raise ToolValidationError("unknown tool")
    validator = _VALIDATORS.get(tool)
    if validator is None:
        raise ToolValidationError("unknown tool")
    return validator(arguments)
