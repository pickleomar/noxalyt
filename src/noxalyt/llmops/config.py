"""Canonical, content-addressed configuration versions for LLMOps runs."""

import hashlib
import json
from typing import Any


def canonical_json(value: Any) -> str:
    """Return deterministic JSON or fail closed for unsupported values."""
    try:
        return json.dumps(
            value,
            ensure_ascii=True,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("configuration must be JSON-serializable") from exc


def config_identity(kind: str, config: dict[str, Any]) -> tuple[str, str, str]:
    """Return ``(config_version, config_sha256, canonical_json)`` for a config.

    The version is content-addressed and includes the config kind so identical
    model metadata registered for different run sources remains distinct.
    """
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("kind must be a non-empty string")
    if not isinstance(config, dict):
        raise ValueError("config must be an object")
    canonical = canonical_json(config)
    digest = hashlib.sha256(f"{kind.strip()}\n{canonical}".encode("utf-8")).hexdigest()
    return f"cfg:{digest[:16]}", digest, canonical
