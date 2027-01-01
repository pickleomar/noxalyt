"""Root ``.env`` loading and small path helpers for the local server.

The root ``.env`` file is the single configuration source for the API and the
local Neo4j Compose deployment. Existing process environment variables always
win, so one-off shell overrides remain possible.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _parse_value(raw: str) -> str:
    value = raw.strip()
    if not value:
        return ""
    if value[0] in {"'", '"'}:
        quote = value[0]
        end = None
        escaped = False
        for index in range(1, len(value)):
            char = value[index]
            if quote == '"' and escaped:
                escaped = False
                continue
            if quote == '"' and char == "\\":
                escaped = True
                continue
            if char == quote:
                end = index
                break
        if end is None:
            raise ValueError("unterminated quoted value in .env")
        quoted = value[1:end]
        trailing = value[end + 1:].strip()
        if trailing and not trailing.startswith("#"):
            raise ValueError("unexpected trailing characters after quoted value in .env")
        if quote == '"':
            quoted = (
                quoted.replace("\\n", "\n")
                .replace("\\r", "\r")
                .replace("\\t", "\t")
                .replace('\\"', '"')
                .replace("\\\\", "\\")
            )
        return quoted
    # Unquoted values end at an inline comment introduced by whitespace + '#'.
    match = re.search(r"\s+#", value)
    if match:
        value = value[:match.start()].rstrip()
    return value


def parse_env_file(text: str) -> dict[str, str]:
    """Parse a dotenv file with comments, optional ``export``, and quotes."""
    values: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[7:].lstrip()
        if "=" not in stripped:
            raise ValueError(f".env:{number}: expected KEY=VALUE")
        key, raw = stripped.split("=", 1)
        key = key.strip()
        if not _KEY.fullmatch(key):
            raise ValueError(f".env:{number}: invalid variable name")
        try:
            values[key] = _parse_value(raw)
        except ValueError as exc:
            raise ValueError(f".env:{number}: {exc}") from exc
    return values


def load_env_file(path: str | Path | None = None, *, environ=None) -> dict[str, str]:
    """Load ``path`` into the environment without overriding existing keys."""
    env_path = Path(path) if path is not None else ROOT / ".env"
    target = os.environ if environ is None else environ
    if not env_path.is_file():
        return {}
    loaded = parse_env_file(env_path.read_text(encoding="utf-8"))
    applied: dict[str, str] = {}
    for key, value in loaded.items():
        if key not in target:
            target[key] = value
            applied[key] = value
    return applied


def resolve_root_path(raw: str | None, default: str | Path, *, root: Path = ROOT) -> Path:
    """Resolve a configured path relative to the repository root."""
    value = Path(raw) if raw else Path(default)
    if not value.is_absolute():
        value = root / value
    return value


def env_path(name: str, default: str | Path, *, root: Path = ROOT) -> Path:
    return resolve_root_path(os.environ.get(name), default, root=root).resolve()
