"""Local bearer-token authentication and role enforcement for the analyst API.

Authentication is enabled when ``NOXALYT_AUTH_TOKENS`` is configured as a JSON
object mapping opaque tokens to
``{"actor": "...", "role": "viewer|analyst|admin"}``. Local development without
that variable remains usable; ``NOXALYT_AUTH_MODE=disabled`` documents an
explicit no-auth dev mode, while ``NOXALYT_AUTH_MODE=required`` refuses to
start without configured tokens.
"""

from dataclasses import dataclass
import hmac
import json
import os
from typing import Mapping

from fastapi import HTTPException, Request

ROLE_ORDER = {"viewer": 0, "analyst": 1, "admin": 2}
VALID_ROLES = frozenset(ROLE_ORDER)


@dataclass(frozen=True)
class Principal:
    actor: str
    role: str


class LocalAuth:
    """Opaque local tokens with viewer, analyst, and admin roles."""

    def __init__(self, tokens: Mapping[str, Principal] | None = None, *, enabled: bool = True):
        self._tokens = dict(tokens or {})
        self.enabled = enabled

    @classmethod
    def disabled(cls) -> "LocalAuth":
        return cls({}, enabled=False)

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, object]) -> "LocalAuth":
        if not isinstance(mapping, Mapping) or not mapping:
            raise ValueError("token map must be a non-empty JSON object")
        parsed: dict[str, Principal] = {}
        for token, value in mapping.items():
            if not isinstance(token, str) or not token.strip():
                raise ValueError("each token must be a non-empty string")
            if not isinstance(value, Mapping):
                raise ValueError("each token value must be an object with actor and role")
            if set(value) - {"actor", "role"}:
                raise ValueError("token entries only accept actor and role")
            actor = value.get("actor")
            role = value.get("role")
            if not isinstance(actor, str) or not actor.strip():
                raise ValueError("each token requires a non-empty actor")
            if role not in VALID_ROLES:
                raise ValueError("role must be viewer, analyst, or admin")
            if actor.strip() in {item.actor for item in parsed.values()}:
                raise ValueError("actor names must be unique across tokens")
            parsed[token] = Principal(actor.strip(), role)
        return cls(parsed, enabled=True)

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "LocalAuth":
        source = os.environ if env is None else env
        mode = source.get("NOXALYT_AUTH_MODE", "").strip().lower()
        if mode not in {"", "auto", "disabled", "required"}:
            raise RuntimeError("NOXALYT_AUTH_MODE must be auto, disabled, or required.")
        if mode == "disabled":
            return cls.disabled()
        raw = source.get("NOXALYT_AUTH_TOKENS", "")
        required = (
            mode == "required"
            or source.get("NOXALYT_AUTH_REQUIRED", "").strip().lower() in {"1", "true", "yes"}
        )
        if not raw.strip():
            if required:
                raise RuntimeError(
                    "Authentication is required but NOXALYT_AUTH_TOKENS is empty."
                )
            return cls.disabled()
        try:
            mapping = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError("NOXALYT_AUTH_TOKENS must be valid JSON.") from exc
        try:
            return cls.from_mapping(mapping)
        except ValueError as exc:
            raise RuntimeError(f"Invalid NOXALYT_AUTH_TOKENS: {exc}") from exc

    def authenticate(self, authorization: str | None) -> Principal:
        if not self.enabled:
            return Principal("local-admin", "admin")
        if not isinstance(authorization, str) or not authorization.startswith("Bearer "):
            raise HTTPException(
                401,
                "Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        token = authorization[7:].strip()
        if not token:
            raise HTTPException(
                401,
                "Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        matched: Principal | None = None
        for known, principal in self._tokens.items():
            if hmac.compare_digest(known, token):
                matched = principal
        if matched is None:
            raise HTTPException(
                401,
                "Authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return matched

    def require(self, authorization: str | None, minimum_role: str) -> Principal:
        if minimum_role not in VALID_ROLES:
            raise ValueError(f"unknown role requirement: {minimum_role}")
        principal = self.authenticate(authorization)
        if not self.enabled:
            return principal
        if ROLE_ORDER[principal.role] < ROLE_ORDER[minimum_role]:
            raise HTTPException(403, f"Role {minimum_role} or higher is required.")
        return principal

    def dependency(self, minimum_role: str):
        def require_principal(request: Request) -> Principal:
            return self.require(request.headers.get("authorization"), minimum_role)
        return require_principal
