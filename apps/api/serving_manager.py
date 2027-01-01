"""Allow-listed local inference profile selection and health probing."""

from __future__ import annotations

from dataclasses import dataclass
import json
import logging
import re
import time
from pathlib import Path
from threading import Lock
from typing import Any

from noxalyt.serving import VersionedServingAdapter
from noxalyt.serving.providers import Profile, create_client, load_profile
from noxalyt.slm.investigate import InvestigationError, MODELS, OllamaClient
from noxalyt.serving.vllm import VLLMClient

SETTINGS_KEY = "serving.active_profile"
_PROFILE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")


class ServingProfileError(ValueError):
    """A profile request is invalid or unavailable."""


@dataclass(frozen=True)
class ServingSnapshot:
    profile_id: str
    profile: Profile
    adapter: VersionedServingAdapter
    source: str


class ServingManager:
    """Resolve, persist, and switch operator-selected local profiles.

    Only JSON profile files directly inside the configured profiles directory
    can be selected at runtime. The application never starts, stops, or sends
    administrative requests to a model server.
    """

    def __init__(
        self,
        profiles_dir: Path | str,
        default_profile_path: Path | str,
        *,
        store=None,
    ) -> None:
        self.profiles_dir = Path(profiles_dir).resolve()
        if not self.profiles_dir.is_dir():
            raise ServingProfileError(
                "NOXALYT_SERVING_PROFILES_DIR must point to an existing profiles directory."
            )
        self.default_profile_path = Path(default_profile_path).resolve()
        self.default_profile_id = self._baseline_id(self.default_profile_path)
        self.store = store
        self._lock = Lock()
        try:
            default_profile = load_profile(self.default_profile_path)
            default_adapter = create_client(default_profile)
        except (OSError, ValueError, TypeError) as exc:
            raise ServingProfileError(
                f"NOXALYT_SERVING_PROFILE could not be loaded: {exc}"
            ) from exc
        self._default = ServingSnapshot(
            self.default_profile_id, default_profile, default_adapter, "env"
        )
        saved: str | None = None
        if self.store is not None:
            value = self.store.get_setting(SETTINGS_KEY)
            if isinstance(value, str) and value.strip():
                saved = value.strip()
        if saved:
            try:
                self._active = self._snapshot_for_id(saved, "saved")
            except (OSError, ValueError, TypeError) as exc:
                logging.getLogger(__name__).warning(
                    "Saved serving profile %r is unavailable; using the .env default: %s",
                    saved, exc,
                )
                self._active = ServingSnapshot(
                    self._default.profile_id,
                    self._default.profile,
                    self._default.adapter,
                    "env_fallback",
                )
        else:
            self._active = self._default

    @staticmethod
    def _baseline_id(path: Path) -> str:
        profile_id = path.stem
        if not _PROFILE_ID.fullmatch(profile_id):
            raise ServingProfileError("The configured profile filename is not allowed.")
        return profile_id

    def _resolve_profile_file(self, profile_id: str) -> Path:
        if not isinstance(profile_id, str) or not _PROFILE_ID.fullmatch(profile_id):
            raise ServingProfileError("Invalid profile identifier.")
        candidate = self.profiles_dir / f"{profile_id}.json"
        try:
            resolved = candidate.resolve()
        except OSError as exc:
            raise ServingProfileError("Profile is unavailable.") from exc
        if resolved.parent != self.profiles_dir or not resolved.is_file():
            raise ServingProfileError("Profile is not in the configured profiles directory.")
        return resolved

    def _load_id(self, profile_id: str) -> ServingSnapshot:
        path = self._resolve_profile_file(profile_id)
        try:
            profile = load_profile(path)
            adapter = create_client(profile)
        except (OSError, ValueError, TypeError) as exc:
            raise ServingProfileError("Profile is invalid.") from exc
        return ServingSnapshot(profile_id, profile, adapter, "profile")

    def _snapshot_for_id(self, profile_id: str, source: str) -> ServingSnapshot:
        snapshot = self._load_id(profile_id)
        return ServingSnapshot(snapshot.profile_id, snapshot.profile, snapshot.adapter, source)

    def current(self) -> ServingSnapshot:
        with self._lock:
            return self._active

    def switch(self, profile_id: str) -> ServingSnapshot:
        snapshot = self._snapshot_for_id(profile_id, "saved")
        with self._lock:
            if self.store is not None:
                self.store.set_setting(SETTINGS_KEY, profile_id)
            self._active = snapshot
            return self._active

    def reset(self) -> ServingSnapshot:
        with self._lock:
            if self.store is not None:
                self.store.delete_setting(SETTINGS_KEY)
            self._active = self._default
            return self._active

    def for_fingerprint(self, fingerprint: str) -> ServingSnapshot | None:
        """Resolve an allow-listed profile matching a checkpoint snapshot."""
        if not isinstance(fingerprint, str) or not fingerprint:
            return None
        active = self.current()
        if active.profile.fingerprint == fingerprint:
            return active
        if self._default.profile.fingerprint == fingerprint:
            return self._default
        try:
            files = sorted(self.profiles_dir.glob("*.json"))
        except OSError:
            files = []
        for path in files:
            profile_id = path.stem
            if not _PROFILE_ID.fullmatch(profile_id):
                continue
            try:
                snapshot = self._snapshot_for_id(profile_id, "profile")
            except (OSError, ValueError, TypeError):
                continue
            if snapshot.profile.fingerprint == fingerprint:
                return snapshot
        return None

    def profiles_listing(self) -> list[dict[str, Any]]:
        active = self.current()
        items: list[dict[str, Any]] = []
        try:
            files = sorted(self.profiles_dir.glob("*.json"))
        except OSError:
            files = []
        for path in files:
            profile_id = path.stem
            try:
                snapshot = self._snapshot_for_id(profile_id, "profile")
                config = snapshot.adapter.config(snapshot.profile.alias)
                items.append({
                    "profile_id": profile_id,
                    "valid": True,
                    "active": profile_id == active.profile_id,
                    "fingerprint": snapshot.profile.fingerprint,
                    "serving_config_id": config.serving_config_id,
                    **snapshot.profile.metadata(),
                })
            except (OSError, ValueError, TypeError) as exc:
                message = "Profile is invalid." if isinstance(exc, ServingProfileError) else "Profile could not be loaded."
                items.append({
                    "profile_id": profile_id,
                    "valid": False,
                    "active": False,
                    "error": message,
                })
        return items

    @staticmethod
    def _profile_descriptor(snapshot: ServingSnapshot) -> dict[str, Any]:
        config = snapshot.adapter.config(snapshot.profile.alias)
        return {
            "profile_id": snapshot.profile_id,
            "source": snapshot.source,
            "fingerprint": snapshot.profile.fingerprint,
            "serving_config_id": config.serving_config_id,
            "profile": snapshot.profile.metadata(),
        }

    def describe(self, snapshot: ServingSnapshot | None = None) -> dict[str, Any]:
        snapshot = snapshot or self.current()
        return {
            **self._profile_descriptor(snapshot),
            "env_default_profile_id": self.default_profile_id,
        }

    def probe(self, snapshot: ServingSnapshot | None = None) -> dict[str, Any]:
        snapshot = snapshot or self.current()
        profile = snapshot.profile
        if profile.provider == "fake":
            return {
                "reachable": True, "model_available": True, "ready": True,
                "detail": "Synthetic provider; no local server is required.",
            }
        if profile.provider == "ollama":
            expected, _ = MODELS[profile.alias]
            try:
                response = OllamaClient(profile.settings).metadata("/api/tags")
                rows = response.get("models") if isinstance(response, dict) else None
                rows = rows if isinstance(rows, list) else []
                available = any(
                    isinstance(row, dict) and (row.get("name") == expected or row.get("model") == expected)
                    for row in rows
                )
                if available:
                    return {
                        "reachable": True, "model_available": True, "ready": True,
                        "detail": "The configured Ollama model is available.",
                    }
                return {
                    "reachable": True, "model_available": False, "ready": False,
                    "detail": "The configured Ollama model is not installed.",
                }
            except InvestigationError as exc:
                return {
                    "reachable": False, "model_available": False, "ready": False,
                    "detail": str(exc),
                }
            except Exception:
                logging.getLogger(__name__).exception("Ollama profile probe failed")
                return {
                    "reachable": False, "model_available": False, "ready": False,
                    "detail": "Local Ollama is unreachable or timed out.",
                }
        try:
            response = VLLMClient(profile).metadata("/v1/models", time.monotonic() + 2.5)
            rows = response.get("data") if isinstance(response, dict) else None
            rows = rows if isinstance(rows, list) else []
            served = next(
                (row for row in rows if isinstance(row, dict) and row.get("id") == profile.served_model),
                None,
            )
            if served is None:
                return {
                    "reachable": True, "model_available": False, "ready": False,
                    "detail": "The configured vLLM model is not served.",
                }
            if served.get("max_model_len") != profile.context:
                return {
                    "reachable": True, "model_available": True, "ready": False,
                    "detail": "The served vLLM context differs from the profile.",
                }
            return {
                "reachable": True, "model_available": True, "ready": True,
                "detail": "The configured vLLM model is served with the expected context.",
            }
        except InvestigationError as exc:
            return {
                "reachable": False, "model_available": False, "ready": False,
                "detail": str(exc),
            }
        except Exception:
            logging.getLogger(__name__).exception("vLLM profile probe failed")
            return {
                "reachable": False, "model_available": False, "ready": False,
                "detail": "Local vLLM is unreachable or timed out.",
            }
