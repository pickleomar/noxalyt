"""Versioned adapter around the local SLM backend."""

import asyncio
import time

from noxalyt.slm.investigate import (
    PROMPT_VERSION, InvestigationError, InvalidInvestigationResponse, OllamaClient,
)

from .registry import serving_config_for


class VersionedServingAdapter:
    """Resolve aliases to versioned configs and enrich every run with metadata.

    The adapter is intentionally backend-agnostic: any object with the existing
    ``investigate(alias, packet)`` contract can be wrapped. The default backend is
    the existing :class:`~noxalyt.slm.investigate.OllamaClient`, whose behavior is
    unchanged.
    """

    def __init__(self, backend=None, settings=None, prompt_version=PROMPT_VERSION, *, profile=None):
        self.profile = profile or getattr(backend, "profile", None)
        self.backend = backend if backend is not None else OllamaClient(settings)
        self.prompt_version = prompt_version
        self.settings = getattr(self.backend, "settings", settings)

    def config(self, alias):
        """Return the versioned serving configuration for an alias or model tag."""
        return serving_config_for(alias, self.settings, self.prompt_version, profile=self.profile)

    def describe(self, alias):
        """Return configuration metadata and limits without invoking a model."""
        return self.config(alias).report()

    async def ainvestigate(self, alias, packet):
        return await asyncio.to_thread(self.investigate, alias, packet)

    def investigate(self, alias, packet):
        started = time.monotonic()
        config = self.config(alias)
        canonical_alias = config.model_config.alias
        try:
            result = self.backend.investigate(canonical_alias, packet)
            if self.profile and result["metrics"].get("done_reason") == "length":
                raise InvalidInvestigationResponse("Provider reached the generation limit.",
                                                   result["metrics"], reason="truncated_output")
        except InvestigationError as exc:
            # Keep any actual runtime fields discovered by the backend while
            # guaranteeing the versioned configuration IDs are present.
            exc.metrics = {**exc.metrics, **config.metadata()}
            exc.metrics.setdefault("failure_reason", getattr(exc, "reason", None) or "runtime")
            exc.metrics.update(validation_status="failed", investigation_s=time.monotonic() - started)
            raise
        metrics = result.get("metrics") if isinstance(result, dict) else None
        if not isinstance(metrics, dict):
            metrics = {}
        enriched = {**result, "metrics": {**metrics, **config.metadata()}}
        if self.profile:
            metrics = enriched["metrics"]
            metrics["investigation_s"] = time.monotonic() - started
            metrics["validation_status"] = "accepted"
            claims = result["decision"]["claims"]
            cited = {item for claim in claims for item in claim["evidence_ids"]}
            metrics["uncited_events"] = sum(e["evidence_id"] not in cited for e in packet["events"])
            metrics["uncited_kinds"] = len({e["kind"] for e in packet["events"]} -
                                           {c["kind"] for c in claims})
        return enriched


ServingAdapter = VersionedServingAdapter
