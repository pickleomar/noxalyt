"""Versioned adapter around the local SLM backend."""

from noxalyt.slm.investigate import PROMPT_VERSION, InvestigationError, OllamaClient

from .registry import serving_config_for


class VersionedServingAdapter:
    """Resolve aliases to versioned configs and enrich every run with metadata.

    The adapter is intentionally backend-agnostic: any object with the existing
    ``investigate(alias, packet)`` contract can be wrapped. The default backend is
    the existing :class:`~noxalyt.slm.investigate.OllamaClient`, whose behavior is
    unchanged.
    """

    def __init__(self, backend=None, settings=None, prompt_version=PROMPT_VERSION):
        self.backend = backend if backend is not None else OllamaClient(settings)
        self.prompt_version = prompt_version
        self.settings = getattr(self.backend, "settings", settings)

    def config(self, alias):
        """Return the versioned serving configuration for an alias or model tag."""
        return serving_config_for(alias, self.settings, self.prompt_version)

    def describe(self, alias):
        """Return configuration metadata and limits without invoking a model."""
        return self.config(alias).report()

    def investigate(self, alias, packet):
        config = self.config(alias)
        canonical_alias = config.model_config.alias
        try:
            result = self.backend.investigate(canonical_alias, packet)
        except InvestigationError as exc:
            # Keep any actual runtime fields discovered by the backend while
            # guaranteeing the versioned configuration IDs are present.
            exc.metrics = {**exc.metrics, **config.metadata()}
            raise
        metrics = result.get("metrics") if isinstance(result, dict) else None
        if not isinstance(metrics, dict):
            metrics = {}
        enriched = {**result, "metrics": {**metrics, **config.metadata()}}
        return enriched


ServingAdapter = VersionedServingAdapter
